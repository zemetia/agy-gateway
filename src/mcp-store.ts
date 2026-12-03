import { spawn } from 'node:child_process';
import { chmod, mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { baseChildEnv } from './accounts.js';
import {
  formatAppRule,
  McpServerInputSchema,
  mcpSecrets,
  parseAppRule,
  resolveMcpServerInput,
  type McpServerConfig,
  type McpServerInput,
} from './capabilities.js';
import { killTree } from './proc.js';
import { MASK, type Redactor } from './redact.js';

export class McpStoreError extends Error {
  constructor(
    readonly code: string,
    readonly statusCode: number,
    message: string,
  ) {
    super(message);
  }
}

export type McpServerView =
  | {
      name: string;
      source: 'env' | 'runtime';
      type: 'http';
      url: string;
      apps: string[];
      headers: Record<string, string>;
      bearerConfigured: boolean;
      bearerSource?: 'inline' | 'env' | 'file';
      createdAt?: string;
      updatedAt?: string;
    }
  | {
      name: string;
      source: 'env' | 'runtime';
      type: 'stdio';
      command: string;
      args: string[];
      env: Record<string, string>;
      apps: string[];
      createdAt?: string;
      updatedAt?: string;
    };

export type McpTestResult = {
  ok: boolean;
  name: string;
  type: 'http' | 'stdio';
  latencyMs: number;
  statusCode?: number;
  protocolVersion?: string;
  serverInfo?: { name?: string; version?: string };
  toolCount?: number;
  tools?: string[];
  error?: string;
};

type StoredMcpRecord = {
  name: string;
  type: 'http' | 'stdio';
  url?: string;
  headers?: Record<string, string>;
  bearerToken?: string;
  bearerTokenEnv?: string;
  bearerTokenFile?: string;
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  apps: string[];
  createdAt: string;
  updatedAt: string;
};

const StoredMcpFileSchema = z.object({
  version: z.literal(1).default(1),
  servers: z.array(
    McpServerInputSchema.extend({
      apps: z.array(z.string()).default(['*']),
      createdAt: z.string(),
      updatedAt: z.string(),
    }),
  ),
});

const McpServerPatchSchema = z.object({
  type: z.enum(['http', 'stdio']).optional(),
  url: z.string().trim().min(1).optional(),
  headers: z.record(z.string().min(1), z.string()).nullable().optional(),
  bearerToken: z.string().min(1).nullable().optional(),
  bearerTokenEnv: z.string().min(1).nullable().optional(),
  bearerTokenFile: z.string().min(1).nullable().optional(),
  command: z.string().trim().min(1).optional(),
  args: z.array(z.string()).nullable().optional(),
  env: z.record(z.string().min(1), z.string()).nullable().optional(),
  apps: z.union([z.string(), z.array(z.string())]).optional(),
});

export type McpStoreOptions = {
  file: string;
  envServers?: McpServerConfig[];
  redactor?: Redactor;
  env?: NodeJS.ProcessEnv;
  testTimeoutMs?: number;
};

/**
 * Runtime registry of MCP servers persisted on the gateway data volume (<FILES_DIR>/.gateway/mcp-servers.json),
 * merged with read-only env-configured servers (AGY_MCP_SERVERS / AGY_MCP_SERVERS_FILE).
 */
export class McpStore {
  private readonly envServers = new Map<string, McpServerConfig>();
  private readonly runtime = new Map<string, { stored: StoredMcpRecord; resolved: McpServerConfig | null }>();
  private writeQueue: Promise<void> = Promise.resolve();
  private readonly env: NodeJS.ProcessEnv;
  private readonly testTimeoutMs: number;

  constructor(private readonly opts: McpStoreOptions) {
    this.env = opts.env ?? process.env;
    this.testTimeoutMs = opts.testTimeoutMs ?? 10_000;
    for (const s of opts.envServers ?? []) {
      this.envServers.set(s.name, s);
    }
    if (opts.redactor && this.envServers.size > 0) {
      opts.redactor.addSecrets(mcpSecrets([...this.envServers.values()]));
    }
  }

  async init(): Promise<void> {
    let raw: string;
    try {
      raw = await readFile(this.opts.file, 'utf8');
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return;
      throw err;
    }
    const parsed = StoredMcpFileSchema.parse(JSON.parse(raw));
    this.runtime.clear();
    const secretsToRegister: McpServerConfig[] = [];
    for (const rec of parsed.servers) {
      if (this.envServers.has(rec.name)) continue;
      const stored = toStoredRecord(rec, rec.createdAt, rec.updatedAt);
      let resolved: McpServerConfig | null = null;
      try {
        resolved = resolveMcpServerInput(stored, this.env);
        secretsToRegister.push(resolved);
      } catch {
        // Keep stored record so admin can inspect/fix/delete it even if an env var disappeared across restart.
        resolved = null;
      }
      this.runtime.set(rec.name, { stored, resolved });
    }
    if (this.opts.redactor && secretsToRegister.length > 0) {
      this.opts.redactor.addSecrets(mcpSecrets(secretsToRegister));
    }
  }

  /** Effective MCP server configs passed to agy runs (env + resolved runtime servers). */
  configs(): McpServerConfig[] {
    const out: McpServerConfig[] = [...this.envServers.values()];
    for (const { resolved } of this.runtime.values()) {
      if (resolved) out.push(resolved);
    }
    return out;
  }

  list(): McpServerView[] {
    const out: McpServerView[] = [];
    for (const s of this.envServers.values()) out.push(viewFromConfig(s, 'env'));
    for (const entry of this.runtime.values()) out.push(viewFromRuntime(entry.stored, entry.resolved));
    return out.sort((a, b) => a.name.localeCompare(b.name));
  }

  get(name: string): McpServerView | null {
    const envCfg = this.envServers.get(name);
    if (envCfg) return viewFromConfig(envCfg, 'env');
    const rt = this.runtime.get(name);
    return rt ? viewFromRuntime(rt.stored, rt.resolved) : null;
  }

  async add(rawInput: unknown): Promise<McpServerView> {
    const input = McpServerInputSchema.parse(rawInput);
    if (this.envServers.has(input.name) || this.runtime.has(input.name)) {
      throw new McpStoreError('mcp_exists', 409, `MCP server "${input.name}" already exists`);
    }
    const resolved = this.resolveOrBadRequest(input);
    const now = new Date().toISOString();
    const stored = toStoredRecord(input, now, now);
    this.registerSecrets(input, resolved);
    this.runtime.set(input.name, { stored, resolved });
    await this.persist();
    return viewFromRuntime(stored, resolved);
  }

  async update(name: string, rawPatch: unknown, replace = false): Promise<McpServerView> {
    if (this.envServers.has(name)) {
      throw new McpStoreError('env_managed', 409, `MCP server "${name}" is configured by environment variable and cannot be modified via the admin API`);
    }
    const existing = this.runtime.get(name);
    if (!existing) throw new McpStoreError('not_found', 404, `unknown MCP server "${name}"`);

    let nextInput: McpServerInput;
    if (replace) {
      const obj = rawPatch && typeof rawPatch === 'object' ? { ...(rawPatch as Record<string, unknown>), name } : rawPatch;
      nextInput = McpServerInputSchema.parse(obj);
    } else {
      const patch = McpServerPatchSchema.parse(rawPatch ?? {});
      const prev = existing.stored;
      const nextType = patch.type ?? prev.type;
      const switchingType = nextType !== prev.type;
      const hasNewBearer = patch.bearerToken !== undefined || patch.bearerTokenEnv !== undefined || patch.bearerTokenFile !== undefined;
      const bearerFields = switchingType && !hasNewBearer
        ? {}
        : hasNewBearer
          ? {
              ...(typeof patch.bearerToken === 'string' ? { bearerToken: patch.bearerToken } : {}),
              ...(typeof patch.bearerTokenEnv === 'string' ? { bearerTokenEnv: patch.bearerTokenEnv } : {}),
              ...(typeof patch.bearerTokenFile === 'string' ? { bearerTokenFile: patch.bearerTokenFile } : {}),
            }
          : {
              ...(prev.bearerToken ? { bearerToken: prev.bearerToken } : {}),
              ...(prev.bearerTokenEnv ? { bearerTokenEnv: prev.bearerTokenEnv } : {}),
              ...(prev.bearerTokenFile ? { bearerTokenFile: prev.bearerTokenFile } : {}),
            };

      const candidate =
        nextType === 'http'
          ? {
              name,
              type: 'http' as const,
              url: patch.url ?? (switchingType ? undefined : prev.url),
              headers: patch.headers === null ? undefined : (patch.headers ?? (switchingType ? undefined : prev.headers)),
              ...bearerFields,
              apps: patch.apps ?? prev.apps,
            }
          : {
              name,
              type: 'stdio' as const,
              command: patch.command ?? (switchingType ? undefined : prev.command),
              args: patch.args === null ? undefined : (patch.args ?? (switchingType ? undefined : prev.args)),
              env: patch.env === null ? undefined : (patch.env ?? (switchingType ? undefined : prev.env)),
              apps: patch.apps ?? prev.apps,
            };
      nextInput = McpServerInputSchema.parse(candidate);
    }

    const resolved = this.resolveOrBadRequest(nextInput);
    const stored = toStoredRecord(nextInput, existing.stored.createdAt, new Date().toISOString());
    this.registerSecrets(nextInput, resolved);
    this.runtime.set(name, { stored, resolved });
    await this.persist();
    return viewFromRuntime(stored, resolved);
  }

  async remove(name: string): Promise<void> {
    if (this.envServers.has(name)) {
      throw new McpStoreError('env_managed', 409, `MCP server "${name}" is configured by environment variable and cannot be removed via the admin API`);
    }
    if (!this.runtime.has(name)) throw new McpStoreError('not_found', 404, `unknown MCP server "${name}"`);
    this.runtime.delete(name);
    await this.persist();
  }

  async testConnect(target: string | unknown): Promise<McpTestResult> {
    let cfg: McpServerConfig;
    if (typeof target === 'string') {
      const envCfg = this.envServers.get(target);
      if (envCfg) cfg = envCfg;
      else {
        const rt = this.runtime.get(target);
        if (!rt) throw new McpStoreError('not_found', 404, `unknown MCP server "${target}"`);
        cfg = rt.resolved ?? this.resolveOrBadRequest(rt.stored);
      }
    } else {
      const obj = target && typeof target === 'object' && !('name' in target) ? { ...(target as Record<string, unknown>), name: 'test-probe' } : target;
      const input = McpServerInputSchema.parse(obj);
      cfg = this.resolveOrBadRequest(input);
      this.registerSecrets(input, cfg);
    }
    return cfg.type === 'http' ? probeHttpMcp(cfg, this.testTimeoutMs, this.opts.redactor) : probeStdioMcp(cfg, this.testTimeoutMs, this.opts.redactor);
  }

  private resolveOrBadRequest(input: McpServerInput): McpServerConfig {
    try {
      return resolveMcpServerInput(input, this.env);
    } catch (err) {
      throw new McpStoreError('invalid_mcp_config', 400, (err as Error).message);
    }
  }

  private registerSecrets(input: McpServerInput, resolved: McpServerConfig): void {
    if (!this.opts.redactor) return;
    const raw = [...mcpSecrets([resolved])];
    if (input.bearerToken) raw.push(input.bearerToken.trim());
    for (const v of Object.values(input.headers ?? {})) raw.push(v);
    for (const v of Object.values(input.env ?? {})) raw.push(v);
    this.opts.redactor.addSecrets(raw);
  }

  private persist(): Promise<void> {
    const run = this.writeQueue.then(async () => {
      await mkdir(path.dirname(this.opts.file), { recursive: true });
      const payload = JSON.stringify({ version: 1, servers: [...this.runtime.values()].map((e) => e.stored) }, null, 2);
      const tmp = `${this.opts.file}.${process.pid}.tmp`;
      await writeFile(tmp, payload, { mode: 0o600 });
      await rename(tmp, this.opts.file);
      await chmod(this.opts.file, 0o600).catch(() => undefined);
    });
    this.writeQueue = run.catch(() => undefined);
    return run;
  }
}

function toStoredRecord(input: McpServerInput, createdAt: string, updatedAt: string): StoredMcpRecord {
  const apps = formatAppRule(parseAppRule(input.apps, '*'));
  return {
    name: input.name,
    type: input.type,
    ...(input.url !== undefined ? { url: input.url } : {}),
    ...(input.headers !== undefined ? { headers: input.headers } : {}),
    ...(input.bearerToken !== undefined ? { bearerToken: input.bearerToken } : {}),
    ...(input.bearerTokenEnv !== undefined ? { bearerTokenEnv: input.bearerTokenEnv } : {}),
    ...(input.bearerTokenFile !== undefined ? { bearerTokenFile: input.bearerTokenFile } : {}),
    ...(input.command !== undefined ? { command: input.command } : {}),
    ...(input.args !== undefined ? { args: input.args } : {}),
    ...(input.env !== undefined ? { env: input.env } : {}),
    apps,
    createdAt,
    updatedAt,
  };
}

function maskRecord(entries: { name: string }[] | Record<string, string> | undefined): Record<string, string> {
  if (!entries) return {};
  if (Array.isArray(entries)) return Object.fromEntries(entries.map((e) => [e.name, MASK]));
  return Object.fromEntries(Object.keys(entries).map((k) => [k, MASK]));
}

function viewFromConfig(cfg: McpServerConfig, source: 'env' | 'runtime'): McpServerView {
  const apps = formatAppRule(cfg.apps);
  if (cfg.type === 'http') {
    const bearerConfigured = cfg.headers.some((h) => h.name.toLowerCase() === 'authorization');
    return {
      name: cfg.name,
      source,
      type: 'http',
      url: cfg.url,
      apps,
      headers: maskRecord(cfg.headers),
      bearerConfigured,
    };
  }
  return {
    name: cfg.name,
    source,
    type: 'stdio',
    command: cfg.command,
    args: cfg.args,
    env: maskRecord(cfg.env),
    apps,
  };
}

function viewFromRuntime(stored: StoredMcpRecord, resolved: McpServerConfig | null): McpServerView {
  const apps = stored.apps;
  if (stored.type === 'http') {
    const headers = resolved?.type === 'http' ? maskRecord(resolved.headers) : maskRecord(stored.headers);
    const bearerSource = stored.bearerToken ? 'inline' : stored.bearerTokenEnv ? 'env' : stored.bearerTokenFile ? 'file' : undefined;
    const bearerConfigured = Boolean(bearerSource) || Object.keys(headers).some((k) => k.toLowerCase() === 'authorization');
    if (bearerSource && !Object.keys(headers).some((k) => k.toLowerCase() === 'authorization')) {
      headers.Authorization = MASK;
    }
    return {
      name: stored.name,
      source: 'runtime',
      type: 'http',
      url: resolved?.type === 'http' ? resolved.url : (stored.url ?? ''),
      apps,
      headers,
      bearerConfigured,
      ...(bearerSource ? { bearerSource } : {}),
      createdAt: stored.createdAt,
      updatedAt: stored.updatedAt,
    };
  }
  return {
    name: stored.name,
    source: 'runtime',
    type: 'stdio',
    command: stored.command ?? '',
    args: stored.args ?? [],
    env: resolved?.type === 'stdio' ? maskRecord(resolved.env) : maskRecord(stored.env),
    apps,
    createdAt: stored.createdAt,
    updatedAt: stored.updatedAt,
  };
}

async function probeHttpMcp(cfg: Extract<McpServerConfig, { type: 'http' }>, timeoutMs: number, redactor?: Redactor): Promise<McpTestResult> {
  const started = Date.now();
  const redact = (s: string) => (redactor ? redactor.redact(s) : s);
  const baseHeaders: Record<string, string> = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
  };
  for (const h of cfg.headers) baseHeaders[h.name] = h.value;

  const rpc = async (id: number | null, method: string, params: Record<string, unknown>, sessionId?: string | null) => {
    const headers = { ...baseHeaders, ...(sessionId ? { 'mcp-session-id': sessionId } : {}) };
    const body = JSON.stringify({ jsonrpc: '2.0', ...(id !== null ? { id } : {}), method, params });
    const res = await fetch(cfg.url, { method: 'POST', headers, body, signal: AbortSignal.timeout(timeoutMs) });
    const respSession = res.headers.get('mcp-session-id');
    const ct = res.headers.get('content-type') ?? '';
    const text = await readTextLimited(res, 1024 * 1024);
    return { status: res.status, ok: res.ok, sessionId: respSession, ct, text };
  };

  try {
    const init = await rpc(1, 'initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'agy-gateway', version: '1' },
    });
    if (!init.ok) {
      return { ok: false, name: cfg.name, type: 'http', latencyMs: Date.now() - started, statusCode: init.status, error: redact(`HTTP ${init.status}: ${init.text.slice(0, 300)}`) };
    }
    const initMsg = extractJsonRpc(init.text, init.ct, 1);
    if (!initMsg) {
      return { ok: false, name: cfg.name, type: 'http', latencyMs: Date.now() - started, statusCode: init.status, error: 'server did not return a valid JSON-RPC initialize response' };
    }
    if (initMsg.error) {
      return { ok: false, name: cfg.name, type: 'http', latencyMs: Date.now() - started, statusCode: init.status, error: redact(String((initMsg.error as { message?: unknown }).message ?? 'JSON-RPC error')) };
    }
    const result = (initMsg.result ?? {}) as { protocolVersion?: unknown; serverInfo?: { name?: unknown; version?: unknown } };

    // Best-effort initialized + tools/list
    let tools: string[] | undefined;
    try {
      await rpc(null, 'notifications/initialized', {}, init.sessionId);
      const listed = await rpc(2, 'tools/list', {}, init.sessionId);
      if (listed.ok) {
        const listMsg = extractJsonRpc(listed.text, listed.ct, 2);
        const rawTools = (listMsg?.result as { tools?: unknown } | undefined)?.tools;
        if (Array.isArray(rawTools)) {
          tools = rawTools.map((t) => (t && typeof t === 'object' && typeof (t as { name?: unknown }).name === 'string' ? (t as { name: string }).name : '')).filter(Boolean).slice(0, 100);
        }
      }
    } catch {
      // Optional tools/list failure does not fail initialize health check
    }

    return {
      ok: true,
      name: cfg.name,
      type: 'http',
      latencyMs: Date.now() - started,
      ...(typeof result.protocolVersion === 'string' ? { protocolVersion: result.protocolVersion } : {}),
      ...(result.serverInfo && typeof result.serverInfo === 'object'
        ? {
            serverInfo: {
              ...(typeof result.serverInfo.name === 'string' ? { name: result.serverInfo.name } : {}),
              ...(typeof result.serverInfo.version === 'string' ? { version: result.serverInfo.version } : {}),
            },
          }
        : {}),
      ...(tools ? { toolCount: tools.length, tools } : {}),
    };
  } catch (err) {
    return { ok: false, name: cfg.name, type: 'http', latencyMs: Date.now() - started, error: redact((err as Error).message) };
  }
}

async function readTextLimited(res: Response, maxBytes: number): Promise<string> {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const b = Buffer.from(value);
      const room = maxBytes - total;
      if (room <= 0) break;
      chunks.push(b.length > room ? b.subarray(0, room) : b);
      total += Math.min(b.length, room);
      if (total >= maxBytes) break;
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function extractJsonRpc(text: string, contentType: string, id: number): Record<string, unknown> | null {
  const candidates: string[] = [];
  if (contentType.includes('text/event-stream') || text.includes('\ndata:') || text.startsWith('data:')) {
    for (const line of text.split(/\r?\n/)) {
      if (line.startsWith('data:')) candidates.push(line.slice(5).trim());
    }
  } else {
    candidates.push(text.trim());
  }
  for (const c of candidates) {
    if (!c) continue;
    try {
      const obj = JSON.parse(c) as Record<string, unknown>;
      if (obj && typeof obj === 'object' && obj.id === id) return obj;
    } catch {
      // ignore non-JSON SSE lines
    }
  }
  return null;
}

async function probeStdioMcp(cfg: Extract<McpServerConfig, { type: 'stdio' }>, timeoutMs: number, redactor?: Redactor): Promise<McpTestResult> {
  const started = Date.now();
  const redact = (s: string) => (redactor ? redactor.redact(s) : s);
  const childEnv: NodeJS.ProcessEnv = { ...baseChildEnv() };
  for (const e of cfg.env) childEnv[e.name] = e.value;

  const child = spawn(cfg.command, cfg.args, {
    env: childEnv,
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
    detached: process.platform !== 'win32',
  });

  let stderr = '';
  child.stderr?.setEncoding('utf8').on('data', (d: string) => {
    if (stderr.length < 1024) stderr += d.slice(0, 1024 - stderr.length);
  });

  const waiters = new Map<number, (msg: Record<string, unknown>) => void>();
  let buf = '';
  child.stdout?.setEncoding('utf8').on('data', (d: string) => {
    buf += d;
    for (let i = buf.indexOf('\n'); i >= 0; i = buf.indexOf('\n')) {
      const line = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (!line) continue;
      try {
        const msg = JSON.parse(line) as Record<string, unknown>;
        if (typeof msg.id === 'number') {
          const fn = waiters.get(msg.id);
          if (fn) {
            waiters.delete(msg.id);
            fn(msg);
          }
        }
      } catch {
        // ignore non-JSON stdout
      }
    }
  });

  const rpc = (id: number, method: string, params: Record<string, unknown>, ms: number) =>
    new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        waiters.delete(id);
        reject(new Error(`stdio MCP "${cfg.name}" timed out waiting for ${method}`));
      }, ms);
      const cleanup = () => {
        clearTimeout(timer);
        waiters.delete(id);
        child.removeListener('exit', onExit);
        child.removeListener('error', onError);
      };
      const onExit = (code: number | null, signal: string | null) => {
        cleanup();
        reject(new Error(`stdio MCP "${cfg.name}" exited (${code ?? signal})${stderr.trim() ? `: ${stderr.trim()}` : ''}`));
      };
      const onError = (err: Error) => {
        cleanup();
        reject(err);
      };
      child.once('exit', onExit);
      child.once('error', onError);
      waiters.set(id, (msg) => {
        cleanup();
        resolve(msg);
      });
      child.stdin?.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });

  try {
    const initMsg = await rpc(
      1,
      'initialize',
      { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'agy-gateway', version: '1' } },
      timeoutMs,
    );
    if (initMsg.error) {
      return { ok: false, name: cfg.name, type: 'stdio', latencyMs: Date.now() - started, error: redact(String((initMsg.error as { message?: unknown }).message ?? 'JSON-RPC error')) };
    }
    const result = (initMsg.result ?? {}) as { protocolVersion?: unknown; serverInfo?: { name?: unknown; version?: unknown } };

    let tools: string[] | undefined;
    try {
      child.stdin?.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} })}\n`);
      const listMsg = await rpc(2, 'tools/list', {}, Math.min(2000, timeoutMs));
      const rawTools = (listMsg.result as { tools?: unknown } | undefined)?.tools;
      if (Array.isArray(rawTools)) {
        tools = rawTools.map((t) => (t && typeof t === 'object' && typeof (t as { name?: unknown }).name === 'string' ? (t as { name: string }).name : '')).filter(Boolean).slice(0, 100);
      }
    } catch {
      // Optional tools/list
    }

    return {
      ok: true,
      name: cfg.name,
      type: 'stdio',
      latencyMs: Date.now() - started,
      ...(typeof result.protocolVersion === 'string' ? { protocolVersion: result.protocolVersion } : {}),
      ...(result.serverInfo && typeof result.serverInfo === 'object'
        ? {
            serverInfo: {
              ...(typeof result.serverInfo.name === 'string' ? { name: result.serverInfo.name } : {}),
              ...(typeof result.serverInfo.version === 'string' ? { version: result.serverInfo.version } : {}),
            },
          }
        : {}),
      ...(tools ? { toolCount: tools.length, tools } : {}),
    };
  } catch (err) {
    return { ok: false, name: cfg.name, type: 'stdio', latencyMs: Date.now() - started, error: redact((err as Error).message) };
  } finally {
    try {
      killTree(child, 'SIGKILL');
    } catch {
      // already gone
    }
  }
}
