import { spawn } from 'node:child_process';
import { chmod, mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { baseChildEnv } from './accounts.js';
import {
  formatAppRule,
  matchesAppRule,
  McpServerInputSchema,
  mcpSecrets,
  parseAppRule,
  resolveMcpServerInput,
  type McpServerConfig,
  type McpServerInput,
} from './capabilities.js';
import { killTree } from './proc.js';
import { MASK, type Redactor } from './redact.js';
import { ssrfSafeFetch, validatePublicUrl, type LookupFn } from './ssrf.js';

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
      enabled: boolean;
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
      enabled: boolean;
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

export type McpCallResult = {
  ok: boolean;
  server: string;
  tool: string;
  isError?: boolean;
  text?: string;
  content?: unknown;
  error?: string;
};

export type AppMcpPolicy = {
  allowStdio?: boolean;
  blockedHosts?: string[];
  lookup?: LookupFn;
  /** Testing only: allow localhost/private targets when explicitly false. */
  blockInternal?: boolean;
  callTimeoutMs?: number;
};

type StoredMcpRecord = {
  name: string;
  type: 'http' | 'stdio';
  enabled: boolean;
  managedBy?: 'admin' | 'agent';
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
      enabled: z.boolean().default(true),
      managedBy: z.enum(['admin', 'agent']).optional(),
      createdAt: z.string(),
      updatedAt: z.string(),
    }),
  ),
});

const McpServerPatchSchema = z.object({
  type: z.enum(['http', 'stdio']).optional(),
  enabled: z.boolean().optional(),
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
  private _revision = 0;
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

  /** Monotonic revision incremented on every store load or mutation. */
  get revision(): number {
    return this._revision;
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
      const stored = toStoredRecord(rec, rec.createdAt, rec.updatedAt, rec.managedBy);
      let resolved: McpServerConfig | null = null;
      try {
        resolved = resolveMcpServerInput(stored, stored.managedBy === 'agent' ? {} : this.env);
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
    this._revision++;
  }

  /** Effective enabled MCP server configs passed to agy runs (env + resolved runtime servers). */
  configs(): McpServerConfig[] {
    const out: McpServerConfig[] = [...this.envServers.values()];
    for (const { stored, resolved } of this.runtime.values()) {
      if (resolved && stored.enabled !== false) out.push(resolved);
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
    const resolved = this.resolveOrBadRequest(input, this.env);
    const now = new Date().toISOString();
    const stored = toStoredRecord(input, now, now, 'admin');
    this.registerSecrets(input, resolved);
    this.runtime.set(input.name, { stored, resolved });
    this._revision++;
    await this.persist();
    return viewFromRuntime(stored, resolved);
  }

  async update(name: string, rawPatch: unknown, replace = false): Promise<McpServerView> {
    if (this.envServers.has(name)) {
      throw new McpStoreError('env_managed', 409, `MCP server "${name}" is configured by environment variable and cannot be modified via the admin API`);
    }
    const existing = this.runtime.get(name);
    if (!existing) throw new McpStoreError('not_found', 404, `unknown MCP server "${name}"`);

    const nextInput = buildMergedInput(name, existing.stored, rawPatch, replace);
    const resolved = this.resolveOrBadRequest(nextInput, this.env);
    const stored = toStoredRecord(nextInput, existing.stored.createdAt, new Date().toISOString(), 'admin');
    this.registerSecrets(nextInput, resolved);
    this.runtime.set(name, { stored, resolved });
    this._revision++;
    await this.persist();
    return viewFromRuntime(stored, resolved);
  }

  async remove(name: string): Promise<void> {
    if (this.envServers.has(name)) {
      throw new McpStoreError('env_managed', 409, `MCP server "${name}" is configured by environment variable and cannot be removed via the admin API`);
    }
    if (!this.runtime.has(name)) throw new McpStoreError('not_found', 404, `unknown MCP server "${name}"`);
    this.runtime.delete(name);
    this._revision++;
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
        cfg = rt.resolved ?? this.resolveOrBadRequest(rt.stored, rt.stored.managedBy === 'agent' ? {} : this.env);
      }
    } else {
      const obj = target && typeof target === 'object' && !('name' in target) ? { ...(target as Record<string, unknown>), name: 'test-probe' } : target;
      const input = McpServerInputSchema.parse(obj);
      cfg = this.resolveOrBadRequest(input, this.env);
      this.registerSecrets(input, cfg);
    }
    return cfg.type === 'http'
      ? probeHttpMcp(cfg, this.testTimeoutMs, this.opts.redactor)
      : probeStdioMcp(cfg, this.testTimeoutMs, this.opts.redactor);
  }

  // ---- app-scoped self-management for agy ----

  listForApp(app: string): McpServerView[] {
    return this.list().filter((s) => matchesAppRule(parseAppRule(s.apps, '*'), app));
  }

  getForApp(app: string, name: string): McpServerView | null {
    const view = this.get(name);
    if (!view || !matchesAppRule(parseAppRule(view.apps, '*'), app)) return null;
    return view;
  }

  async addForApp(app: string, rawInput: unknown, policy: AppMcpPolicy = {}): Promise<McpServerView> {
    const input = McpServerInputSchema.parse(rawInput);
    const scopedApps = assertAgentAppScope(app, input.apps);
    await assertAgentSafeInput(input, policy);
    if (this.envServers.has(input.name) || this.runtime.has(input.name)) {
      throw new McpStoreError('mcp_exists', 409, `MCP server "${input.name}" already exists`);
    }
    const scopedInput: McpServerInput = { ...input, apps: scopedApps };
    const resolved = this.resolveOrBadRequest(scopedInput, {});
    const now = new Date().toISOString();
    const stored = toStoredRecord(scopedInput, now, now, 'agent');
    this.registerSecrets(scopedInput, resolved);
    this.runtime.set(input.name, { stored, resolved });
    this._revision++;
    await this.persist();
    return viewFromRuntime(stored, resolved);
  }

  async updateForApp(app: string, name: string, rawPatch: unknown, policy: AppMcpPolicy = {}): Promise<McpServerView> {
    const existing = this.requireAppOwnedRuntime(app, name);
    const patch = McpServerPatchSchema.parse(rawPatch ?? {});
    if (patch.apps !== undefined) assertAgentAppScope(app, patch.apps);

    // Toggling enabled alone preserves admin-managed credentials/env refs without leaking or altering them.
    const onlyEnabled =
      patch.enabled !== undefined &&
      patch.type === undefined &&
      patch.url === undefined &&
      patch.headers === undefined &&
      patch.bearerToken === undefined &&
      patch.bearerTokenEnv === undefined &&
      patch.bearerTokenFile === undefined &&
      patch.command === undefined &&
      patch.args === undefined &&
      patch.env === undefined;
    if (onlyEnabled) {
      return this.setEnabledForApp(app, name, patch.enabled!);
    }

    // Never allow an agent to redirect an admin-configured secret to a new URL/type.
    const prev = existing.stored;
    const isAdminRecord = prev.managedBy !== 'agent';
    if (isAdminRecord) {
      throw new McpStoreError('admin_managed', 403, `MCP server "${name}" was configured by an administrator and can only be enabled/disabled or removed by the agent`);
    }

    const nextInput = buildMergedInput(name, prev, { ...patch, apps: [app.toLowerCase()] }, false);
    await assertAgentSafeInput(nextInput, policy);
    const resolved = this.resolveOrBadRequest(nextInput, {});
    const stored = toStoredRecord(nextInput, prev.createdAt, new Date().toISOString(), 'agent');
    this.registerSecrets(nextInput, resolved);
    this.runtime.set(name, { stored, resolved });
    this._revision++;
    await this.persist();
    return viewFromRuntime(stored, resolved);
  }

  async setEnabledForApp(app: string, name: string, enabled: boolean): Promise<McpServerView> {
    const existing = this.requireAppOwnedRuntime(app, name);
    const prev = existing.stored;
    const nextStored: StoredMcpRecord = { ...prev, enabled, updatedAt: new Date().toISOString() };
    const envObj = prev.managedBy === 'agent' ? {} : this.env;
    const resolved = this.resolveOrBadRequest(nextStored, envObj);
    this.runtime.set(name, { stored: nextStored, resolved });
    this._revision++;
    await this.persist();
    return viewFromRuntime(nextStored, resolved);
  }

  async removeForApp(app: string, name: string): Promise<void> {
    this.requireAppOwnedRuntime(app, name);
    this.runtime.delete(name);
    this._revision++;
    await this.persist();
  }

  async testForApp(app: string, target: string | unknown, policy: AppMcpPolicy = {}, allowInline = false): Promise<McpTestResult> {
    const timeoutMs = policy.callTimeoutMs ?? this.testTimeoutMs;
    let cfg: McpServerConfig;
    let ssrfOpts: AppMcpPolicy | undefined;

    if (typeof target === 'string') {
      const found = this.resolveAppTarget(app, target, false);
      cfg = found.cfg;
      ssrfOpts = found.managedBy === 'agent' ? policy : undefined;
    } else {
      if (!allowInline) {
        throw new McpStoreError('forbidden', 403, 'inline MCP server testing requires mcpManage capability');
      }
      const obj = target && typeof target === 'object' && !('name' in target) ? { ...(target as Record<string, unknown>), name: 'test-probe' } : target;
      const input = McpServerInputSchema.parse(obj);
      await assertAgentSafeInput(input, policy);
      cfg = this.resolveOrBadRequest(input, {});
      this.registerSecrets(input, cfg);
      ssrfOpts = policy;
    }

    return cfg.type === 'http'
      ? probeHttpMcp(cfg, timeoutMs, this.opts.redactor, ssrfOpts)
      : probeStdioMcp(cfg, timeoutMs, this.opts.redactor);
  }

  async callToolForApp(
    app: string,
    serverName: string,
    toolName: string,
    args: Record<string, unknown> = {},
    policy: AppMcpPolicy = {},
  ): Promise<McpCallResult> {
    const timeoutMs = policy.callTimeoutMs ?? this.testTimeoutMs;
    const found = this.resolveAppTarget(app, serverName, true);
    const ssrfOpts = found.managedBy === 'agent' ? policy : undefined;
    return found.cfg.type === 'http'
      ? callHttpMcp(found.cfg, toolName, args, timeoutMs, this.opts.redactor, ssrfOpts)
      : callStdioMcp(found.cfg, toolName, args, timeoutMs, this.opts.redactor);
  }

  private requireAppOwnedRuntime(app: string, name: string): { stored: StoredMcpRecord; resolved: McpServerConfig | null } {
    const envCfg = this.envServers.get(name);
    if (envCfg) {
      if (!matchesAppRule(envCfg.apps, app)) throw new McpStoreError('not_found', 404, `unknown MCP server "${name}"`);
      throw new McpStoreError('env_managed', 409, `MCP server "${name}" is configured by environment variable and cannot be modified`);
    }
    const existing = this.runtime.get(name);
    if (!existing) throw new McpStoreError('not_found', 404, `unknown MCP server "${name}"`);
    const rule = parseAppRule(existing.stored.apps, '*');
    if (!matchesAppRule(rule, app)) throw new McpStoreError('not_found', 404, `unknown MCP server "${name}"`);
    if (rule === '*' || rule.size !== 1 || !rule.has(app.toLowerCase())) {
      throw new McpStoreError('shared_mcp_server', 403, `MCP server "${name}" is shared across multiple apps and can only be modified by an admin`);
    }
    return existing;
  }

  private resolveAppTarget(app: string, name: string, requireEnabled: boolean): { cfg: McpServerConfig; managedBy: 'admin' | 'agent' } {
    const envCfg = this.envServers.get(name);
    if (envCfg) {
      if (!matchesAppRule(envCfg.apps, app)) throw new McpStoreError('not_found', 404, `unknown MCP server "${name}"`);
      return { cfg: envCfg, managedBy: 'admin' };
    }
    const rt = this.runtime.get(name);
    if (!rt || !matchesAppRule(parseAppRule(rt.stored.apps, '*'), app)) {
      throw new McpStoreError('not_found', 404, `unknown MCP server "${name}"`);
    }
    if (requireEnabled && rt.stored.enabled === false) {
      throw new McpStoreError('mcp_disabled', 409, `MCP server "${name}" is disabled`);
    }
    const managedBy = rt.stored.managedBy ?? 'admin';
    const cfg = rt.resolved ?? this.resolveOrBadRequest(rt.stored, managedBy === 'agent' ? {} : this.env);
    return { cfg, managedBy };
  }

  private resolveOrBadRequest(input: McpServerInput, env: NodeJS.ProcessEnv): McpServerConfig {
    try {
      return resolveMcpServerInput(input, env);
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

function buildMergedInput(name: string, prev: StoredMcpRecord, rawPatch: unknown, replace: boolean): McpServerInput {
  if (replace) {
    const obj = rawPatch && typeof rawPatch === 'object' ? { ...(rawPatch as Record<string, unknown>), name } : rawPatch;
    return McpServerInputSchema.parse(obj);
  }
  const patch = McpServerPatchSchema.parse(rawPatch ?? {});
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
          enabled: patch.enabled ?? prev.enabled ?? true,
          url: patch.url ?? (switchingType ? undefined : prev.url),
          headers: patch.headers === null ? undefined : (patch.headers ?? (switchingType ? undefined : prev.headers)),
          ...bearerFields,
          apps: patch.apps ?? prev.apps,
        }
      : {
          name,
          type: 'stdio' as const,
          enabled: patch.enabled ?? prev.enabled ?? true,
          command: patch.command ?? (switchingType ? undefined : prev.command),
          args: patch.args === null ? undefined : (patch.args ?? (switchingType ? undefined : prev.args)),
          env: patch.env === null ? undefined : (patch.env ?? (switchingType ? undefined : prev.env)),
          apps: patch.apps ?? prev.apps,
        };
  return McpServerInputSchema.parse(candidate);
}

const ENV_INTERP_RE = /\$\{[A-Za-z_][A-Za-z0-9_]*\}/;

function assertAgentAppScope(app: string, rawApps: string | string[] | undefined): string[] {
  const self = app.toLowerCase();
  if (rawApps === undefined) return [self];
  const rule = parseAppRule(rawApps, self);
  if (rule === '*' || rule.size !== 1 || !rule.has(self)) {
    throw new McpStoreError('forbidden_apps', 403, `agent-managed MCP servers can only be scoped to app "${self}"`);
  }
  return [self];
}

async function assertAgentSafeInput(input: McpServerInput, policy: AppMcpPolicy): Promise<void> {
  if (input.bearerTokenEnv || input.bearerTokenFile) {
    throw new McpStoreError('forbidden_secret_source', 403, 'agent-managed MCP servers cannot reference host environment variables or files (bearerTokenEnv / bearerTokenFile)');
  }
  const fieldsToCheck: string[] = [
    ...(input.url ? [input.url] : []),
    ...Object.values(input.headers ?? {}),
    ...Object.values(input.env ?? {}),
    ...(input.command ? [input.command] : []),
    ...(input.args ?? []),
  ];
  if (fieldsToCheck.some((v) => ENV_INTERP_RE.test(v))) {
    throw new McpStoreError('forbidden_secret_source', 403, 'agent-managed MCP servers cannot interpolate host environment variables (${VAR})');
  }
  if (input.type === 'stdio') {
    if (!policy.allowStdio) {
      throw new McpStoreError('stdio_disabled', 403, 'stdio MCP servers are disabled for agent self-management; use type "http" or ask an admin');
    }
    return;
  }
  if (!input.url) {
    throw new McpStoreError('invalid_mcp_config', 400, `HTTP MCP server "${input.name}" requires "url"`);
  }
  if (policy.blockInternal !== false) {
    try {
      await validatePublicUrl(input.url, { extraBlockedHosts: policy.blockedHosts, lookup: policy.lookup });
    } catch (err) {
      throw new McpStoreError('invalid_mcp_config', 400, (err as Error).message);
    }
  }
}

function toStoredRecord(input: McpServerInput, createdAt: string, updatedAt: string, managedBy: 'admin' | 'agent' = 'admin'): StoredMcpRecord {
  const apps = formatAppRule(parseAppRule(input.apps, '*'));
  return {
    name: input.name,
    type: input.type,
    enabled: input.enabled ?? true,
    managedBy,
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
  const enabled = cfg.enabled !== false;
  if (cfg.type === 'http') {
    const bearerConfigured = cfg.headers.some((h) => h.name.toLowerCase() === 'authorization');
    return {
      name: cfg.name,
      source,
      enabled,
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
    enabled,
    type: 'stdio',
    command: cfg.command,
    args: cfg.args,
    env: maskRecord(cfg.env),
    apps,
  };
}

function viewFromRuntime(stored: StoredMcpRecord, resolved: McpServerConfig | null): McpServerView {
  const apps = stored.apps;
  const enabled = stored.enabled !== false;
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
      enabled,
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
    enabled,
    type: 'stdio',
    command: stored.command ?? '',
    args: stored.args ?? [],
    env: resolved?.type === 'stdio' ? maskRecord(resolved.env) : maskRecord(stored.env),
    apps,
    createdAt: stored.createdAt,
    updatedAt: stored.updatedAt,
  };
}

type HttpRpcFn = (
  id: number | null,
  method: string,
  params: Record<string, unknown>,
  sessionId?: string | null,
) => Promise<{ status: number; ok: boolean; sessionId: string | null; ct: string; text: string }>;

function createHttpRpc(cfg: Extract<McpServerConfig, { type: 'http' }>, timeoutMs: number, ssrfPolicy?: AppMcpPolicy): HttpRpcFn {
  const baseHeaders: Record<string, string> = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
  };
  for (const h of cfg.headers) baseHeaders[h.name] = h.value;

  return async (id, method, params, sessionId) => {
    const headers = { ...baseHeaders, ...(sessionId ? { 'mcp-session-id': sessionId } : {}) };
    const body = JSON.stringify({ jsonrpc: '2.0', ...(id !== null ? { id } : {}), method, params });
    if (ssrfPolicy) {
      const res = await ssrfSafeFetch(cfg.url, {
        method: 'POST',
        headers,
        body,
        timeoutMs,
        maxBytes: 1024 * 1024,
        extraBlockedHosts: ssrfPolicy.blockedHosts,
        lookup: ssrfPolicy.lookup,
        blockInternal: ssrfPolicy.blockInternal,
      });
      return {
        status: res.status,
        ok: res.status >= 200 && res.status < 300,
        sessionId: res.headers['mcp-session-id'] ?? null,
        ct: res.headers['content-type'] ?? '',
        text: res.body,
      };
    }
    const res = await fetch(cfg.url, { method: 'POST', headers, body, signal: AbortSignal.timeout(timeoutMs) });
    return {
      status: res.status,
      ok: res.ok,
      sessionId: res.headers.get('mcp-session-id'),
      ct: res.headers.get('content-type') ?? '',
      text: await readTextLimited(res, 1024 * 1024),
    };
  };
}

async function probeHttpMcp(
  cfg: Extract<McpServerConfig, { type: 'http' }>,
  timeoutMs: number,
  redactor?: Redactor,
  ssrfPolicy?: AppMcpPolicy,
): Promise<McpTestResult> {
  const started = Date.now();
  const redact = (s: string) => (redactor ? redactor.redact(s) : s);
  const rpc = createHttpRpc(cfg, timeoutMs, ssrfPolicy);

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

async function callHttpMcp(
  cfg: Extract<McpServerConfig, { type: 'http' }>,
  tool: string,
  args: Record<string, unknown>,
  timeoutMs: number,
  redactor?: Redactor,
  ssrfPolicy?: AppMcpPolicy,
): Promise<McpCallResult> {
  const redact = (s: string) => (redactor ? redactor.redact(s) : s);
  const rpc = createHttpRpc(cfg, timeoutMs, ssrfPolicy);
  try {
    const init = await rpc(1, 'initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'agy-gateway', version: '1' },
    });
    if (!init.ok) return { ok: false, server: cfg.name, tool, error: redact(`HTTP ${init.status}: ${init.text.slice(0, 300)}`) };
    const initMsg = extractJsonRpc(init.text, init.ct, 1);
    if (!initMsg) return { ok: false, server: cfg.name, tool, error: 'server did not return a valid JSON-RPC initialize response' };
    if (initMsg.error) return { ok: false, server: cfg.name, tool, error: redact(String((initMsg.error as { message?: unknown }).message ?? 'JSON-RPC error')) };

    await rpc(null, 'notifications/initialized', {}, init.sessionId).catch(() => undefined);
    const call = await rpc(2, 'tools/call', { name: tool, arguments: args }, init.sessionId);
    if (!call.ok) return { ok: false, server: cfg.name, tool, error: redact(`HTTP ${call.status}: ${call.text.slice(0, 300)}`) };
    const callMsg = extractJsonRpc(call.text, call.ct, 2);
    if (!callMsg) return { ok: false, server: cfg.name, tool, error: 'server did not return a valid JSON-RPC tools/call response' };
    return formatToolCallResult(cfg.name, tool, callMsg, redactor);
  } catch (err) {
    return { ok: false, server: cfg.name, tool, error: redact((err as Error).message) };
  }
}

function formatToolCallResult(server: string, tool: string, msg: Record<string, unknown>, redactor?: Redactor): McpCallResult {
  const redact = (s: string) => (redactor ? redactor.redact(s) : s);
  if (msg.error) {
    const errMsg = typeof msg.error === 'object' && msg.error !== null ? (msg.error as { message?: unknown }).message : msg.error;
    return { ok: false, server, tool, error: redact(String(errMsg ?? 'JSON-RPC error')) };
  }
  const result = (msg.result ?? {}) as { isError?: unknown; content?: unknown };
  const safeContent = redactor ? redactor.deep(result.content) : result.content;
  const isError = result.isError === true;
  let text: string | undefined;
  if (Array.isArray(safeContent)) {
    const parts = safeContent
      .map((c) => (c && typeof c === 'object' && typeof (c as { text?: unknown }).text === 'string' ? (c as { text: string }).text : ''))
      .filter(Boolean);
    if (parts.length > 0) text = parts.join('\n');
  }
  return {
    ok: !isError,
    server,
    tool,
    ...(isError ? { isError: true } : {}),
    ...(text !== undefined ? { text } : {}),
    ...(safeContent !== undefined ? { content: safeContent } : {}),
  };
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

async function withStdioMcp<T>(
  cfg: Extract<McpServerConfig, { type: 'stdio' }>,
  fn: (ctx: {
    rpc: (id: number, method: string, params: Record<string, unknown>, ms: number) => Promise<Record<string, unknown>>;
    notify: (method: string, params: Record<string, unknown>) => void;
  }) => Promise<T>,
): Promise<T> {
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
          const fnWaiter = waiters.get(msg.id);
          if (fnWaiter) {
            waiters.delete(msg.id);
            fnWaiter(msg);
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

  const notify = (method: string, params: Record<string, unknown>) => {
    child.stdin?.write(`${JSON.stringify({ jsonrpc: '2.0', method, params })}\n`);
  };

  try {
    return await fn({ rpc, notify });
  } finally {
    try {
      killTree(child, 'SIGKILL');
    } catch {
      // already gone
    }
  }
}

async function probeStdioMcp(cfg: Extract<McpServerConfig, { type: 'stdio' }>, timeoutMs: number, redactor?: Redactor): Promise<McpTestResult> {
  const started = Date.now();
  const redact = (s: string) => (redactor ? redactor.redact(s) : s);
  try {
    return await withStdioMcp(cfg, async ({ rpc, notify }) => {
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
        notify('notifications/initialized', {});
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
    });
  } catch (err) {
    return { ok: false, name: cfg.name, type: 'stdio', latencyMs: Date.now() - started, error: redact((err as Error).message) };
  }
}

async function callStdioMcp(
  cfg: Extract<McpServerConfig, { type: 'stdio' }>,
  tool: string,
  args: Record<string, unknown>,
  timeoutMs: number,
  redactor?: Redactor,
): Promise<McpCallResult> {
  const redact = (s: string) => (redactor ? redactor.redact(s) : s);
  try {
    return await withStdioMcp(cfg, async ({ rpc, notify }) => {
      const initMsg = await rpc(
        1,
        'initialize',
        { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'agy-gateway', version: '1' } },
        timeoutMs,
      );
      if (initMsg.error) {
        return { ok: false, server: cfg.name, tool, error: redact(String((initMsg.error as { message?: unknown }).message ?? 'JSON-RPC error')) };
      }
      notify('notifications/initialized', {});
      const callMsg = await rpc(2, 'tools/call', { name: tool, arguments: args }, timeoutMs);
      return formatToolCallResult(cfg.name, tool, callMsg, redactor);
    });
  } catch (err) {
    return { ok: false, server: cfg.name, tool, error: redact((err as Error).message) };
  }
}
