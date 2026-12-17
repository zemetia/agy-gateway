import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { copyFile, cp, mkdir, readdir, rename, rm, stat } from 'node:fs/promises';
import http, { type Server } from 'node:http';
import path from 'node:path';
import type { AppMcpPolicy, McpStore } from './mcp-store.js';
import { isSymlink, resolveReadablePath, resolveWritablePath } from './path-guard.js';
import type { Redactor } from './redact.js';
import { ssrfSafeFetch, type LookupFn } from './ssrf.js';

export const GATEWAY_MCP_NAME = 'agygw';

export type GatewayMcpOptions = {
  root: string;
  app?: string;
  capabilities: { files: boolean; web: boolean; mcp?: boolean; mcpManage?: boolean };
  mcpStore?: McpStore;
  mcpPolicy?: AppMcpPolicy;
  redactor?: Redactor;
  webTimeoutMs?: number;
  webMaxBytes?: number;
  blockedHosts?: string[];
  lookup?: LookupFn;
  /** Testing only: allow localhost targets in unit tests when explicitly false. */
  blockInternal?: boolean;
  onMutate?: () => void;
  onMcpMutate?: () => void;
};

type ToolDef = {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  run: (args: Record<string, unknown>) => Promise<string>;
};

const sha256 = (s: string) => createHash('sha256').update(s, 'utf8').digest();

/**
 * Ephemeral localhost-only HTTP MCP server attached to one run when `files` or `web` capabilities
 * are enabled. Enforces workspace confinement (`in/`, `out/` only for mutations) and SSRF guards
 * inside the gateway process without spawning extra Node processes or exposing gateway secrets.
 */
export class GatewayMcpServer {
  private server: Server | null = null;
  private readonly token = randomBytes(24).toString('hex');
  private readonly tokenDigest = sha256(`Bearer ${this.token}`);
  private port = 0;
  private readonly tools = new Map<string, ToolDef>();

  constructor(private readonly opts: GatewayMcpOptions) {
    if (opts.capabilities.files) {
      for (const t of fileTools(opts)) this.tools.set(t.name, t);
    }
    if (opts.capabilities.web) {
      const t = webFetchTool(opts);
      this.tools.set(t.name, t);
    }
    if (opts.capabilities.mcp && opts.mcpStore) {
      for (const t of mcpTools(opts, opts.mcpStore)) this.tools.set(t.name, t);
    }
  }

  get enabled(): boolean {
    return this.tools.size > 0;
  }

  get url(): string {
    return `http://127.0.0.1:${this.port}/mcp`;
  }

  acpConfig(): { name: string; type: 'http'; url: string; headers: { name: string; value: string }[] } {
    return {
      name: GATEWAY_MCP_NAME,
      type: 'http',
      url: this.url,
      headers: [{ name: 'Authorization', value: `Bearer ${this.token}` }],
    };
  }

  async start(): Promise<void> {
    if (!this.enabled || this.server) return;
    const srv = http.createServer((req, res) => {
      void this.handleHttp(req, res);
    });
    await new Promise<void>((resolve, reject) => {
      srv.once('error', reject);
      srv.listen(0, '127.0.0.1', () => {
        srv.removeListener('error', reject);
        const addr = srv.address();
        if (!addr || typeof addr === 'string') return reject(new Error('failed to bind gateway MCP server'));
        this.port = addr.port;
        this.server = srv;
        resolve();
      });
    });
  }

  async close(): Promise<void> {
    const srv = this.server;
    this.server = null;
    if (!srv) return;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }

  /** Direct tool invocation helper (useful for unit tests). */
  async callTool(name: string, args: Record<string, unknown>): Promise<{ isError?: boolean; text: string }> {
    const tool = this.tools.get(name);
    if (!tool) return { isError: true, text: `unknown tool "${name}"` };
    try {
      const raw = await tool.run(args);
      return { text: this.redact(raw) };
    } catch (err) {
      return { isError: true, text: this.redact((err as Error).message) };
    }
  }

  listTools() {
    return [...this.tools.values()].map(({ name, description, inputSchema }) => ({ name, description, inputSchema }));
  }

  private redact(s: string): string {
    return this.opts.redactor ? this.opts.redactor.redact(s) : s;
  }

  private authorized(header: string | undefined): boolean {
    if (!header) return false;
    return timingSafeEqual(sha256(header.trim()), this.tokenDigest);
  }

  private async handleHttp(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    if (!this.authorized(req.headers.authorization)) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'unauthorized' }));
      return;
    }
    if (req.method === 'DELETE' || req.method === 'GET') {
      res.writeHead(200);
      res.end();
      return;
    }
    if (req.method !== 'POST') {
      res.writeHead(405);
      res.end();
      return;
    }

    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of req) {
      const b = chunk as Buffer;
      total += b.length;
      if (total > 2 * 1024 * 1024) {
        res.writeHead(413);
        res.end();
        return;
      }
      chunks.push(b);
    }
    const raw = Buffer.concat(chunks).toString('utf8').trim();
    if (!raw) {
      res.writeHead(202);
      res.end();
      return;
    }

    let msg: { id?: unknown; method?: unknown; params?: unknown };
    try {
      msg = JSON.parse(raw) as { id?: unknown; method?: unknown; params?: unknown };
    } catch {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }));
      return;
    }

    if (msg.id === undefined || msg.id === null) {
      res.writeHead(202);
      res.end();
      return;
    }

    const id = msg.id;
    const method = typeof msg.method === 'string' ? msg.method : '';
    const params = (msg.params && typeof msg.params === 'object' ? msg.params : {}) as Record<string, unknown>;
    const ok = (result: unknown) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
    };

    if (method === 'server/discover' || method === 'initialize') {
      return ok({
        protocolVersion: '2025-11-25',
        capabilities: { tools: {} },
        serverInfo: { name: GATEWAY_MCP_NAME, version: '1.0.0' },
      });
    }
    if (method === 'tools/list') {
      return ok({ tools: this.listTools() });
    }
    if (method === 'tools/call') {
      const name = typeof params.name === 'string' ? params.name : '';
      const args = (params.arguments && typeof params.arguments === 'object' ? params.arguments : {}) as Record<string, unknown>;
      const out = await this.callTool(name, args);
      return ok({
        ...(out.isError ? { isError: true } : {}),
        content: [{ type: 'text', text: out.text }],
      });
    }
    if (method === 'ping') {
      return ok({});
    }

    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32601, message: `method "${method}" not supported` } }));
  }
}

const strArg = (args: Record<string, unknown>, key: string): string => {
  const v = args[key];
  if (typeof v !== 'string' || !v.trim()) throw new Error(`missing required string argument "${key}"`);
  return v.trim();
};

function fileTools(opts: GatewayMcpOptions): ToolDef[] {
  const root = opts.root;
  const readOnly = [path.join(root, 'library')];
  const mutate = () => opts.onMutate?.();

  return [
    {
      name: 'file_list',
      description: 'List files and subdirectories inside the run folder (., in/, out/, or library/).',
      inputSchema: {
        type: 'object',
        properties: { path: { type: 'string', description: 'Relative path inside the run folder (default ".").' } },
      },
      run: async (args) => {
        const target = typeof args.path === 'string' && args.path.trim() ? args.path.trim() : '.';
        const r = await resolveReadablePath(root, target, readOnly);
        if (!r) throw new Error('path is outside the run folder');
        const st = await stat(r.abs).catch(() => null);
        if (!st?.isDirectory()) throw new Error('target is not a directory');
        const ents = await readdir(r.abs, { withFileTypes: true });
        const entries = await Promise.all(
          ents
            .sort((a, b) => a.name.localeCompare(b.name))
            .slice(0, 500)
            .map(async (e) => {
              const s = await stat(path.join(r.abs, e.name)).catch(() => null);
              return { name: e.name, type: e.isDirectory() ? 'dir' : e.isSymbolicLink() ? 'link' : 'file', size: s?.isFile() ? s.size : 0 };
            }),
        );
        return JSON.stringify({ path: r.rel, readOnly: r.readOnly, entries }, null, 2);
      },
    },
    {
      name: 'file_mkdir',
      description: 'Create a directory inside ./in/ or ./out/ only.',
      inputSchema: {
        type: 'object',
        required: ['path'],
        properties: { path: { type: 'string', description: 'Directory path inside in/ or out/.' } },
      },
      run: async (args) => {
        const p = strArg(args, 'path');
        const w = await resolveWritablePath(root, p);
        if (!w) throw new Error('directories can only be created inside in/ or out/');
        await mkdir(w.abs, { recursive: true });
        mutate();
        return `Created directory ${w.rel}`;
      },
    },
    {
      name: 'file_delete',
      description: 'Delete a file or directory inside ./in/ or ./out/ only (never library/ or outside the run folder).',
      inputSchema: {
        type: 'object',
        required: ['path'],
        properties: { path: { type: 'string', description: 'Path inside in/ or out/ to delete.' } },
      },
      run: async (args) => {
        const p = strArg(args, 'path');
        const w = await resolveWritablePath(root, p);
        if (!w) throw new Error('delete is only allowed inside in/ or out/');
        if (await isSymlink(w.abs)) throw new Error('refusing to delete symlink');
        const st = await stat(w.abs).catch(() => null);
        if (!st) throw new Error(`path not found: ${w.rel}`);
        await rm(w.abs, { recursive: true, force: false });
        mutate();
        return `Deleted ${w.rel}`;
      },
    },
    {
      name: 'file_move',
      description: 'Rename or move a file or directory inside ./in/ or ./out/ only.',
      inputSchema: {
        type: 'object',
        required: ['from', 'to'],
        properties: {
          from: { type: 'string', description: 'Source path inside in/ or out/.' },
          to: { type: 'string', description: 'Destination path inside in/ or out/.' },
        },
      },
      run: async (args) => {
        const from = await resolveWritablePath(root, strArg(args, 'from'));
        const to = await resolveWritablePath(root, strArg(args, 'to'));
        if (!from || !to) throw new Error('move/rename is only allowed inside in/ or out/');
        if (await isSymlink(from.abs)) throw new Error('refusing to move symlink');
        if (await isSymlink(to.abs)) throw new Error('refusing to overwrite symlink');
        const st = await stat(from.abs).catch(() => null);
        if (!st) throw new Error(`source not found: ${from.rel}`);
        await mkdir(path.dirname(to.abs), { recursive: true });
        try {
          await rename(from.abs, to.abs);
        } catch {
          await cp(from.abs, to.abs, { recursive: true });
          await rm(from.abs, { recursive: true, force: true });
        }
        mutate();
        return `Moved ${from.rel} to ${to.rel}`;
      },
    },
    {
      name: 'file_copy',
      description: 'Copy a file from ./in/, ./out/, or ./library/ into ./in/ or ./out/.',
      inputSchema: {
        type: 'object',
        required: ['from', 'to'],
        properties: {
          from: { type: 'string', description: 'Readable source file inside in/, out/, or library/.' },
          to: { type: 'string', description: 'Destination file path inside in/ or out/.' },
        },
      },
      run: async (args) => {
        const from = await resolveReadablePath(root, strArg(args, 'from'), readOnly);
        const to = await resolveWritablePath(root, strArg(args, 'to'));
        if (!from) throw new Error('source path is outside the run folder');
        if (!to) throw new Error('destination must be inside in/ or out/');
        if (await isSymlink(from.abs)) throw new Error('refusing to copy symlink directly');
        const st = await stat(from.abs).catch(() => null);
        if (!st?.isFile()) throw new Error(`source file not found: ${from.rel}`);
        await mkdir(path.dirname(to.abs), { recursive: true });
        await copyFile(from.abs, to.abs);
        mutate();
        return `Copied ${from.rel} to ${to.rel}`;
      },
    },
  ];
}

function webFetchTool(opts: GatewayMcpOptions): ToolDef {
  return {
    name: 'web_fetch',
    description:
      'Fetch a public HTTP or HTTPS URL (curl-style GET/HEAD/POST/PUT/PATCH/DELETE). Internal/private/localhost/Docker-network targets are blocked.',
    inputSchema: {
      type: 'object',
      required: ['url'],
      properties: {
        url: { type: 'string', description: 'Public http:// or https:// URL to fetch.' },
        method: { type: 'string', enum: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'], description: 'HTTP method (default GET).' },
        headers: { type: 'object', description: 'Optional request headers.' },
        body: { type: 'string', description: 'Optional request body for POST/PUT/PATCH/DELETE.' },
      },
    },
    run: async (args) => {
      const url = strArg(args, 'url');
      const method = typeof args.method === 'string' ? args.method.toUpperCase() : 'GET';
      const headers: Record<string, string> = {};
      if (args.headers && typeof args.headers === 'object' && !Array.isArray(args.headers)) {
        for (const [k, v] of Object.entries(args.headers as Record<string, unknown>)) {
          if (typeof v === 'string') headers[k] = v;
        }
      }
      const body = typeof args.body === 'string' ? args.body : undefined;
      const res = await ssrfSafeFetch(url, {
        method,
        headers,
        body,
        timeoutMs: opts.webTimeoutMs ?? 20_000,
        maxBytes: opts.webMaxBytes ?? 2 * 1024 * 1024,
        extraBlockedHosts: opts.blockedHosts,
        lookup: opts.lookup,
        blockInternal: opts.blockInternal,
      });
      return JSON.stringify(
        {
          status: res.status,
          statusText: res.statusText,
          url: res.url,
          truncated: res.truncated,
          headers: res.headers,
          body: res.body,
        },
        null,
        2,
      );
    },
  };
}

/** agy/Gemini drops tools whose schema has array params, so `args` is declared as a JSON string and parsed here. */
function normalizeArgsField(original: Record<string, unknown>): Record<string, unknown> {
  let input = original;
  if (typeof input.transport === 'string') {
    const { transport, ...rest } = input;
    input = input.type === undefined ? { ...rest, type: transport } : rest;
  }
  const raw = input.args;
  if (typeof raw !== 'string') return input;
  const text = raw.trim();
  if (!text) return { ...input, args: [] };
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error('args must be a JSON array of strings, e.g. ["-y","pkg"]');
  }
  if (!Array.isArray(parsed) || parsed.some((v) => typeof v !== 'string')) {
    throw new Error('args must be a JSON array of strings, e.g. ["-y","pkg"]');
  }
  return { ...input, args: parsed };
}

function mcpTools(opts: GatewayMcpOptions, store: McpStore): ToolDef[] {
  const app = opts.app ?? 'local';
  const policy: AppMcpPolicy = {
    allowStdio: opts.mcpPolicy?.allowStdio,
    blockedHosts: opts.mcpPolicy?.blockedHosts ?? opts.blockedHosts,
    lookup: opts.mcpPolicy?.lookup ?? opts.lookup,
    blockInternal: opts.mcpPolicy?.blockInternal ?? opts.blockInternal,
    callTimeoutMs: opts.mcpPolicy?.callTimeoutMs,
  };
  const mutateMcp = () => opts.onMcpMutate?.();

  const readTools: ToolDef[] = [
    {
      name: 'mcp_list',
      description: 'List all MCP servers configured for this app (including source, enabled status, and masked secrets).',
      inputSchema: { type: 'object', properties: {} },
      run: async () => JSON.stringify({ app, servers: store.listForApp(app) }, null, 2),
    },
    {
      name: 'mcp_get',
      description: 'Get the configuration details of a specific MCP server available to this app (secrets are masked).',
      inputSchema: {
        type: 'object',
        required: ['name'],
        properties: { name: { type: 'string', description: 'MCP server name.' } },
      },
      run: async (args) => {
        const name = strArg(args, 'name');
        const server = store.getForApp(app, name);
        if (!server) throw new Error(`unknown MCP server "${name}"`);
        return JSON.stringify({ server }, null, 2);
      },
    },
    {
      name: 'mcp_test',
      description:
        'Test an MCP server connection (initialize + tools/list). Pass "name" for a configured server, or inline server fields (url/headers/bearerToken) to probe before saving.',
      inputSchema: {
        type: 'object',
        properties: {
          name: { type: 'string', description: 'Name of an existing MCP server configured for this app.' },
          transport: { type: 'string', description: 'Server transport when probing inline: "http" or "stdio".' },
          url: { type: 'string', description: 'Public http:// or https:// MCP URL for inline probe.' },
          headers: { type: 'object', description: 'Optional HTTP headers for inline probe.' },
          bearerToken: { type: 'string', description: 'Optional raw bearer token (without "Bearer " prefix) for inline probe.' },
          command: { type: 'string', description: 'stdio command for inline probe (if stdio self-setup is enabled).' },
          args: { type: 'string', description: 'stdio arguments for inline probe, as a JSON array string, e.g. ["-y","pkg"].' },
          env: { type: 'object', description: 'stdio environment variables for inline probe.' },
        },
      },
      run: async (args) => {
        const hasInlineFields =
          args.url !== undefined ||
          args.headers !== undefined ||
          args.bearerToken !== undefined ||
          args.command !== undefined ||
          args.args !== undefined ||
          args.env !== undefined ||
          args.type !== undefined ||
          args.transport !== undefined;
        const target = typeof args.name === 'string' && args.name.trim() && !hasInlineFields ? args.name.trim() : args;
        const res = await store.testForApp(app, normalizeArgsField(target as Record<string, unknown>), policy, Boolean(opts.capabilities.mcpManage));
        return JSON.stringify(res, null, 2);
      },
    },
    {
      name: 'mcp_call',
      description:
        'Call a tool on an enabled MCP server configured for this app (also lets you use a newly added MCP server immediately in the current turn).',
      inputSchema: {
        type: 'object',
        required: ['server', 'tool'],
        properties: {
          server: { type: 'string', description: 'Configured MCP server name (cannot be "agygw").' },
          tool: { type: 'string', description: 'Tool name exposed by that MCP server.' },
          arguments: { type: 'object', description: 'Tool arguments object (default {}).' },
        },
      },
      run: async (args) => {
        const server = strArg(args, 'server');
        if (server === GATEWAY_MCP_NAME) {
          throw new Error('cannot call gateway internal server via mcp_call; call its tools directly');
        }
        const tool = strArg(args, 'tool');
        const toolArgs = args.arguments && typeof args.arguments === 'object' && !Array.isArray(args.arguments) ? (args.arguments as Record<string, unknown>) : {};
        const res = await store.callToolForApp(app, server, tool, toolArgs, policy);
        return JSON.stringify(res, null, 2);
      },
    },
  ];

  if (!opts.capabilities.mcpManage) return readTools;

  const manageTools: ToolDef[] = [
    {
      name: 'mcp_add',
      description:
        'Add and persist a new runtime MCP server for this app. Takes effect immediately for mcp_test/mcp_call in this turn, and attaches natively on the next turn/task.',
      inputSchema: {
        type: 'object',
        required: ['name'],
        properties: {
          name: { type: 'string', description: 'Unique MCP server name matching ^[a-z0-9][a-z0-9_-]{0,48}$ (not "agygw").' },
          transport: { type: 'string', description: 'Transport: "http" (default) or "stdio".' },
          url: { type: 'string', description: 'Public http:// or https:// MCP endpoint URL (required for type "http").' },
          headers: { type: 'object', description: 'Optional HTTP headers.' },
          bearerToken: { type: 'string', description: 'Optional raw bearer token (without "Bearer " prefix; gateway adds Authorization: Bearer <token>).' },
          command: { type: 'string', description: 'Executable for stdio MCP (only when stdio self-setup is enabled).' },
          args: { type: 'string', description: 'Arguments for stdio command, as a JSON array string, e.g. ["-y","pkg"].' },
          env: { type: 'object', description: 'Environment variables for stdio process.' },
          enabled: { type: 'boolean', description: 'Whether the server is enabled (default true).' },
        },
      },
      run: async (args) => {
        const server = await store.addForApp(app, normalizeArgsField(args), policy);
        mutateMcp();
        return JSON.stringify(
          {
            ok: true,
            server,
            note: `Saved MCP server "${server.name}" for app "${app}". You can verify/use it now with mcp_test or mcp_call, and it will attach natively on the next turn or task.`,
          },
          null,
          2,
        );
      },
    },
    {
      name: 'mcp_update',
      description:
        'Update an existing agent-managed runtime MCP server owned by this app (pass null for headers/bearerToken/args/env to clear them).',
      inputSchema: {
        type: 'object',
        required: ['name'],
        properties: {
          name: { type: 'string', description: 'MCP server name to update.' },
          transport: { type: 'string', description: 'Optional transport: "http" or "stdio".' },
          url: { type: 'string', description: 'Updated public http:// or https:// URL.' },
          headers: { type: 'object', description: 'Replacement HTTP headers (or null to clear).' },
          bearerToken: { type: 'string', description: 'New raw bearer token (or null to clear).' },
          command: { type: 'string', description: 'Updated stdio command.' },
          args: { type: 'string', description: 'Updated stdio args as a JSON array string (or null to clear).' },
          env: { type: 'object', description: 'Updated stdio env (or null to clear).' },
          enabled: { type: 'boolean', description: 'Enable or disable this MCP server.' },
        },
      },
      run: async (args) => {
        const name = strArg(args, 'name');
        const { name: _n, ...patch } = args;
        const server = await store.updateForApp(app, name, normalizeArgsField(patch), policy);
        mutateMcp();
        return JSON.stringify({ ok: true, server }, null, 2);
      },
    },
    {
      name: 'mcp_enable',
      description: 'Enable a previously disabled runtime MCP server owned by this app.',
      inputSchema: {
        type: 'object',
        required: ['name'],
        properties: { name: { type: 'string', description: 'MCP server name.' } },
      },
      run: async (args) => {
        const name = strArg(args, 'name');
        const server = await store.setEnabledForApp(app, name, true);
        mutateMcp();
        return JSON.stringify({ ok: true, server }, null, 2);
      },
    },
    {
      name: 'mcp_disable',
      description: 'Disable a runtime MCP server owned by this app without deleting its configuration.',
      inputSchema: {
        type: 'object',
        required: ['name'],
        properties: { name: { type: 'string', description: 'MCP server name.' } },
      },
      run: async (args) => {
        const name = strArg(args, 'name');
        const server = await store.setEnabledForApp(app, name, false);
        mutateMcp();
        return JSON.stringify({ ok: true, server }, null, 2);
      },
    },
    {
      name: 'mcp_remove',
      description: 'Permanently delete a runtime MCP server owned by this app.',
      inputSchema: {
        type: 'object',
        required: ['name'],
        properties: { name: { type: 'string', description: 'MCP server name to delete.' } },
      },
      run: async (args) => {
        const name = strArg(args, 'name');
        await store.removeForApp(app, name);
        mutateMcp();
        return JSON.stringify({ ok: true, name, deleted: true }, null, 2);
      },
    },
  ];

  return [...readTools, ...manageTools];
}
