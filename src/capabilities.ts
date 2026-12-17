import { readFileSync } from 'node:fs';
import { z } from 'zod';
import { DEFAULT_SHELL_ALLOWLIST } from './shell-policy.js';

export type AppCapabilities = {
  files: boolean;
  mcp: boolean;
  mcpManage: boolean;
  web: boolean;
  shell: boolean;
};

export type AppRule = '*' | Set<string>;

export type AcpMcpServer =
  | { name: string; type: 'http'; url: string; headers: { name: string; value: string }[] }
  | { name: string; type: 'stdio'; command: string; args: string[]; env: { name: string; value: string }[] };

export type McpServerConfig = AcpMcpServer & {
  apps: AppRule;
  enabled?: boolean;
};

export type CapabilityConfig = {
  filesApps: AppRule;
  mcpApps: AppRule;
  mcpManageApps: AppRule;
  webApps: AppRule;
  shellApps: AppRule;
  shellAllowlist: string[];
  shellTimeoutMs: number;
  webTimeoutMs: number;
  webMaxBytes: number;
  webBlockHosts: string[];
  mcpSelfAllowStdio?: boolean;
  mcpCallTimeoutMs?: number;
  mcpServers: McpServerConfig[];
};

const SERVER_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,48}$/;

export function parseAppRule(raw: string | string[] | undefined, fallback = 'zemetiash'): AppRule {
  const items = Array.isArray(raw)
    ? raw.map((s) => s.trim().toLowerCase()).filter(Boolean)
    : (raw ?? fallback)
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
  if (items.length === 0 || items.includes('none') || items.includes('-')) return new Set();
  if (items.includes('*')) return '*';
  return new Set(items);
}

export function matchesAppRule(rule: AppRule, app: string): boolean {
  return rule === '*' || rule.has(app.toLowerCase());
}

export function formatAppRule(rule: AppRule): string[] {
  return rule === '*' ? ['*'] : [...rule].sort();
}

export const McpServerInputSchema = z.object({
  name: z.string().regex(SERVER_NAME_RE, 'MCP server name must match ^[a-z0-9][a-z0-9_-]{0,48}$'),
  type: z.enum(['http', 'stdio']).default('http'),
  url: z.string().trim().min(1).optional(),
  headers: z.record(z.string().min(1), z.string()).optional(),
  bearerToken: z.string().min(1).optional(),
  bearerTokenEnv: z.string().min(1).optional(),
  bearerTokenFile: z.string().min(1).optional(),
  command: z.string().trim().min(1).optional(),
  args: z.array(z.string()).optional(),
  env: z.record(z.string().min(1), z.string()).optional(),
  apps: z.union([z.string(), z.array(z.string())]).optional(),
  enabled: z.boolean().default(true),
});

export type McpServerInput = z.infer<typeof McpServerInputSchema>;

const interpolate = (val: string, env: NodeJS.ProcessEnv): string =>
  val.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_m, k: string) => {
    const v = env[k];
    if (!v) throw new Error(`MCP server config references missing environment variable "${k}"`);
    return v;
  });

export function resolveMcpServerInput(s: McpServerInput, env: NodeJS.ProcessEnv = process.env): McpServerConfig {
  if (s.name === 'agygw') throw new Error('MCP server name "agygw" is reserved by the gateway');
  const bearerSources = [s.bearerToken, s.bearerTokenEnv, s.bearerTokenFile].filter((v) => v !== undefined);
  if (bearerSources.length > 1) {
    throw new Error(`MCP server "${s.name}" may specify at most one of bearerToken, bearerTokenEnv, bearerTokenFile`);
  }
  const apps = parseAppRule(s.apps, '*');
  const enabled = s.enabled ?? true;

  if (s.type === 'http') {
    if (!s.url) throw new Error(`HTTP MCP server "${s.name}" requires "url"`);
    if (s.command || (s.args && s.args.length > 0) || s.env) {
      throw new Error(`HTTP MCP server "${s.name}" cannot specify stdio fields (command, args, env)`);
    }
    const resolvedUrl = interpolate(s.url, env);
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(resolvedUrl);
    } catch {
      throw new Error(`MCP server "${s.name}" has an invalid URL`);
    }
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      throw new Error(`MCP server "${s.name}" URL must use http or https`);
    }
    const headers: { name: string; value: string }[] = [];
    for (const [k, v] of Object.entries(s.headers ?? {})) {
      headers.push({ name: k, value: interpolate(v, env) });
    }
    let bearer = s.bearerToken?.trim();
    if (s.bearerTokenFile) {
      try {
        bearer = readFileSync(s.bearerTokenFile, 'utf8').trim();
      } catch {
        throw new Error(`MCP server "${s.name}" could not read bearerTokenFile`);
      }
      if (!bearer) throw new Error(`MCP server "${s.name}" bearerTokenFile is empty`);
    } else if (s.bearerTokenEnv) {
      const ev = env[s.bearerTokenEnv]?.trim();
      if (!ev) throw new Error(`MCP server "${s.name}" requires env var "${s.bearerTokenEnv}"`);
      bearer = ev;
    } else if (s.bearerToken !== undefined && !bearer) {
      throw new Error(`MCP server "${s.name}" bearerToken cannot be empty`);
    }
    if (bearer && !headers.some((h) => h.name.toLowerCase() === 'authorization')) {
      headers.push({ name: 'Authorization', value: `Bearer ${bearer}` });
    }
    return { name: s.name, type: 'http', url: resolvedUrl, headers, apps, enabled };
  }

  if (!s.command) throw new Error(`stdio MCP server "${s.name}" requires "command"`);
  if (s.url || s.headers || bearerSources.length > 0) {
    throw new Error(`stdio MCP server "${s.name}" cannot specify HTTP fields (url, headers, bearerToken)`);
  }
  const envList = Object.entries(s.env ?? {}).map(([name, value]) => ({ name, value: interpolate(value, env) }));
  return { name: s.name, type: 'stdio', command: s.command, args: s.args ?? [], env: envList, apps, enabled };
}

export function parseMcpServers(rawJson: string | undefined, env: NodeJS.ProcessEnv): McpServerConfig[] {
  const servers: McpServerConfig[] = [];
  const seen = new Set<string>();

  if (rawJson && rawJson.trim()) {
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawJson);
    } catch {
      throw new Error('AGY_MCP_SERVERS must be valid JSON');
    }
    const list = Array.isArray(parsedJson)
      ? parsedJson
      : parsedJson && typeof parsedJson === 'object'
        ? Object.entries(parsedJson as Record<string, unknown>).map(([name, cfg]) => ({ name, ...(cfg && typeof cfg === 'object' ? cfg : {}) }))
        : null;
    if (!list) throw new Error('AGY_MCP_SERVERS must be a JSON array or object');

    for (const item of list) {
      const s = McpServerInputSchema.parse(item);
      if (seen.has(s.name)) throw new Error(`duplicate MCP server "${s.name}"`);
      seen.add(s.name);
      servers.push(resolveMcpServerInput(s, env));
    }
  }

  return servers;
}

/** Extracts secret values embedded in MCP server headers/env so the redactor masks them unconditionally. */
export function mcpSecrets(servers: McpServerConfig[]): string[] {
  const out: string[] = [];
  const add = (v: string) => {
    const t = v.trim();
    if (t.length >= 8) out.push(t);
    const bearer = /^Bearer\s+(.+)$/i.exec(t);
    if (bearer?.[1] && bearer[1].length >= 8) out.push(bearer[1]);
  };
  for (const s of servers) {
    if (s.type === 'http') {
      for (const h of s.headers) add(h.value);
    } else {
      for (const e of s.env) add(e.value);
    }
  }
  return out;
}

export function resolveAppCapabilities(
  caps: CapabilityConfig,
  app: string,
  mcpServersOverride?: McpServerConfig[],
): { capabilities: AppCapabilities; mcpServers: AcpMcpServer[] } {
  const files = matchesAppRule(caps.filesApps, app);
  const mcp = matchesAppRule(caps.mcpApps, app);
  const mcpManage = mcp && matchesAppRule(caps.mcpManageApps, app);
  const web = matchesAppRule(caps.webApps, app);
  const shell = matchesAppRule(caps.shellApps, app);
  const pool = mcpServersOverride ?? caps.mcpServers;
  const mcpServers: AcpMcpServer[] = mcp
    ? pool
        .filter((s) => s.enabled !== false && matchesAppRule(s.apps, app))
        .map(({ apps: _apps, enabled: _enabled, ...rest }) => rest)
    : [];
  return {
    capabilities: { files, mcp, mcpManage, web, shell },
    mcpServers,
  };
}

export function parseShellAllowlist(raw: string | undefined): string[] {
  if (!raw || !raw.trim()) return [...DEFAULT_SHELL_ALLOWLIST];
  return raw
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}
