import { readFileSync } from 'node:fs';
import { z } from 'zod';
import { DEFAULT_SHELL_ALLOWLIST } from './shell-policy.js';

export type AppCapabilities = {
  files: boolean;
  mcp: boolean;
  web: boolean;
  shell: boolean;
};

export type AppRule = '*' | Set<string>;

export type AcpMcpServer =
  | { name: string; type: 'http'; url: string; headers: { name: string; value: string }[] }
  | { name: string; type: 'stdio'; command: string; args: string[]; env: { name: string; value: string }[] };

export type McpServerConfig = AcpMcpServer & {
  apps: AppRule;
};

export type CapabilityConfig = {
  filesApps: AppRule;
  mcpApps: AppRule;
  webApps: AppRule;
  shellApps: AppRule;
  shellAllowlist: string[];
  shellTimeoutMs: number;
  webTimeoutMs: number;
  webMaxBytes: number;
  webBlockHosts: string[];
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

const McpServerInputSchema = z.object({
  name: z.string().regex(SERVER_NAME_RE, 'MCP server name must match ^[a-z0-9][a-z0-9_-]{0,48}$'),
  type: z.enum(['http', 'stdio']).default('http'),
  url: z.string().url().optional(),
  headers: z.record(z.string(), z.string()).optional(),
  bearerToken: z.string().min(1).optional(),
  bearerTokenEnv: z.string().min(1).optional(),
  bearerTokenFile: z.string().min(1).optional(),
  command: z.string().min(1).optional(),
  args: z.array(z.string()).optional(),
  env: z.record(z.string(), z.string()).optional(),
  apps: z.union([z.string(), z.array(z.string())]).optional(),
});

const interpolate = (val: string, env: NodeJS.ProcessEnv): string =>
  val.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_m, k: string) => {
    const v = env[k];
    if (!v) throw new Error(`MCP server config references missing environment variable "${k}"`);
    return v;
  });

export function parseMcpServers(
  rawJson: string | undefined,
  env: NodeJS.ProcessEnv,
  zemetiaStudio?: { key?: string; url: string; apps: string },
): McpServerConfig[] {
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
      if (s.name === 'agygw') throw new Error('MCP server name "agygw" is reserved by the gateway');
      if (seen.has(s.name)) throw new Error(`duplicate MCP server "${s.name}"`);
      seen.add(s.name);
      const apps = parseAppRule(s.apps, 'zemetiash');
      if (s.type === 'http') {
        if (!s.url) throw new Error(`HTTP MCP server "${s.name}" requires "url"`);
        const headers: { name: string; value: string }[] = [];
        for (const [k, v] of Object.entries(s.headers ?? {})) {
          headers.push({ name: k, value: interpolate(v, env) });
        }
        let bearer = s.bearerToken;
        if (s.bearerTokenFile) bearer = readFileSync(s.bearerTokenFile, 'utf8').trim();
        else if (s.bearerTokenEnv) {
          const ev = env[s.bearerTokenEnv];
          if (!ev) throw new Error(`MCP server "${s.name}" requires env var "${s.bearerTokenEnv}"`);
          bearer = ev;
        }
        if (bearer && !headers.some((h) => h.name.toLowerCase() === 'authorization')) {
          headers.push({ name: 'Authorization', value: `Bearer ${bearer}` });
        }
        servers.push({ name: s.name, type: 'http', url: interpolate(s.url, env), headers, apps });
      } else {
        if (!s.command) throw new Error(`stdio MCP server "${s.name}" requires "command"`);
        const envList = Object.entries(s.env ?? {}).map(([name, value]) => ({ name, value: interpolate(value, env) }));
        servers.push({ name: s.name, type: 'stdio', command: s.command, args: s.args ?? [], env: envList, apps });
      }
    }
  }

  if (zemetiaStudio?.key && !seen.has('zemetia-studio')) {
    servers.push({
      name: 'zemetia-studio',
      type: 'http',
      url: zemetiaStudio.url,
      headers: [{ name: 'Authorization', value: `Bearer ${zemetiaStudio.key.trim()}` }],
      apps: parseAppRule(zemetiaStudio.apps, 'zemetiash'),
    });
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
): { capabilities: AppCapabilities; mcpServers: AcpMcpServer[] } {
  const files = matchesAppRule(caps.filesApps, app);
  const mcp = matchesAppRule(caps.mcpApps, app);
  const web = matchesAppRule(caps.webApps, app);
  const shell = matchesAppRule(caps.shellApps, app);
  const mcpServers: AcpMcpServer[] = mcp
    ? caps.mcpServers
        .filter((s) => matchesAppRule(s.apps, app))
        .map(({ apps: _apps, ...rest }) => rest)
    : [];
  return {
    capabilities: { files, mcp, web, shell },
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
