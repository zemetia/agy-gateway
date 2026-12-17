import { realpath } from 'node:fs/promises';
import path from 'node:path';
import type { Json } from './acp.js';
import type { AppCapabilities } from './capabilities.js';
import { resolveInside } from './path-guard.js';
import { validateShellCommand } from './shell-policy.js';
import { validatePublicUrl, type LookupFn } from './ssrf.js';

export { resolveInside };

/**
 * Answers agy's ACP permission requests for one run (task or session turn).
 *
 * Policies are scoped per app token:
 *  - read            always allowed inside the run folder and read-only library/
 *  - edit            always allowed inside the run's writable folders (in/, out/)
 *  - delete / move   allowed inside in/, out/ when `capabilities.files` is true
 *  - other (MCP)     allowed only for MCP servers configured/attached to this run
 *  - search          allowed when `capabilities.web` is true
 *  - fetch           allowed for public HTTP(S) URLs (SSRF-checked) when `capabilities.web` is true
 *  - execute         allowed for constrained allowlisted commands when `capabilities.shell` is true
 */
export type PermissionDecision = { allow: boolean; kind: string; reason: string; paths: string[] };

export type PolicyOptions = {
  capabilities?: Partial<AppCapabilities>;
  allowedMcpServers?: string[];
  blockedHosts?: string[];
  shellAllowlist?: string[];
  lookup?: LookupFn;
};

const READ_KINDS = new Set(['read']);
const EDIT_KINDS = new Set(['edit']);
const FILE_MANAGE_KINDS = new Set(['delete', 'move']);
const MCP_PROXY_TOOLS = new Set(['call_mcp_tool', 'list_resources', 'read_resource']);
const PATH_KEY = /^(?:path|paths|file|files|file_?path|file_?paths|filename|target_?file|absolute_?path|abs_?path|destination|dest|dest_?path|source|source_?path|src|from|to|new_?path|old_?path|uri|directory|dir|target)$/i;
const TITLE_PATH = /^(?:File|Write|Writing|Edit|Editing|Create|Creating|Update|Updating|Save|Saving|Delete|Deleting)\s+(?:to\s+)?[`"']?([^`"'\n]{1,1024}?)[`"']?$/;
const MAX_PATHS = 20;

export class WorkspacePolicy {
  private readonly seen = new Map<string, Json>();
  private rootReal: Promise<string> | null = null;
  private readonly caps: AppCapabilities;
  private readonly allowedMcpServers: Set<string>;

  constructor(
    private readonly root: string,
    private readonly writable: string[] = ['in', 'out'],
    /** Extra folders the AI may read but never write (the app library). */
    private readonly readOnly: string[] = [],
    private readonly opts: PolicyOptions = {},
  ) {
    this.caps = {
      files: opts.capabilities?.files ?? false,
      mcp: opts.capabilities?.mcp ?? false,
      mcpManage: opts.capabilities?.mcpManage ?? false,
      web: opts.capabilities?.web ?? false,
      shell: opts.capabilities?.shell ?? false,
    };
    this.allowedMcpServers = new Set(opts.allowedMcpServers ?? []);
  }

  /** Updates the set of MCP server names allowed by `decideOther` (used when a session reloads MCP config). */
  setAllowedMcpServers(names: Iterable<string>): void {
    this.allowedMcpServers.clear();
    for (const n of names) this.allowedMcpServers.add(n);
  }

  /** Remembers what tool_call / tool_call_update said about each call (kind, name, args, locations, rawInput). */
  observe(u: Json): void {
    if (u.sessionUpdate !== 'tool_call' && u.sessionUpdate !== 'tool_call_update') return;
    if (typeof u.toolCallId !== 'string') return;
    if (this.seen.size > 500) this.seen.clear();
    const prev = this.seen.get(u.toolCallId) ?? {};
    const next: Json = { ...prev };
    for (const k of ['kind', 'name', 'args', 'title', 'locations', 'rawInput', 'content']) {
      if (u[k] !== undefined && u[k] !== null) next[k] = u[k];
    }
    this.seen.set(u.toolCallId, next);
  }

  async decide(params: Json): Promise<PermissionDecision> {
    const call = (params.toolCall ?? {}) as Json;
    const known = typeof call.toolCallId === 'string' ? (this.seen.get(call.toolCallId) ?? {}) : {};
    const merged: Json = { ...known };
    for (const [k, v] of Object.entries(call)) if (v !== undefined && v !== null) merged[k] = v;
    const kind = typeof merged.kind === 'string' ? merged.kind : 'unknown';
    const deny = (reason: string, paths: string[] = []): PermissionDecision => ({ allow: false, kind, reason, paths });

    if (FILE_MANAGE_KINDS.has(kind) && !this.caps.files) {
      return deny('capability "files" is disabled for this app');
    }

    if (kind === 'search') {
      return this.caps.web
        ? { allow: true, kind, reason: 'web search allowed', paths: [] }
        : deny('capability "web" is disabled for this app');
    }

    if (kind === 'fetch') {
      if (!this.caps.web) return deny('capability "web" is disabled for this app');
      const urls = collectUrls(merged);
      if (urls.length === 0) return deny('no URL could be determined');
      for (const u of urls) {
        try {
          await validatePublicUrl(u, { extraBlockedHosts: this.opts.blockedHosts, lookup: this.opts.lookup });
        } catch (err) {
          return deny((err as Error).message);
        }
      }
      return { allow: true, kind, reason: 'public HTTP(S) URL allowed', paths: [] };
    }

    if (kind === 'other' || (kind === 'execute' && isMcpCall(merged))) {
      return this.decideOther(merged);
    }

    if (kind === 'execute') {
      if (!this.caps.shell) return deny('tool kind "execute" is not allowed');
      const cmd = extractCommand(merged);
      if (!cmd) return deny('no command could be determined');
      const res = await validateShellCommand(cmd, {
        root: this.root,
        writable: this.writable,
        readOnly: this.readOnly,
        allowlist: this.opts.shellAllowlist,
        allowFiles: this.caps.files,
        allowWeb: this.caps.web,
        blockedHosts: this.opts.blockedHosts,
        lookup: this.opts.lookup,
      });
      return { allow: res.allow, kind, reason: res.reason, paths: res.paths ?? [] };
    }

    const isRead = READ_KINDS.has(kind);
    const isWrite = EDIT_KINDS.has(kind) || FILE_MANAGE_KINDS.has(kind);
    if (!isRead && !isWrite) return deny(`tool kind "${kind}" is not allowed`);

    let raw = collectPaths(merged);
    if (raw.length === 0 && isWrite && typeof merged.title === 'string') {
      const m = TITLE_PATH.exec(merged.title.trim());
      if (m) raw = [m[1]!.trim()];
    }
    if (raw.length === 0) return deny('no path could be determined');
    if (raw.length > MAX_PATHS) return deny('too many paths');

    const root = await (this.rootReal ??= realpath(this.root).catch(() => path.resolve(this.root)));
    const rel: string[] = [];
    for (const p of raw) {
      let r = await resolveInside(root, this.root, p);
      if (r === null && isRead) {
        for (const ro of this.readOnly) {
          const roReal = await realpath(ro).catch(() => null);
          const x = roReal ? await resolveInside(roReal, this.root, p) : null;
          if (x !== null) {
            r = x === '.' ? 'library' : 'library/' + x;
            break;
          }
        }
      }
      if (r === null) return deny('a path is outside the run folder', rel);
      rel.push(r);
      if (isWrite) {
        const top = r.split('/')[0]!;
        if (r === top || !this.writable.includes(top)) return deny(`writes are only allowed in ${this.writable.map((d) => `${d}/`).join(', ')}`, rel);
      }
    }
    return { allow: true, kind, reason: isWrite ? 'inside the run\'s writable folders' : 'inside the run folder', paths: rel };
  }

  private async decideOther(merged: Json): Promise<PermissionDecision> {
    const deny = (reason: string): PermissionDecision => ({ allow: false, kind: 'other', reason, paths: [] });
    if (this.allowedMcpServers.size === 0) return deny('tool kind "other" is not allowed');

    const toolName =
      typeof merged.name === 'string'
        ? merged.name
        : /^Run\s+(mcp_[^\s]+)$/.exec(typeof merged.title === 'string' ? merged.title.trim() : '')?.[1] ?? '';
    const input = asRecord(merged.rawInput) ?? asRecord(merged.args);

    let matchedServer: string | null = null;
    for (const s of this.allowedMcpServers) {
      if (toolName.startsWith(`mcp_${s}_`)) {
        matchedServer = s;
        break;
      }
    }
    if (!matchedServer && MCP_PROXY_TOOLS.has(toolName)) {
      const serverName = typeof input?.ServerName === 'string' ? input.ServerName : typeof input?.serverName === 'string' ? input.serverName : '';
      if (serverName && this.allowedMcpServers.has(serverName)) matchedServer = serverName;
    }

    if (!matchedServer) return deny('tool kind "other" is not allowed');

    // Defense-in-depth: pre-check agygw web_fetch URL against SSRF rules at permission time too.
    const innerTool = typeof input?.ToolName === 'string' ? input.ToolName : typeof input?.toolName === 'string' ? input.toolName : '';
    if (matchedServer === 'agygw' && (toolName === 'mcp_agygw_web_fetch' || innerTool === 'web_fetch')) {
      const args = toolName === 'call_mcp_tool' ? asRecord(input?.Arguments) : input;
      const u = typeof args?.url === 'string' ? args.url : '';
      if (u) {
        try {
          await validatePublicUrl(u, { extraBlockedHosts: this.opts.blockedHosts, lookup: this.opts.lookup });
        } catch (err) {
          return deny((err as Error).message);
        }
      }
    }

    return { allow: true, kind: 'other', reason: `allowed MCP server "${matchedServer}"`, paths: [] };
  }
}

const asRecord = (v: unknown): Json | null => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Json) : null);

function isMcpCall(merged: Json): boolean {
  const name = typeof merged.name === 'string' ? merged.name : '';
  if (MCP_PROXY_TOOLS.has(name) || name.startsWith('mcp_')) return true;
  const title = typeof merged.title === 'string' ? merged.title.trim() : '';
  return /^Run\s+mcp_[^\s]+$/.test(title);
}

function extractCommand(call: Json): string | null {
  for (const obj of [asRecord(call.rawInput), asRecord(call.args), call]) {
    if (!obj) continue;
    for (const k of ['CommandLine', 'commandLine', 'command', 'cmd']) {
      if (typeof obj[k] === 'string' && obj[k].trim()) return obj[k].trim();
    }
  }
  return null;
}

function collectUrls(call: Json): string[] {
  const urls: string[] = [];
  const add = (v: unknown) => {
    if (typeof v === 'string' && /^https?:\/\//i.test(v.trim())) urls.push(v.trim());
  };
  for (const obj of [asRecord(call.rawInput), asRecord(call.args)]) {
    if (!obj) continue;
    for (const [k, v] of Object.entries(obj)) {
      if (/^(?:url|urls|uri|href|target)$/i.test(k)) {
        if (Array.isArray(v)) v.forEach(add);
        else add(v);
      }
    }
  }
  if (Array.isArray(call.locations)) for (const l of call.locations as Json[]) add(l?.path);
  if (urls.length === 0 && typeof call.title === 'string') {
    const m = /https?:\/\/[^\s"'<>]+/i.exec(call.title);
    if (m) urls.push(m[0]);
  }
  return [...new Set(urls)];
}

/** Every path-looking string in the tool call: locations, diff content, rawInput path fields. */
export function collectPaths(call: Json): string[] {
  const out: string[] = [];
  const add = (v: unknown) => {
    if (typeof v === 'string' && v.length > 0 && v.length <= 4096 && !/[\n\r\0]/.test(v)) out.push(v);
  };
  if (Array.isArray(call.locations)) for (const l of call.locations as Json[]) add(l?.path);
  if (Array.isArray(call.content)) for (const c of call.content as Json[]) if (c?.type === 'diff') add(c.path);
  const walk = (o: unknown, depth: number) => {
    if (depth > 3 || o === null || typeof o !== 'object') return;
    for (const [k, v] of Object.entries(o as Json)) {
      if (PATH_KEY.test(k)) {
        if (Array.isArray(v)) v.forEach(add);
        else add(v);
      } else if (typeof v === 'object') walk(v, depth + 1);
    }
  };
  walk(call.rawInput, 0);
  return [...new Set(out)];
}
