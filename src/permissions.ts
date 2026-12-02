import { realpath } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Json } from './acp.js';

/**
 * Answers agy's ACP permission requests for one run (task or session turn).
 *
 * agy on Linux asks before every file write, even inside the run's own folder (on Windows the same
 * write went through without asking). The gateway used to deny everything, so the AI could never
 * return a file. The policy now:
 *  - read            allowed when every path is inside the run folder
 *  - edit/delete/move allowed when every path is inside one of the run's writable folders (in/, out/)
 *  - anything else (execute, fetch, search, other, unknown) is denied, as before
 * Paths come from the tool call itself (locations, rawInput path fields, diff content), merged with
 * what earlier tool_call updates for the same toolCallId said. For an edit with no structured path,
 * agy's title ("File out/total.txt") is used. Each path is resolved against the run folder and
 * through realpath (nearest existing ancestor for a file that does not exist yet), so `..` and
 * symlinks that point outside are caught. No path at all: denied.
 */
export type PermissionDecision = { allow: boolean; kind: string; reason: string; paths: string[] };

const READ_KINDS = new Set(['read']);
const WRITE_KINDS = new Set(['edit', 'delete', 'move']);
const PATH_KEY = /^(?:path|paths|file|files|file_?path|file_?paths|filename|target_?file|absolute_?path|abs_?path|destination|dest|dest_?path|source|source_?path|src|from|to|new_?path|old_?path|uri|directory|dir|target)$/i;
const TITLE_PATH = /^(?:File|Write|Writing|Edit|Editing|Create|Creating|Update|Updating|Save|Saving|Delete|Deleting)\s+(?:to\s+)?[`"']?([^`"'\n]{1,1024}?)[`"']?$/;
const MAX_PATHS = 20;

export class WorkspacePolicy {
  private readonly seen = new Map<string, Json>();
  private rootReal: Promise<string> | null = null;

  constructor(
    private readonly root: string,
    private readonly writable: string[] = ['in', 'out'],
    /** Extra folders the AI may read but never write (the app library). */
    private readonly readOnly: string[] = [],
  ) {}

  /** Remembers what tool_call / tool_call_update said about each call (kind, locations, rawInput). */
  observe(u: Json): void {
    if (u.sessionUpdate !== 'tool_call' && u.sessionUpdate !== 'tool_call_update') return;
    if (typeof u.toolCallId !== 'string') return;
    if (this.seen.size > 500) this.seen.clear();
    const prev = this.seen.get(u.toolCallId) ?? {};
    const next: Json = { ...prev };
    for (const k of ['kind', 'title', 'locations', 'rawInput', 'content']) if (u[k] !== undefined && u[k] !== null) next[k] = u[k];
    this.seen.set(u.toolCallId, next);
  }

  async decide(params: Json): Promise<PermissionDecision> {
    const call = (params.toolCall ?? {}) as Json;
    const known = typeof call.toolCallId === 'string' ? (this.seen.get(call.toolCallId) ?? {}) : {};
    const merged: Json = { ...known };
    for (const [k, v] of Object.entries(call)) if (v !== undefined && v !== null) merged[k] = v;
    const kind = typeof merged.kind === 'string' ? merged.kind : 'unknown';
    const deny = (reason: string, paths: string[] = []): PermissionDecision => ({ allow: false, kind, reason, paths });
    if (!READ_KINDS.has(kind) && !WRITE_KINDS.has(kind)) return deny(`tool kind "${kind}" is not allowed`);

    let raw = collectPaths(merged);
    if (raw.length === 0 && WRITE_KINDS.has(kind) && typeof merged.title === 'string') {
      const m = TITLE_PATH.exec(merged.title.trim());
      if (m) raw = [m[1]!.trim()];
    }
    if (raw.length === 0) return deny('no path could be determined');
    if (raw.length > MAX_PATHS) return deny('too many paths');

    const root = await (this.rootReal ??= realpath(this.root).catch(() => path.resolve(this.root)));
    const rel: string[] = [];
    for (const p of raw) {
      let r = await resolveInside(root, this.root, p);
      if (r === null && READ_KINDS.has(kind)) {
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
      if (WRITE_KINDS.has(kind)) {
        const top = r.split('/')[0]!;
        if (r === top || !this.writable.includes(top)) return deny(`writes are only allowed in ${this.writable.map((d) => `${d}/`).join(', ')}`, rel);
      }
    }
    return { allow: true, kind, reason: WRITE_KINDS.has(kind) ? 'inside the run\'s writable folders' : 'inside the run folder', paths: rel };
  }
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

/**
 * The path relative to the run folder (with '/'), or null when it is outside: absolute elsewhere,
 * `..` segments, or a symlink (on the path or the target) that leads out.
 */
export async function resolveInside(rootReal: string, rootGiven: string, p: string): Promise<string | null> {
  let s = p;
  if (/^file:/i.test(s)) {
    try {
      s = fileURLToPath(s);
    } catch {
      return null;
    }
  }
  if (s.split(/[\\/]/).includes('..')) return null;
  const abs = path.resolve(rootGiven, s);
  // Resolve the nearest existing ancestor through realpath; the rest does not exist yet.
  let base = abs;
  const rest: string[] = [];
  let real: string | null = null;
  for (let i = 0; i < 64; i++) {
    try {
      real = await realpath(base);
      break;
    } catch {
      const parent = path.dirname(base);
      if (parent === base) return null;
      rest.unshift(path.basename(base));
      base = parent;
    }
  }
  if (real === null) return null;
  const full = path.join(real, ...rest);
  const rel = path.relative(rootReal, full);
  if (rel === '') return '.';
  if (rel.startsWith('..') || path.isAbsolute(rel)) return null;
  return rel.split(path.sep).join('/');
}
