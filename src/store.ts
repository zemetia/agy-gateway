import { lstat, mkdir, readdir, realpath, rm, stat, symlink } from 'node:fs/promises';
import path from 'node:path';

/**
 * The persistent file store (FILES_DIR, the `agy-files` volume), one folder per calling app:
 *
 *   <FILES_DIR>/<app>/sessions/<sessionId>/{in,out}/
 *   <FILES_DIR>/<app>/tasks/<YYYY-MM-DD>/<taskId>/{in,out}/
 *   <FILES_DIR>/<app>/library/                     reference files; the AI may read, never write
 *   <FILES_DIR>/.gateway/                          gateway metadata (task records), never listed
 *
 * Each run folder also holds `library` -> the app's library (a symlink, a junction on Windows), so
 * agy sees its own in/, out/ and the read-only library, nothing else. Every caller path is
 * resolved inside the caller's own app folder with no `..` and no symlink on the way.
 */
export const APP_RE = /^[a-z0-9][a-z0-9-]{0,39}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

export class StoreError extends Error {
  constructor(
    readonly code: string,
    readonly statusCode: number,
    message: string,
  ) {
    super(message);
  }
}

export type StoreOptions = { dir: string; retentionDays: number; maxBytesPerApp: number };
export type StoreEntry = { name: string; path: string; type: 'dir' | 'file' | 'link'; size: number; modifiedAt: string };

const USAGE_TTL_MS = 30_000;

export class FileStore {
  private readonly usageCache = new Map<string, { bytes: number; at: number }>();

  constructor(readonly o: StoreOptions) {}

  get root(): string {
    return path.resolve(this.o.dir);
  }
  get metaDir(): string {
    return path.join(this.root, '.gateway');
  }

  appDir(app: string): string {
    if (!APP_RE.test(app)) throw new StoreError('invalid_app', 400, 'invalid app name');
    return path.join(this.root, app);
  }
  libraryDir(app: string): string {
    return path.join(this.appDir(app), 'library');
  }
  sessionDir(app: string, id: string): string {
    return path.join(this.appDir(app), 'sessions', id);
  }
  taskDir(app: string, id: string, at = new Date()): string {
    return path.join(this.appDir(app), 'tasks', at.toISOString().slice(0, 10), id);
  }

  /** Creates in/, out/ and the read-only `library` link of a run folder. */
  async prepareRun(app: string, dir: string): Promise<void> {
    await mkdir(path.join(dir, 'in'), { recursive: true });
    await mkdir(path.join(dir, 'out'), { recursive: true });
    const lib = this.libraryDir(app);
    await mkdir(lib, { recursive: true });
    await symlink(lib, path.join(dir, 'library'), process.platform === 'win32' ? 'junction' : 'dir').catch((err: NodeJS.ErrnoException) => {
      if (err.code !== 'EEXIST') throw err;
    });
  }

  /** Bytes used by one app (cached for a short time; symlinks are not followed). */
  async usage(app: string): Promise<number> {
    const c = this.usageCache.get(app);
    if (c && Date.now() - c.at < USAGE_TTL_MS) return c.bytes;
    const bytes = await du(this.appDir(app));
    this.usageCache.set(app, { bytes, at: Date.now() });
    return bytes;
  }

  /** Counts bytes just written, so the cache stays close to the truth between scans. */
  added(app: string, bytes: number): void {
    const c = this.usageCache.get(app);
    if (c) c.bytes = Math.max(0, c.bytes + bytes);
  }
  forget(app: string): void {
    this.usageCache.delete(app);
  }

  /** 507 when the app would go over FILES_MAX_BYTES_PER_APP. */
  async assertQuota(app: string, adding = 0): Promise<void> {
    if (this.o.maxBytesPerApp <= 0) return;
    const used = await this.usage(app);
    if (used + adding > this.o.maxBytesPerApp) {
      throw new StoreError('quota_exceeded', 507, `this app's file store is full (${used} of ${this.o.maxBytesPerApp} bytes used, FILES_MAX_BYTES_PER_APP); delete files or wait for retention cleanup`);
    }
  }

  /**
   * Resolves a caller path inside the app folder: relative, '/'-separated, no `.`/`..`/empty
   * segments, no backslashes, and no symlink anywhere on the way. null when not allowed.
   * `''` is the app folder itself.
   */
  async resolve(app: string, rel: string, opts: { mustExist?: boolean } = {}): Promise<string | null> {
    const appDir = this.appDir(app);
    await mkdir(appDir, { recursive: true });
    const base = await realpath(appDir);
    const clean = rel.replace(/^\/+|\/+$/g, '');
    if (clean === '') return base;
    if (clean.length > 1024 || /[\\\0]/.test(clean) || /^[A-Za-z]:/.test(clean)) return null;
    const parts = clean.split('/');
    if (parts.some((p) => p === '' || p === '.' || p === '..')) return null;
    let cur = base;
    for (const p of parts) {
      cur = path.join(cur, p);
      const st = await lstat(cur).catch(() => null);
      if (!st) return opts.mustExist === false ? cur : null;
      if (st.isSymbolicLink()) return null;
    }
    const real = await realpath(cur).catch(() => null);
    if (!real) return null;
    const r = path.relative(base, real);
    return r.startsWith('..') || path.isAbsolute(r) ? null : real;
  }

  /** Lists a folder of the app (paths relative to the app folder). */
  async list(app: string, rel: string): Promise<{ path: string; entries: StoreEntry[] } | null> {
    const dir = await this.resolve(app, rel);
    if (!dir) return null;
    const st = await stat(dir).catch(() => null);
    if (!st?.isDirectory()) return null;
    const base = await realpath(this.appDir(app));
    const relDir = path.relative(base, dir).split(path.sep).join('/');
    const entries: StoreEntry[] = [];
    for (const name of (await readdir(dir)).sort()) {
      if (entries.length >= 1000) break;
      const s = await lstat(path.join(dir, name)).catch(() => null);
      if (!s) continue;
      const type = s.isSymbolicLink() ? 'link' : s.isDirectory() ? 'dir' : s.isFile() ? 'file' : null;
      if (!type) continue;
      entries.push({ name, path: relDir ? `${relDir}/${name}` : name, type, size: type === 'file' ? s.size : 0, modifiedAt: s.mtime.toISOString() });
    }
    return { path: relDir, entries };
  }

  /**
   * Deletes retention-expired run folders: tasks by their date folder, sessions by their last
   * change. `live` protects folders still in use. FILES_RETENTION_DAYS=0 keeps everything.
   */
  async cleanup(live: (dir: string) => boolean, now = Date.now()): Promise<number> {
    if (this.o.retentionDays <= 0) return 0;
    const cutoff = now - this.o.retentionDays * 86_400_000;
    const cutoffDate = new Date(cutoff).toISOString().slice(0, 10);
    let removed = 0;
    const apps = await readdir(this.root).catch(() => [] as string[]);
    for (const app of apps) {
      if (!APP_RE.test(app)) continue;
      const tasks = path.join(this.root, app, 'tasks');
      for (const day of await readdir(tasks).catch(() => [] as string[])) {
        if (!DATE_RE.test(day) || day >= cutoffDate) continue;
        const dayDir = path.join(tasks, day);
        let left = 0;
        for (const id of await readdir(dayDir).catch(() => [] as string[])) {
          const d = path.join(dayDir, id);
          if (live(d)) {
            left++;
            continue;
          }
          await rm(d, { recursive: true, force: true });
          removed++;
        }
        if (left === 0) await rm(dayDir, { recursive: true, force: true });
      }
      const sessions = path.join(this.root, app, 'sessions');
      for (const id of await readdir(sessions).catch(() => [] as string[])) {
        const d = path.join(sessions, id);
        if (live(d)) continue;
        const times = await Promise.all([d, path.join(d, 'in'), path.join(d, 'out')].map((p) => stat(p).then((s) => s.mtimeMs).catch(() => 0)));
        if (Math.max(...times) < cutoff) {
          await rm(d, { recursive: true, force: true });
          removed++;
        }
      }
      this.forget(app);
    }
    return removed;
  }
}

async function du(dir: string, depth = 0): Promise<number> {
  if (depth > 12) return 0;
  let total = 0;
  for (const name of await readdir(dir).catch(() => [] as string[])) {
    const p = path.join(dir, name);
    const s = await lstat(p).catch(() => null);
    if (!s || s.isSymbolicLink()) continue;
    total += s.isDirectory() ? await du(p, depth + 1) : s.size;
  }
  return total;
}

/** App folder name for a token: its configured name, or a stable short id from the owner id. */
export function appForOwner(ownerId: string, name: string | null | undefined): string {
  return name ?? `token-${ownerId.slice(0, 8)}`;
}
