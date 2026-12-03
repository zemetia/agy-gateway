import { lstat, realpath } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Resolves `p` relative to `rootGiven` (against `rootReal`) and returns the `/`-separated
 * relative path inside `rootReal`, or `null` when it is outside: absolute elsewhere, `..`
 * segments, or a symlink (on the path or target) that leads out.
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
  if (!s || s.includes('\0') || /[\r\n]/.test(s)) return null;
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

/** Resolves a path inside the run folder's writable subfolders (default `in/`, `out/`), never the folder roots themselves. */
export async function resolveWritablePath(
  root: string,
  p: string,
  writable: string[] = ['in', 'out'],
): Promise<{ abs: string; rel: string } | null> {
  const rootReal = await realpath(root).catch(() => path.resolve(root));
  const rel = await resolveInside(rootReal, root, p);
  if (!rel || rel === '.') return null;
  const top = rel.split('/')[0]!;
  if (rel === top || !writable.includes(top)) return null;
  return { abs: path.join(rootReal, ...rel.split('/')), rel };
}

/** Resolves a readable path inside the run folder or any configured read-only directory (e.g. `library/`). */
export async function resolveReadablePath(
  root: string,
  p: string,
  readOnly: string[] = [path.join(root, 'library')],
): Promise<{ abs: string; rel: string; readOnly: boolean } | null> {
  const rootReal = await realpath(root).catch(() => path.resolve(root));
  const rel = await resolveInside(rootReal, root, p);
  if (rel !== null) {
    return { abs: rel === '.' ? rootReal : path.join(rootReal, ...rel.split('/')), rel, readOnly: false };
  }
  for (const ro of readOnly) {
    const roReal = await realpath(ro).catch(() => null);
    if (!roReal) continue;
    const x = await resolveInside(roReal, root, p);
    if (x !== null) {
      const prefix = path.basename(ro) || 'library';
      return {
        abs: x === '.' ? roReal : path.join(roReal, ...x.split('/')),
        rel: x === '.' ? prefix : `${prefix}/${x}`,
        readOnly: true,
      };
    }
  }
  return null;
}

/** True when `absPath` itself exists as a symbolic link / junction. */
export async function isSymlink(absPath: string): Promise<boolean> {
  return lstat(absPath).then(
    (s) => s.isSymbolicLink(),
    () => false,
  );
}
