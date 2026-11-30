import { lstat, readdir, realpath } from 'node:fs/promises';
import path from 'node:path';

/** Allowed input types, keyed by extension. The extension decides the type; the client's declared
 *  MIME must agree (or be generic), and binary formats must match their magic bytes. */
export const ALLOWED_INPUT: Record<string, { mime: string; aliases?: string[]; magic?: (b: Buffer) => boolean }> = {
  png: { mime: 'image/png', magic: (b) => b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) },
  jpg: { mime: 'image/jpeg', aliases: ['image/jpg', 'image/pjpeg'], magic: (b) => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff },
  jpeg: { mime: 'image/jpeg', aliases: ['image/jpg', 'image/pjpeg'], magic: (b) => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff },
  webp: { mime: 'image/webp', magic: (b) => b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WEBP' },
  gif: { mime: 'image/gif', magic: (b) => /^GIF8[79]a$/.test(b.toString('latin1', 0, 6)) },
  pdf: { mime: 'application/pdf', magic: (b) => b.toString('latin1', 0, 5) === '%PDF-' },
  txt: { mime: 'text/plain' },
  md: { mime: 'text/markdown', aliases: ['text/plain', 'text/x-markdown'] },
  csv: { mime: 'text/csv', aliases: ['text/plain', 'application/csv', 'application/vnd.ms-excel'] },
  json: { mime: 'application/json', aliases: ['text/plain', 'text/json'] },
  docx: {
    mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    aliases: ['application/zip'],
    magic: isZip,
  },
  xlsx: {
    mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    aliases: ['application/zip'],
    magic: isZip,
  },
};

const GENERIC_MIMES = new Set(['', 'application/octet-stream', 'binary/octet-stream']);

function isZip(b: Buffer): boolean {
  return b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04;
}

/** MIME types used when serving output artifacts (anything else is octet-stream + attachment). */
const OUTPUT_MIME: Record<string, string> = {
  ...Object.fromEntries(Object.entries(ALLOWED_INPUT).map(([ext, v]) => [ext, v.mime])),
  svg: 'image/svg+xml',
  html: 'text/html',
  htm: 'text/html',
  xml: 'application/xml',
  zip: 'application/zip',
  mp3: 'audio/mpeg',
  ogg: 'audio/ogg',
  mp4: 'video/mp4',
  pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  ts: 'text/plain',
  js: 'text/plain',
  py: 'text/plain',
  yaml: 'text/plain',
  yml: 'text/plain',
};

export const extOf = (name: string) => path.extname(name).slice(1).toLowerCase();

export function outputMime(name: string): string {
  return OUTPUT_MIME[extOf(name)] ?? 'application/octet-stream';
}

export class FileRejected extends Error {
  constructor(
    message: string,
    readonly statusCode = 415,
  ) {
    super(message);
  }
}

/** Validates an uploaded file; returns the canonical MIME type or throws FileRejected. */
export function validateInputFile(name: string, declaredMime: string | undefined, data: Buffer): string {
  const ext = extOf(name);
  const rule = ALLOWED_INPUT[ext];
  if (!rule) throw new FileRejected(`file type ".${ext || '?'}" is not allowed`);
  const declared = (declaredMime ?? '').split(';')[0]!.trim().toLowerCase();
  if (!GENERIC_MIMES.has(declared) && declared !== rule.mime && !rule.aliases?.includes(declared)) {
    throw new FileRejected(`declared type "${declared}" does not match extension ".${ext}"`);
  }
  if (rule.magic && !rule.magic(data)) {
    throw new FileRejected(`content of "${name}" does not look like a .${ext} file`);
  }
  if (!rule.magic && data.includes(0)) {
    throw new FileRejected(`"${name}" contains binary data but is declared as text`);
  }
  return rule.mime;
}

/**
 * Turns an untrusted client filename into a safe flat basename: no directories, no leading dots,
 * only [A-Za-z0-9._-], bounded length, extension preserved.
 */
export function sanitizeFilename(raw: string, fallback = 'file'): string {
  const base = raw.split(/[\\/]/).pop() ?? '';
  const ascii = base.normalize('NFKD').replace(/[^\x20-\x7e]/g, '');
  let name = ascii
    .replace(/[^A-Za-z0-9._-]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/\.{2,}/g, '.')
    .replace(/^[._-]+/, '');
  const ext = path.extname(name);
  let stem = name.slice(0, name.length - ext.length).replace(/[._-]+$/, '');
  if (!stem) stem = fallback;
  name = stem.slice(0, 100 - Math.min(ext.length, 16)) + ext.slice(0, 16);
  return name;
}

/** Makes `name` unique within `taken` by appending -1, -2, ... before the extension. */
export function uniqueName(name: string, taken: Set<string>): string {
  if (!taken.has(name.toLowerCase())) return name;
  const ext = path.extname(name);
  const stem = name.slice(0, name.length - ext.length);
  for (let i = 1; ; i++) {
    const candidate = `${stem}-${i}${ext}`;
    if (!taken.has(candidate.toLowerCase())) return candidate;
  }
}

/**
 * Resolves an artifact name (may contain "/" for nested output folders) to an absolute path
 * inside `root`. Returns null for traversal attempts, absolute paths, symlinks or non-files.
 */
export async function resolveInside(root: string, name: string): Promise<string | null> {
  if (!name || name.includes('\0') || name.includes('\\') || path.isAbsolute(name) || /^[A-Za-z]:/.test(name)) return null;
  const parts = name.split('/');
  if (parts.some((p) => p === '' || p === '.' || p === '..')) return null;
  const rootReal = await realpath(root).catch(() => null);
  if (!rootReal) return null;
  const target = path.resolve(rootReal, ...parts);
  if (!isWithin(rootReal, target)) return null;
  try {
    // Refuse any symlink along the way, then double-check the real path.
    let cur = rootReal;
    for (const p of parts) {
      cur = path.join(cur, p);
      if ((await lstat(cur)).isSymbolicLink()) return null;
    }
    const st = await lstat(target);
    if (!st.isFile()) return null;
    const real = await realpath(target);
    return isWithin(rootReal, real) ? real : null;
  } catch {
    return null;
  }
}

function isWithin(root: string, p: string): boolean {
  const rel = path.relative(root, p);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

export type ArtifactInfo = { name: string; mime: string; size: number };

/** Lists regular files under `root` (recursively, max depth 5, symlinks skipped). */
export async function listArtifacts(root: string, maxEntries = 500): Promise<ArtifactInfo[]> {
  const out: ArtifactInfo[] = [];
  async function walk(dir: string, prefix: string, depth: number): Promise<void> {
    if (depth > 5 || out.length >= maxEntries) return;
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (out.length >= maxEntries) return;
      const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
      const abs = path.join(dir, ent.name);
      if (ent.isDirectory()) await walk(abs, rel, depth + 1);
      else if (ent.isFile()) {
        const st = await lstat(abs);
        out.push({ name: rel, mime: outputMime(ent.name), size: st.size });
      }
    }
  }
  await walk(root, '', 0);
  return out;
}
