import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { listArtifacts, outputMime, resolveInside, sanitizeFilename, type ArtifactInfo } from './files.js';
import type { Redactor } from './redact.js';

export class ArtifactError extends Error {
  constructor(
    readonly code: string,
    readonly statusCode: number,
    message: string,
  ) {
    super(message);
  }
}

export type PublicArtifact = ArtifactInfo & { url: string; ref: string; base64?: string };
export type ArtifactLimits = { maxBytes: number; maxTextBytes: number };

const aliasOf = (name: string) => `~${createHash('sha256').update(name).digest('hex').slice(0, 24)}`;

/** Names that contain something to redact are addressed by an opaque alias instead. */
export function publicName(r: Redactor, name: string): { name: string; ref: string } {
  const clean = r.redact(name);
  return clean === name ? { name, ref: name } : { name: clean, ref: aliasOf(name) };
}

export const artifactUrl = (base: string, ref: string) => `${base}/artifacts/${ref.split('/').map(encodeURIComponent).join('/')}`;

export async function listPublic(r: Redactor, outDir: string, base: string): Promise<PublicArtifact[]> {
  return (await listArtifacts(outDir)).map((a) => {
    const p = publicName(r, a.name);
    return { name: p.name, mime: a.mime, size: a.size, ref: p.ref, url: artifactUrl(base, p.ref) };
  });
}

const isTextName = (name: string) => /^text\/|json|xml|svg/.test(outputMime(name)) && !/openxml/.test(outputMime(name));

/** UTF-8 or UTF-16 (with BOM) text, or null when the bytes are not text. */
function decodeText(data: Buffer): string | null {
  if (data[0] === 0xff && data[1] === 0xfe) return new TextDecoder('utf-16le').decode(data);
  if (data[0] === 0xfe && data[1] === 0xff) return new TextDecoder('utf-16be').decode(data);
  if (data.includes(0)) return null;
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data);
  } catch {
    return null;
  }
}

/**
 * Reads an artifact for delivery. Anything that decodes as text is redacted, whatever its
 * extension. Binary data cannot be redacted reliably; it is only refused when it contains a known
 * secret value byte for byte.
 */
export async function readArtifact(r: Redactor, outDir: string, ref: string, lim: ArtifactLimits): Promise<{ data: Buffer; mime: string; filename: string } | null> {
  let name = ref;
  if (/^~[0-9a-f]{24}$/.test(ref)) {
    const hit = (await listArtifacts(outDir)).find((a) => aliasOf(a.name) === ref);
    if (!hit) return null;
    name = hit.name;
  }
  const file = await resolveInside(outDir, name);
  if (!file) return null;
  const fh = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)).catch(() => null);
  if (!fh) return null;
  let raw: Buffer;
  try {
    const st = await fh.stat();
    if (!st.isFile()) return null;
    if (st.size > lim.maxBytes) throw new ArtifactError('artifact_too_large', 413, 'artifact exceeds ARTIFACT_MAX_BYTES');
    raw = await fh.readFile();
  } finally {
    await fh.close();
  }
  const mime = outputMime(name);
  const filename = sanitizeFilename(r.redact(name).split('/').pop()!);
  const text = decodeText(raw) ?? (isTextName(name) ? raw.toString('latin1') : null);
  if (text !== null) {
    if (raw.length > lim.maxTextBytes) throw new ArtifactError('artifact_too_large', 413, 'text artifact is too large to redact (ARTIFACT_MAX_TEXT_BYTES)');
    return { data: Buffer.from(r.redact(text)), mime, filename };
  }
  if (r.containsSecret(raw)) throw new ArtifactError('artifact_blocked', 403, 'artifact contains a known secret value');
  return { data: raw, mime, filename };
}
