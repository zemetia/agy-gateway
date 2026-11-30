import { mkdirSync, realpathSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { FileRejected, listArtifacts, resolveInside, sanitizeFilename, uniqueName, validateInputFile } from '../src/files.js';
import { PDF, PNG, tempDir } from './helpers.js';

describe('sanitizeFilename', () => {
  it.each([
    ['../../etc/passwd', 'passwd'],
    ['..\\..\\windows\\win.ini', 'win.ini'],
    ['.hidden.png', 'hidden.png'],
    ['my photo (1).jpg', 'my_photo_1.jpg'],
    ['résumé.pdf', 'resume.pdf'],
    ['a\u0000b.txt', 'ab.txt'],
    ['...', 'file'],
    ['', 'file'],
    ['data..csv', 'data.csv'],
  ])('%j -> %j', (input, expected) => {
    expect(sanitizeFilename(input)).toBe(expected);
  });

  it('bounds the length and keeps the extension', () => {
    const n = sanitizeFilename('x'.repeat(500) + '.png');
    expect(n.length).toBeLessThanOrEqual(100);
    expect(n.endsWith('.png')).toBe(true);
  });

  it('dedupes case-insensitively', () => {
    expect(uniqueName('a.png', new Set(['a.png', 'a-1.png']))).toBe('a-2.png');
    expect(uniqueName('A.png', new Set(['a.png']))).toBe('A-1.png');
  });
});

describe('validateInputFile (allowlist)', () => {
  it('accepts allowed types with matching content', () => {
    expect(validateInputFile('a.png', 'image/png', PNG)).toBe('image/png');
    expect(validateInputFile('a.png', 'application/octet-stream', PNG)).toBe('image/png');
    expect(validateInputFile('a.pdf', undefined, PDF)).toBe('application/pdf');
    expect(validateInputFile('n.md', 'text/plain', Buffer.from('# hi'))).toBe('text/markdown');
    expect(validateInputFile('d.json', 'application/json', Buffer.from('{}'))).toBe('application/json');
    expect(validateInputFile('d.docx', undefined, Buffer.from([0x50, 0x4b, 0x03, 0x04, 0]))).toMatch(/wordprocessingml/);
  });

  it.each([
    ['evil.exe', 'application/octet-stream', Buffer.from('MZ')],
    ['script.sh', 'text/plain', Buffer.from('#!/bin/sh')],
    ['page.html', 'text/html', Buffer.from('<html>')],
    ['noext', undefined, Buffer.from('x')],
  ])('rejects disallowed extension %s', (name, mime, data) => {
    expect(() => validateInputFile(name, mime, data)).toThrow(FileRejected);
  });

  it('rejects a declared MIME that contradicts the extension', () => {
    expect(() => validateInputFile('a.png', 'text/html', PNG)).toThrow(/does not match/);
  });

  it('rejects content that does not match the extension (magic bytes)', () => {
    expect(() => validateInputFile('a.png', 'image/png', Buffer.from('<script>'))).toThrow(/does not look like/);
    expect(() => validateInputFile('a.pdf', undefined, PNG)).toThrow(/does not look like/);
  });

  it('rejects binary data in text files', () => {
    expect(() => validateInputFile('a.txt', 'text/plain', Buffer.from([0x41, 0, 0x42]))).toThrow(/binary/);
  });
});

describe('resolveInside / listArtifacts (path traversal)', () => {
  let root: string;
  let cleanup: () => void;
  beforeEach(() => {
    const t = tempDir();
    cleanup = t.cleanup;
    root = path.join(t.dir, 'out');
    mkdirSync(path.join(root, 'sub'), { recursive: true });
    writeFileSync(path.join(root, 'a.png'), PNG);
    writeFileSync(path.join(root, 'sub', 'b.txt'), 'hi');
    writeFileSync(path.join(t.dir, 'secret.txt'), 'nope');
  });
  afterEach(() => cleanup());

  it('resolves files inside the root', async () => {
    expect(await resolveInside(root, 'a.png')).toBe(realpathSync.native(path.join(root, 'a.png')));
    expect(await resolveInside(root, 'sub/b.txt')).not.toBeNull();
  });

  it.each(['../secret.txt', 'sub/../../secret.txt', '/etc/passwd', 'C:/Windows/win.ini', '..\\secret.txt', 'sub\\b.txt', '', '.', 'sub', 'sub//b.txt', 'a.png\0', 'missing.txt'])(
    'rejects %j',
    async (name) => {
      expect(await resolveInside(root, name)).toBeNull();
    },
  );

  it('rejects symlinks pointing outside', async () => {
    try {
      symlinkSync(path.join(root, '..', 'secret.txt'), path.join(root, 'link.txt'));
    } catch {
      return; // symlinks need privileges on Windows; covered on Linux/CI
    }
    expect(await resolveInside(root, 'link.txt')).toBeNull();
    expect((await listArtifacts(root)).map((a) => a.name)).not.toContain('link.txt');
  });

  it('lists nested artifacts with mime and size', async () => {
    expect(await listArtifacts(root)).toEqual([
      { name: 'a.png', mime: 'image/png', size: PNG.length },
      { name: 'sub/b.txt', mime: 'text/plain', size: 2 },
    ]);
    expect(await listArtifacts(path.join(root, 'nope'))).toEqual([]);
  });
});
