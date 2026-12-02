import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createRunTmp, sweepRunTmp } from '../src/proc.js';
import { spawnRunner } from '../src/runner.js';
import { sleep, tempDir } from './helpers.js';

// A stand-in for agy: a Node script that can spawn a grandchild and sleep.
const FAKE_AGY = `
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const args = process.argv.slice(2);
const mode = process.env.FAKE_MODE;
if (mode === 'ok') {
  process.stdout.write(JSON.stringify({ status: 'SUCCESS', response: 'hi ' + args.join(' '), cwd: process.cwd() }));
  process.exit(0);
}
if (mode === 'tmp') {
  fs.writeFileSync(require('node:path').join(process.env.TMPDIR, 'x.txt'), 'x');
  process.stdout.write(JSON.stringify({ tmp: process.env.TMPDIR, temp: process.env.TEMP }));
  process.exit(0);
}
if (mode === 'hang') {
  const gc = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
  fs.writeFileSync('grandchild.pid', String(gc.pid));
  setInterval(() => {}, 1000);
}
`;

const alive = (pid: number) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

describe('spawnRunner', () => {
  let dir: string;
  let cleanup: () => void;
  let script: string;
  beforeEach(() => {
    ({ dir, cleanup } = tempDir());
    script = path.join(dir, 'fake-agy.cjs');
    writeFileSync(script, FAKE_AGY);
  });
  afterEach(() => cleanup());

  const run = (mode: string, timeoutMs: number, signal = new AbortController().signal) =>
    spawnRunner(process.execPath, [script], 200)({ args: ['-p', 'x'], cwd: dir, env: { ...process.env, FAKE_MODE: mode }, timeoutMs, signal });

  it('captures stdout and runs in the task cwd', async () => {
    const r = await run('ok', 10_000);
    expect(r.exitCode).toBe(0);
    expect(r.timedOut).toBe(false);
    const out = JSON.parse(r.stdout);
    expect(out.response).toBe('hi -p x');
    expect(path.resolve(out.cwd).toLowerCase()).toBe(path.resolve(dir).toLowerCase());
  });

  it('kills the whole process tree on timeout', async () => {
    const t0 = Date.now();
    const r = await run('hang', 1500);
    expect(r.timedOut).toBe(true);
    expect(Date.now() - t0).toBeLessThan(8000);
    const pidFile = path.join(dir, 'grandchild.pid');
    expect(existsSync(pidFile)).toBe(true);
    const gc = Number(readFileSync(pidFile, 'utf8'));
    await sleep(500);
    expect(alive(gc)).toBe(false);
  });

  it('kills the process tree when aborted (cancel)', async () => {
    const ac = new AbortController();
    const p = run('hang', 60_000, ac.signal);
    await sleep(800);
    ac.abort();
    const r = await p;
    expect(r.cancelled).toBe(true);
    expect(r.timedOut).toBe(false);
    const gc = Number(readFileSync(path.join(dir, 'grandchild.pid'), 'utf8'));
    await sleep(500);
    expect(alive(gc)).toBe(false);
  });

  it('reports a missing binary as a failed run instead of throwing', async () => {
    const r = await spawnRunner(path.join(dir, 'does-not-exist'))({ args: [], cwd: dir, env: process.env, timeoutMs: 5000, signal: new AbortController().signal });
    expect(r.exitCode).toBeNull();
    expect(r.stderr).toMatch(/failed to start agy/);
  });
});

describe('private agy temp dir', () => {
  let dir: string;
  let cleanup: () => void;
  beforeEach(() => ({ dir, cleanup } = tempDir()));
  afterEach(() => cleanup());

  it('spawnRunner points TMPDIR/TEMP at a fresh folder and removes it afterwards', async () => {
    const script = path.join(dir, 'fake-agy.cjs');
    writeFileSync(script, FAKE_AGY);
    const run = spawnRunner(process.execPath, [script], 500);
    const r = await run({ args: [], cwd: dir, env: { ...process.env, FAKE_MODE: 'tmp' }, timeoutMs: 10_000, signal: new AbortController().signal });
    const out = JSON.parse(r.stdout) as { tmp: string; temp: string };
    expect(path.basename(out.tmp)).toMatch(/^agygw-run-/);
    expect(out.temp).toBe(out.tmp);
    expect(existsSync(out.tmp)).toBe(false);
  });

  it('sweepRunTmp removes leftovers and nothing else', () => {
    const a = createRunTmp('left-1', dir);
    writeFileSync(path.join(a.dir, 'f'), 'x');
    writeFileSync(path.join(dir, 'other.txt'), 'keep');
    expect(sweepRunTmp(dir)).toBe(1);
    expect(existsSync(a.dir)).toBe(false);
    expect(existsSync(path.join(dir, 'other.txt'))).toBe(true);
  });
});
