import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { acpRunner } from '../src/acp-runner.js';
import { parseAgyJson, TaskManager } from '../src/tasks.js';
import { FAKE_ACP, setupAccounts, tempDir, testConfig, until } from './helpers.js';

const alive = (pid: number) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

describe('task engine "acp" (agy acp mocked)', () => {
  let dir: string;
  let cleanup: () => void;
  beforeEach(() => ({ dir, cleanup } = tempDir()));
  afterEach(() => cleanup());

  const runner = acpRunner({ command: process.execPath, prefixArgs: [FAKE_ACP], killGraceMs: 500, stopGraceMs: 500, mode: 'default' });
  const run = (prompt: string, opts: { timeoutMs?: number; signal?: AbortSignal } = {}) => {
    const cwd = path.join(dir, 'task');
    mkdirSync(cwd, { recursive: true });
    return runner({ args: [], task: { prompt }, cwd, env: { ...process.env, HOME: dir }, timeoutMs: opts.timeoutMs ?? 10_000, signal: opts.signal ?? new AbortController().signal });
  };

  it('returns the reply in the `agy -p --output-format json` shape', async () => {
    const r = await run('hi');
    expect(r).toMatchObject({ exitCode: 0, timedOut: false, cancelled: false });
    expect(parseAgyJson(r.stdout)).toMatchObject({ status: 'SUCCESS', response: 'Hello world', usage: { totalTokens: 15 }, stop_reason: 'end_turn' });
  });

  it('agy gets a private temp dir per process, removed when it exits', async () => {
    const r1 = await run('TMPDIR');
    const t1 = readFileSync(path.join(dir, 'task', 'tmpdir.txt'), 'utf8');
    await run('TMPDIR');
    const t2 = readFileSync(path.join(dir, 'task', 'tmpdir.txt'), 'utf8');
    expect(parseAgyJson(r1.stdout)!.response).toBe('wrote tmp');
    expect(path.basename(t1)).toMatch(/^agygw-run-/);
    expect(t1).not.toBe(t2);
    expect(path.resolve(t1)).not.toBe(path.resolve(tmpdir()));
    await until(() => !existsSync(t1) && !existsSync(t2));
  });

  it('denies permission requests', async () => {
    const r = await run('PERMISSION');
    const out = parseAgyJson(r.stdout)!;
    expect(out.response).toContain('"optionId":"deny"');
    expect(out.permissions_denied).toBe(1);
  });

  it('cancel: session/cancel first, the process tree is gone afterwards', async () => {
    const ac = new AbortController();
    const p = run('SPAWN SLOW', { signal: ac.signal });
    const pidFile = path.join(dir, 'task', 'spawned.pid');
    await until(() => existsSync(pidFile));
    const agy = Number(readFileSync(path.join(dir, 'task', 'agy.pid'), 'utf8'));
    const child = Number(readFileSync(pidFile, 'utf8'));
    ac.abort();
    const r = await p;
    expect(r.cancelled).toBe(true);
    expect(parseAgyJson(r.stdout)!.status).toBe('ERROR');
    await until(() => !alive(agy) && !alive(child));
  });

  it('timeout: an agy that ignores cancel is killed', async () => {
    const t = Date.now();
    const r = await run('HANG', { timeoutMs: 500 });
    expect(r.timedOut).toBe(true);
    expect(Date.now() - t).toBeLessThan(5000);
    const agy = Number(readFileSync(path.join(dir, 'task', 'agy.pid'), 'utf8'));
    await until(() => !alive(agy));
  });

  it('TaskManager runs a task through it and redacts the output', async () => {
    const cfg = testConfig(path.join(dir, 'ws'), { ACCOUNTS_DIR: path.join(dir, 'accounts') });
    const { registry } = await setupAccounts(cfg.accountsDir, { main: { loggedIn: true } });
    const m = new TaskManager(cfg, runner, registry, { info: () => {}, warn: () => {} });
    await m.init();
    const rec = await m.create({ ownerId: 'o', prompt: 'LEAK', files: [], mode: 'sync' });
    await m.wait(rec.id);
    expect(m.get(rec.id, 'o')).toMatchObject({ status: 'succeeded', output: { text: 'Saved [total.txt](out/total.txt) and token [REDACTED] done.' } });
    await m.close();
  });
});
