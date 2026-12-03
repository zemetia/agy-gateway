import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AccountError } from '../src/accounts.js';
import { composePrompt, parseAgyJson, QueueFullError, TaskManager } from '../src/tasks.js';
import { fakeRunner, ok, PNG, setupAccounts, tempDir, testConfig, until } from './helpers.js';

const silent = { info: () => {}, warn: () => {} };
type Spec = Record<string, { email?: string; loggedIn: boolean }>;

describe('TaskManager', () => {
  let dir: string;
  let cleanup: () => void;
  let managers: TaskManager[];
  beforeEach(() => {
    ({ dir, cleanup } = tempDir());
    managers = [];
  });
  afterEach(async () => {
    await Promise.all(managers.map((m) => m.close()));
    cleanup();
  });

  async function make(env: Record<string, string>, runner = fakeRunner(), spec: Spec = { main: { loggedIn: true } }) {
    const cfg = testConfig(path.join(dir, 'ws'), { ACCOUNTS_DIR: path.join(dir, 'accounts'), ...env });
    const acc = await setupAccounts(cfg.accountsDir, spec);
    const m = new TaskManager(cfg, runner, acc.registry, silent);
    await m.init();
    managers.push(m);
    return { m, cfg, runner, ...acc };
  }

  const task = (extra: Partial<Parameters<TaskManager['create']>[0]> = {}) => ({
    ownerId: 'o',
    prompt: 'p',
    files: [],
    mode: 'async' as const,
    ...extra,
  });

  it('runs agy in the task workspace with input files, json output and the account HOME', async () => {
    const { m, runner, cfg } = await make({ AGY_DEFAULT_MODEL: 'gemini-3.8-flash-low' }, fakeRunner({ outputs: { 'chart.png': PNG } }));
    const rec = await m.create(task({ prompt: 'describe', files: [{ name: 'a.png', mime: 'image/png', data: PNG }] }));
    await m.wait(rec.id);
    expect(rec.status).toBe('succeeded');
    expect(rec.account).toBe('main');
    expect(rec.output?.text).toBe('done');
    const call = runner.calls[0]!;
    expect(call.cwd).toBe(m.taskDir(rec.id));
    expect(existsSync(path.join(call.cwd, 'in', 'a.png'))).toBe(true);
    expect(call.args[0]).toBe('-p');
    expect(call.args).toContain('--output-format');
    expect(call.args).toContain('--disable-slash-commands');
    expect(call.args.join(' ')).toContain('--model gemini-3.8-flash-low');
    expect(call.args).not.toContain('--dangerously-skip-permissions');
    expect(call.args[1]).toContain('in/a.png');
    expect(call.args[1]).toContain('./out/');
    expect(call.env.HOME).toBe(path.join(cfg.accountsDir, 'main'));
    expect(call.env.AGY_CLI_FORCE_FILE_TOKEN_STORAGE).toBe('true');
    expect(call.timeoutMs).toBe(300_000);
    expect(await m.artifacts(rec.id)).toEqual([{ name: 'chart.png', mime: 'image/png', size: PNG.length, ref: 'chart.png', url: `/v1/tasks/${rec.id}/artifacts/chart.png` }]);
  });

  it('never passes gateway tokens to the agy process', async () => {
    process.env.AGY_GATEWAY_TOKENS = 'x'.repeat(40);
    try {
      const { m, runner } = await make({});
      const rec = await m.create(task());
      await m.wait(rec.id);
      expect(Object.keys(runner.calls[0]!.env).filter((k) => k.startsWith('AGY_GATEWAY_'))).toEqual([]);
    } finally {
      delete process.env.AGY_GATEWAY_TOKENS;
    }
  });

  it('limits global concurrency and queues the rest', async () => {
    const { m, runner } = await make({ MAX_CONCURRENCY: '2', MAX_CONCURRENCY_PER_ACCOUNT: '5' }, fakeRunner({ delayMs: 300 }));
    const recs = await Promise.all([1, 2, 3, 4].map(() => m.create(task())));
    await until(() => runner.calls.length === 2);
    expect(m.stats()).toMatchObject({ running: 2, queued: 2 });
    expect(recs.filter((r) => r.status === 'queued')).toHaveLength(2);
    await Promise.all(recs.map((r) => m.wait(r.id)));
    expect(recs.every((r) => r.status === 'succeeded')).toBe(true);
  });

  it('rejects new tasks when the queue is full', async () => {
    const { m } = await make({ MAX_CONCURRENCY: '1', MAX_QUEUE: '1' }, fakeRunner({ delayMs: 500 }));
    await m.create(task());
    await m.create(task());
    await expect(m.create(task())).rejects.toBeInstanceOf(QueueFullError);
  });

  it('fails a task with code=timeout when agy exceeds timeoutSec', async () => {
    const { m, runner } = await make({}, fakeRunner({ delayMs: 60_000 }));
    const rec = await m.create(task({ timeoutSec: 5 }));
    await m.wait(rec.id);
    expect(runner.calls[0]!.timeoutMs).toBe(5000);
    expect(rec.status).toBe('failed');
    expect(rec.error?.code).toBe('timeout');
  }, 15_000);

  it('caps timeoutSec at MAX_TIMEOUT_SEC', async () => {
    const { m, runner } = await make({ MAX_TIMEOUT_SEC: '60' });
    const rec = await m.create(task({ timeoutSec: 999 }));
    await m.wait(rec.id);
    expect(runner.calls[0]!.timeoutMs).toBe(60_000);
  });

  it('cancels a running task (abort reaches the runner) and a queued one', async () => {
    const { m, runner } = await make({ MAX_CONCURRENCY: '1' }, fakeRunner({ delayMs: 60_000 }));
    const a = await m.create(task());
    const b = await m.create(task());
    await until(() => a.status === 'running');
    expect(await m.cancel(b.id)).toBe(true);
    expect(b.status).toBe('cancelled');
    expect(await m.cancel(a.id)).toBe(true);
    expect(a.status).toBe('cancelled');
    expect(runner.calls).toHaveLength(1);
    expect(runner.calls[0]!.signal.aborted).toBe(true);
    expect(await m.cancel(a.id)).toBe(false);
  });

  it('maps agy failures (non-zero exit / non-SUCCESS status) to failed', async () => {
    const runner = fakeRunner({
      result: () => ({
        exitCode: 1,
        signal: null,
        stdout: JSON.stringify({ status: 'ERROR', error: 'quota exceeded', response: '' }),
        stderr: 'boom',
        timedOut: false,
        cancelled: false,
      }),
    });
    const { m } = await make({}, runner);
    const rec = await m.create(task());
    await m.wait(rec.id);
    expect(rec.status).toBe('failed');
    expect(rec.error).toMatchObject({ code: 'agy_failed', message: 'quota exceeded', detail: 'boom' });
  });

  it('removes finished tasks older than the TTL, and orphan workspaces', async () => {
    const { m } = await make({ TASK_TTL_SEC: '60' });
    const rec = await m.create(task());
    await m.wait(rec.id);
    expect(await m.cleanup(Date.now())).toBe(0);
    expect(await m.cleanup(Date.now() + 61_000)).toBe(1);
    expect(existsSync(m.taskDir(rec.id))).toBe(false);
    expect(m.get(rec.id, 'o')).toBeUndefined();
  });

  it('restores finished tasks after restart and fails tasks that were active', async () => {
    const { m, cfg, registry } = await make({}, fakeRunner({ delayMs: 60_000 }));
    const rec = await m.create(task({ prompt: 'top secret prompt' }));
    const metaFile = path.join(m.metaDir, `${rec.id}.json`);
    await until(() => readFileSync(metaFile, 'utf8').includes('"running"'));
    const raw = readFileSync(path.join(m.metaDir, `${rec.id}.json`), 'utf8');
    expect(JSON.parse(raw).status).toBe('running');
    expect(raw).not.toContain('top secret prompt');
    const m2 = new TaskManager(cfg, fakeRunner(), registry, silent);
    await m2.init();
    managers.push(m2);
    expect(m2.get(rec.id, 'o')).toMatchObject({ status: 'failed', error: { code: 'gateway_restarted' } });
  });

  it('hides tasks from other owners', async () => {
    const { m } = await make({});
    const rec = await m.create(task({ ownerId: 'o1' }));
    expect(m.get(rec.id, 'o1')).toBeDefined();
    expect(m.get(rec.id, 'o2')).toBeUndefined();
  });

  describe('accounts', () => {
    const three: Spec = { a1: { email: 'one@example.com', loggedIn: true }, a2: { loggedIn: true }, a3: { loggedIn: false } };

    it('round-robins unpinned tasks over signed-in accounts only', async () => {
      const { m, runner } = await make({ MAX_CONCURRENCY: '1' }, fakeRunner(), three);
      const recs = [];
      for (let i = 0; i < 4; i++) recs.push(await m.create(task()));
      await Promise.all(recs.map((r) => m.wait(r.id)));
      expect(recs.map((r) => r.account)).toEqual(['a1', 'a2', 'a1', 'a2']);
      expect(runner.calls.map((c) => path.basename(c.env.HOME!))).toEqual(['a1', 'a2', 'a1', 'a2']);
    });

    it('uses DEFAULT_ACCOUNT when ACCOUNT_SELECTION=default', async () => {
      const { m } = await make({ ACCOUNT_SELECTION: 'default', DEFAULT_ACCOUNT: 'a2' }, fakeRunner(), three);
      const rec = await m.create(task());
      expect(rec.account).toBe('a2');
      await m.wait(rec.id);
    });

    it('selects an explicit account by id or email', async () => {
      const { m } = await make({}, fakeRunner(), three);
      expect((await m.create(task({ account: 'a2' }))).account).toBe('a2');
      expect((await m.create(task({ account: 'ONE@example.com' }))).account).toBe('a1');
    });

    it('rejects unknown and signed-out accounts with clear errors', async () => {
      const { m } = await make({}, fakeRunner(), three);
      await expect(m.create(task({ account: 'nope' }))).rejects.toMatchObject({ statusCode: 404, code: 'unknown_account' });
      await expect(m.create(task({ account: 'a3' }))).rejects.toMatchObject({ statusCode: 409, code: 'account_logged_out' });
    });

    it('returns 503 when no account is signed in', async () => {
      const { m } = await make({}, fakeRunner(), { x: { loggedIn: false } });
      const err = await m.create(task()).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(AccountError);
      expect(err).toMatchObject({ statusCode: 503, code: 'no_account_available' });
    });

    it('enforces per-account concurrency without blocking other accounts', async () => {
      const { m, runner } = await make({ MAX_CONCURRENCY: '4', MAX_CONCURRENCY_PER_ACCOUNT: '1' }, fakeRunner({ delayMs: 400 }), three);
      const a = await m.create(task({ account: 'a1' }));
      const b = await m.create(task({ account: 'a1' }));
      const c = await m.create(task({ account: 'a2' }));
      await until(() => runner.calls.length === 2);
      expect([a.status, b.status, c.status]).toEqual(['running', 'queued', 'running']);
      expect(m.accountLoad('a1')).toEqual({ running: 1, queued: 1 });
      await Promise.all([a, b, c].map((r) => m.wait(r.id)));
      expect(b.status).toBe('succeeded');
      expect(runner.calls).toHaveLength(3);
    });

    it('marks an account signed-out when agy asks to sign in', async () => {
      const runner = fakeRunner({ result: () => ({ ...ok(''), exitCode: 1, stdout: '', stderr: 'Error: Please sign in to continue.' }) });
      const { m, registry } = await make({}, runner, three);
      const rec = await m.create(task({ account: 'a1' }));
      await m.wait(rec.id);
      expect(registry.get('a1')?.loggedIn).toBe(false);
    });
  });
});

describe('prompt helpers', () => {
  it('composePrompt lists inputs and the out/ rule', () => {
    const p = composePrompt('  hello ', [{ name: 'x.pdf' }]);
    expect(p.startsWith('hello\n')).toBe(true);
    expect(p).toContain('in/x.pdf');
    expect(p).toContain('./out/');
    expect(p).toMatch(/There is no shell/);
  });

  it('parseAgyJson reads the agy json envelope, tolerating log noise', () => {
    expect(parseAgyJson('{"status":"SUCCESS","response":"pong"}')).toMatchObject({ response: 'pong' });
    expect(parseAgyJson('warning: x\n{"status":"SUCCESS","response":"pong"}\n')).toMatchObject({ response: 'pong' });
    expect(parseAgyJson('plain text')).toBeNull();
    expect(parseAgyJson('')).toBeNull();
  });
});
