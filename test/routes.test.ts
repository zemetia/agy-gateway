import { symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';
import { TaskManager } from '../src/tasks.js';
import { fakeRunner, multipartBody, PDF, PNG, setupAccounts, TOKEN_A, TOKEN_B, tempDir, testConfig, until } from './helpers.js';

const authA = { authorization: `Bearer ${TOKEN_A}` };
const authB = { authorization: `Bearer ${TOKEN_B}` };

describe('HTTP API', () => {
  let dir: string;
  let cleanup: () => void;
  let app: FastifyInstance;
  let tasks: TaskManager;
  let runner: ReturnType<typeof fakeRunner>;

  async function start(env: Record<string, string> = {}, r = fakeRunner({ outputs: { 'result.png': PNG, 'report.txt': 'hello', 'sub/deep.md': '# x' } })) {
    runner = r;
    const cfg = testConfig(path.join(dir, 'ws'), { ACCOUNTS_DIR: path.join(dir, 'accounts'), ...env });
    const { registry } = await setupAccounts(cfg.accountsDir, {
      main: { email: 'main@example.com', loggedIn: true },
      spare: { loggedIn: true },
      off: { email: 'off@example.com', loggedIn: false },
    });
    tasks = new TaskManager(cfg, runner, registry, { info: () => {}, warn: () => {} });
    await tasks.init();
    app = await buildApp({ cfg, tasks, accounts: registry });
    await app.ready();
  }

  beforeEach(() => {
    ({ dir, cleanup } = tempDir());
  });
  afterEach(async () => {
    await app?.close();
    await tasks?.close();
    cleanup();
  });

  const createSync = (body: Record<string, unknown>, headers = authA) =>
    app.inject({ method: 'POST', url: '/v1/tasks', headers, payload: { mode: 'sync', ...body } });

  describe('auth', () => {
    beforeEach(() => start());

    it('GET /health needs no auth and reports agy + account counts without secrets', async () => {
      const res = await app.inject({ method: 'GET', url: '/health' });
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body).toMatchObject({ status: 'ok', agy: { installed: true, version: '1.5.20' }, accounts: { total: 3, loggedIn: 2 } });
      expect(res.body).not.toContain('@example.com');
      expect(res.body).not.toContain('SECRET');
    });

    it.each([
      ['missing', {}],
      ['wrong', { authorization: `Bearer ${'z'.repeat(40)}` }],
      ['not bearer', { authorization: `Basic ${TOKEN_A}` }],
      ['empty bearer', { authorization: 'Bearer ' }],
    ])('rejects %s token with 401 on every /v1 route', async (_n, headers) => {
      for (const [method, url] of [
        ['POST', '/v1/tasks'],
        ['GET', '/v1/tasks/00000000-0000-4000-8000-000000000000'],
        ['GET', '/v1/tasks/00000000-0000-4000-8000-000000000000/artifacts/a.png'],
        ['DELETE', '/v1/tasks/00000000-0000-4000-8000-000000000000'],
        ['GET', '/v1/accounts'],
      ] as const) {
        const res = await app.inject({ method, url, headers, payload: method === 'POST' ? { prompt: 'x' } : undefined });
        expect(res.statusCode, `${method} ${url}`).toBe(401);
        expect(res.headers['www-authenticate']).toBe('Bearer');
      }
      expect(runner.calls).toHaveLength(0);
    });
  });

  describe('rate limit', () => {
    it('returns 429 with retry-after once a token exceeds RATE_LIMIT_PER_MIN', async () => {
      await start({ RATE_LIMIT_PER_MIN: '3' });
      const codes = [];
      for (let i = 0; i < 4; i++) codes.push((await app.inject({ method: 'GET', url: '/v1/accounts', headers: authA })).statusCode);
      expect(codes).toEqual([200, 200, 200, 429]);
      const limited = await app.inject({ method: 'GET', url: '/v1/accounts', headers: authA });
      expect(Number(limited.headers['retry-after'])).toBeGreaterThan(0);
      // Other tokens have their own budget.
      expect((await app.inject({ method: 'GET', url: '/v1/accounts', headers: authB })).statusCode).toBe(200);
    });
  });

  describe('POST /v1/tasks', () => {
    beforeEach(() => start({ AGY_TIER_MODELS: 'flash=gemini-3.8-flash-low', AGY_ALLOWED_MODELS: 'gemini-3.8-flash-low,gemini-4-hydrogen-high', MAX_FILE_BYTES: '1024', MAX_FILES: '3' }));

    it('runs a sync JSON task and returns output + artifacts', async () => {
      const res = await createSync({ prompt: 'make a chart', model: 'gemini-4-hydrogen-high' });
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body).toMatchObject({ status: 'succeeded', mode: 'sync', model: 'gemini-4-hydrogen-high', output: { text: 'done', agyStatus: 'SUCCESS' } });
      expect(body.ownerId).toBeUndefined();
      expect(body.artifacts.map((a: { name: string }) => a.name)).toEqual(['report.txt', 'result.png', 'sub/deep.md']);
      expect(body.artifacts[1]).toMatchObject({ mime: 'image/png', size: PNG.length, url: `/v1/tasks/${body.id}/artifacts/result.png` });
      expect(body.artifacts[1].base64).toBeUndefined();
    });

    it('returns 202 + Location for async tasks', async () => {
      const res = await app.inject({ method: 'POST', url: '/v1/tasks', headers: authA, payload: { prompt: 'x' } });
      expect(res.statusCode).toBe(202);
      expect(res.headers.location).toBe(`/v1/tasks/${res.json().id}`);
      expect(['queued', 'running', 'succeeded']).toContain(res.json().status);
    });

    it('inlines small artifacts as base64 when asked', async () => {
      const body = (await createSync({ prompt: 'x', inlineArtifacts: true })).json();
      const png = body.artifacts.find((a: { name: string }) => a.name === 'result.png');
      expect(Buffer.from(png.base64, 'base64').equals(PNG)).toBe(true);
    });

    it('maps tier to the configured model', async () => {
      const body = (await createSync({ prompt: 'x', tier: 'flash' })).json();
      expect(body.model).toBe('gemini-3.8-flash-low');
    });

    it.each([
      [{}, 'prompt'],
      [{ prompt: '   ' }, 'prompt'],
      [{ prompt: 'x', mode: 'later' }, 'mode'],
      [{ prompt: 'x', timeoutSec: 1 }, 'timeoutSec'],
      [{ prompt: 'x', timeoutSec: 99999 }, 'timeoutSec'],
      [{ prompt: 'x', model: '--dangerously-skip-permissions' }, 'model'],
      [{ prompt: 'x', effort: 'insane' }, 'effort'],
      [{ prompt: 'x', model: 'gemini-4-hydrogen-high', tier: 'flash' }, ''],
    ])('rejects invalid body %j with 400', async (payload, field) => {
      const res = await app.inject({ method: 'POST', url: '/v1/tasks', headers: authA, payload });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe('invalid_request');
      if (field) expect(res.json().issues.map((i: { path: string }) => i.path)).toContain(field);
      expect(runner.calls).toHaveLength(0);
    });

    it('rejects models outside AGY_ALLOWED_MODELS and unknown tiers', async () => {
      expect((await createSync({ prompt: 'x', model: 'claude-opus-4-6-thinking' })).statusCode).toBe(400);
      expect((await createSync({ prompt: 'x', tier: 'ultra' })).statusCode).toBe(400);
    });

    it('accepts multipart with an image and a pdf, sanitising names', async () => {
      const { payload, headers } = multipartBody({ prompt: 'describe these', mode: 'sync', timeoutSec: '30' }, [
        { name: '../../etc/photo.png', type: 'image/png', data: PNG },
        { name: 'doc.pdf', data: PDF },
      ]);
      const res = await app.inject({ method: 'POST', url: '/v1/tasks', headers: { ...headers, ...authA }, payload });
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body.inputs).toEqual([
        { name: 'photo.png', mime: 'image/png', size: PNG.length },
        { name: 'doc.pdf', mime: 'application/pdf', size: PDF.length },
      ]);
      expect(body.timeoutSec).toBe(30);
      expect(runner.calls[0]!.args[1]).toContain('in/photo.png');
    });

    it('accepts JSON files as base64', async () => {
      const res = await createSync({ prompt: 'x', files: [{ name: 'a.png', mime: 'image/png', contentBase64: PNG.toString('base64') }] });
      expect(res.statusCode).toBe(200);
      expect(res.json().inputs[0]).toMatchObject({ name: 'a.png', size: PNG.length });
    });

    it.each([
      ['evil.exe', 'application/octet-stream', Buffer.from('MZ....')],
      ['page.html', 'text/html', Buffer.from('<script>alert(1)</script>')],
      ['fake.png', 'image/png', Buffer.from('<script>alert(1)</script>')],
    ])('rejects disallowed or spoofed file %s with 415', async (name, type, data) => {
      const { payload, headers } = multipartBody({ prompt: 'x' }, [{ name, type, data }]);
      const res = await app.inject({ method: 'POST', url: '/v1/tasks', headers: { ...headers, ...authA }, payload });
      expect(res.statusCode).toBe(415);
      expect(res.json().error).toBe('file_rejected');
      expect(runner.calls).toHaveLength(0);
    });

    it('rejects files over MAX_FILE_BYTES and too many files with 413', async () => {
      const big = multipartBody({ prompt: 'x' }, [{ name: 'big.txt', type: 'text/plain', data: Buffer.alloc(2048, 0x41) }]);
      expect((await app.inject({ method: 'POST', url: '/v1/tasks', headers: { ...big.headers, ...authA }, payload: big.payload })).statusCode).toBe(413);
      const many = multipartBody({ prompt: 'x' }, [1, 2, 3, 4].map((i) => ({ name: `f${i}.txt`, type: 'text/plain', data: Buffer.from('hi') })));
      expect((await app.inject({ method: 'POST', url: '/v1/tasks', headers: { ...many.headers, ...authA }, payload: many.payload })).statusCode).toBe(413);
      const bigJson = await createSync({ prompt: 'x', files: [{ name: 'big.txt', contentBase64: Buffer.alloc(2048, 0x41).toString('base64') }] });
      expect(bigJson.statusCode).toBe(413);
      expect(runner.calls).toHaveLength(0);
    });

    it('rejects unexpected file fields', async () => {
      const { payload, headers } = multipartBody({ prompt: 'x' }, [{ field: 'avatar', name: 'a.png', type: 'image/png', data: PNG }]);
      expect((await app.inject({ method: 'POST', url: '/v1/tasks', headers: { ...headers, ...authA }, payload })).statusCode).toBe(400);
    });
  });

  describe('accounts', () => {
    beforeEach(() => start());

    it('GET /v1/accounts lists accounts with status and load, never secrets', async () => {
      const res = await app.inject({ method: 'GET', url: '/v1/accounts', headers: authA });
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body.selection).toBe('round-robin');
      expect(body.accounts).toEqual([
        { id: 'main', email: 'main@example.com', label: null, loggedIn: true, checkedAt: expect.any(String), lastUsedAt: null, running: 0, queued: 0, sessions: 0, login: null, verificationRequired: false, verification: null },
        { id: 'off', email: 'off@example.com', label: null, loggedIn: false, checkedAt: expect.any(String), lastUsedAt: null, running: 0, queued: 0, sessions: 0, login: null, verificationRequired: false, verification: null },
        { id: 'spare', email: null, label: null, loggedIn: true, checkedAt: expect.any(String), lastUsedAt: null, running: 0, queued: 0, sessions: 0, login: null, verificationRequired: false, verification: null },
      ]);
      expect(res.body).not.toMatch(/SECRET|refresh_token|oauth|accounts[\\/]/i);
    });

    it('runs a task as the requested account (id or email) and reports it', async () => {
      const res = await createSync({ prompt: 'x', account: 'main@example.com' });
      expect(res.statusCode).toBe(200);
      expect(res.json().account).toBe('main');
      expect(path.basename(runner.calls[0]!.env.HOME!)).toBe('main');
      const list = (await app.inject({ method: 'GET', url: '/v1/accounts', headers: authA })).json();
      expect(list.accounts.find((a: { id: string }) => a.id === 'main').lastUsedAt).toEqual(expect.any(String));
    });

    it('returns 404 for an unknown account and 409 for a signed-out one', async () => {
      const unknown = await createSync({ prompt: 'x', account: 'ghost' });
      expect(unknown.statusCode).toBe(404);
      expect(unknown.json().error).toBe('unknown_account');
      const off = await createSync({ prompt: 'x', account: 'off' });
      expect(off.statusCode).toBe(409);
      expect(off.json().error).toBe('account_logged_out');
      expect(runner.calls).toHaveLength(0);
    });
  });

  describe('GET/DELETE /v1/tasks/:id and artifacts', () => {
    beforeEach(() => start());

    it('returns the task to its owner only', async () => {
      const id = (await createSync({ prompt: 'x' })).json().id;
      expect((await app.inject({ method: 'GET', url: `/v1/tasks/${id}`, headers: authA })).json().status).toBe('succeeded');
      expect((await app.inject({ method: 'GET', url: `/v1/tasks/${id}`, headers: authB })).statusCode).toBe(404);
      expect((await app.inject({ method: 'GET', url: `/v1/tasks/${id}/artifacts/result.png`, headers: authB })).statusCode).toBe(404);
      expect((await app.inject({ method: 'GET', url: '/v1/tasks/not-a-uuid', headers: authA })).statusCode).toBe(404);
    });

    it('GET ?inline=1 includes base64', async () => {
      const id = (await createSync({ prompt: 'x' })).json().id;
      const body = (await app.inject({ method: 'GET', url: `/v1/tasks/${id}?inline=1`, headers: authA })).json();
      expect(body.artifacts.every((a: { base64?: string }) => typeof a.base64 === 'string')).toBe(true);
    });

    it('downloads artifacts (including nested) with safe headers', async () => {
      const id = (await createSync({ prompt: 'x' })).json().id;
      const png = await app.inject({ method: 'GET', url: `/v1/tasks/${id}/artifacts/result.png`, headers: authA });
      expect(png.statusCode).toBe(200);
      expect(png.headers['content-type']).toBe('image/png');
      expect(png.headers['content-disposition']).toBe('attachment; filename="result.png"');
      expect(png.headers['x-content-type-options']).toBe('nosniff');
      expect(png.rawPayload.equals(PNG)).toBe(true);
      const md = await app.inject({ method: 'GET', url: `/v1/tasks/${id}/artifacts/sub/deep.md`, headers: authA });
      expect(md.statusCode).toBe(200);
      expect(md.body).toBe('# x');
    });

    it.each([
      '..%2F..%2Fmeta%2Fx.json',
      '%2E%2E/in/x',
      '../in/photo.png',
      'sub/../../in/photo.png',
      '..%5C..%5Cin%5Cphoto.png',
      '%2Fetc%2Fpasswd',
      'missing.png',
    ])('blocks path traversal / unknown artifact %s with 404', async (name) => {
      const id = (await createSync({ prompt: 'x', files: [{ name: 'photo.png', contentBase64: PNG.toString('base64') }] })).json().id;
      // a secret next to out/ that must stay unreachable
      writeFileSync(path.join(tasks.taskDir(id), 'secret.txt'), 'nope');
      const res = await app.inject({ method: 'GET', url: `/v1/tasks/${id}/artifacts/${name}`, headers: authA });
      expect(res.statusCode).toBe(404);
      expect(res.body).not.toContain('nope');
    });

    it('does not serve symlinks out of out/', async () => {
      const id = (await createSync({ prompt: 'x' })).json().id;
      const out = tasks.outDir(id);
      writeFileSync(path.join(tasks.taskDir(id), 'secret.txt'), 'nope');
      try {
        symlinkSync(path.join(tasks.taskDir(id), 'secret.txt'), path.join(out, 'link.txt'));
      } catch {
        return; // no symlink privilege on this Windows host; covered on Linux
      }
      expect((await app.inject({ method: 'GET', url: `/v1/tasks/${id}/artifacts/link.txt`, headers: authA })).statusCode).toBe(404);
    });

    it('DELETE cancels a running task, kills it and removes the workspace', async () => {
      await app.close();
      await tasks.close();
      await start({}, fakeRunner({ delayMs: 60_000 }));
      const id = (await app.inject({ method: 'POST', url: '/v1/tasks', headers: authA, payload: { prompt: 'x' } })).json().id;
      await until(() => runner.calls.length === 1);
      const res = await app.inject({ method: 'DELETE', url: `/v1/tasks/${id}`, headers: authA });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ id, cancelled: true, deleted: true });
      expect(runner.calls[0]!.signal.aborted).toBe(true);
      expect((await app.inject({ method: 'GET', url: `/v1/tasks/${id}`, headers: authA })).statusCode).toBe(404);
    });

    it('DELETE ?keepFiles=1 only cancels and keeps the task readable', async () => {
      await app.close();
      await tasks.close();
      await start({}, fakeRunner({ delayMs: 60_000 }));
      const id = (await app.inject({ method: 'POST', url: '/v1/tasks', headers: authA, payload: { prompt: 'x' } })).json().id;
      await until(() => runner.calls.length === 1);
      const res = await app.inject({ method: 'DELETE', url: `/v1/tasks/${id}?keepFiles=1`, headers: authA });
      expect(res.json()).toMatchObject({ id, cancelled: true, deleted: false, status: 'cancelled' });
      expect((await app.inject({ method: 'GET', url: `/v1/tasks/${id}`, headers: authA })).json().status).toBe('cancelled');
    });

    it('DELETE of another owner\'s task is 404', async () => {
      const id = (await createSync({ prompt: 'x' })).json().id;
      expect((await app.inject({ method: 'DELETE', url: `/v1/tasks/${id}`, headers: authB })).statusCode).toBe(404);
      expect((await app.inject({ method: 'GET', url: `/v1/tasks/${id}`, headers: authA })).statusCode).toBe(200);
    });

    it('sync tasks that time out come back as failed/timeout', async () => {
      await app.close();
      await tasks.close();
      await start({}, fakeRunner({ delayMs: 60_000 }));
      const res = await createSync({ prompt: 'x', timeoutSec: 5 });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toMatchObject({ status: 'failed', error: { code: 'timeout' } });
    }, 15_000);
  });
});

