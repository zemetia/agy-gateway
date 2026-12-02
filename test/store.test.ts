import { existsSync, lstatSync, mkdirSync, readFileSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';
import { createRedactor, loadConfig } from '../src/config.js';
import { WorkspacePolicy } from '../src/permissions.js';
import { SessionManager } from '../src/sessions.js';
import { FileStore } from '../src/store.js';
import { TaskManager } from '../src/tasks.js';
import { FAKE_ACP, fakeRunner, PNG, setupAccounts, TOKEN_A, TOKEN_B, tempDir, until } from './helpers.js';

const A = { authorization: `Bearer ${TOKEN_A}` };
const B = { authorization: `Bearer ${TOKEN_B}` };
const today = () => new Date().toISOString().slice(0, 10);

describe('file store over the HTTP API', () => {
  let dir: string;
  let cleanup: () => void;
  let app: FastifyInstance;
  let tasks: TaskManager;
  let filesDir: string;
  let runner: ReturnType<typeof fakeRunner>;

  async function start(env: Record<string, string> = {}) {
    filesDir = path.join(dir, 'files');
    const cfg = loadConfig({
      // A named token (app "wa-bot") and a plain one (app token-<id>).
      AGY_GATEWAY_TOKENS: `wa-bot:${TOKEN_A},${TOKEN_B}`,
      WORKSPACE_DIR: path.join(dir, 'ws'),
      FILES_DIR: filesDir,
      ACCOUNTS_DIR: path.join(dir, 'accounts'),
      LOG_LEVEL: 'silent',
      ...env,
    });
    const { registry } = await setupAccounts(cfg.accountsDir, { main: { loggedIn: true } });
    runner = fakeRunner({ outputs: { 'sales-summary.txt': 'total 42' } });
    tasks = new TaskManager(cfg, runner, registry, { info: () => {}, warn: () => {} });
    await tasks.init();
    const sessions = new SessionManager({ cfg, accounts: registry, redactor: tasks.redactor, slots: tasks.slots, store: tasks.store, agy: { command: process.execPath, prefixArgs: [FAKE_ACP] } });
    await sessions.init();
    app = await buildApp({ cfg, tasks, accounts: registry, sessions });
    await app.ready();
  }

  beforeEach(() => ({ dir, cleanup } = tempDir()));
  afterEach(async () => {
    await app?.close();
    await tasks?.close();
    cleanup();
  });

  const task = (headers = A, extra: Record<string, unknown> = {}) => app.inject({ method: 'POST', url: '/v1/tasks', headers, payload: { mode: 'sync', prompt: 'make a summary', ...extra } });
  const files = (p: string, headers = A) => app.inject({ method: 'GET', url: `/v1/files?path=${encodeURIComponent(p)}`, headers });

  it('lays tasks out per app and date, with in/, out/, the library link and the file rules in the prompt', async () => {
    await start();
    const r = (await task(A, { files: [{ name: 'data.png', mime: 'image/png', contentBase64: PNG.toString('base64') }] })).json();
    expect(r.status).toBe('succeeded');
    expect(r).toMatchObject({ app: 'wa-bot', folder: `tasks/${today()}/${r.id}` });
    const run = path.join(filesDir, 'wa-bot', 'tasks', today(), r.id);
    expect(existsSync(path.join(run, 'in', 'data.png'))).toBe(true);
    expect(readFileSync(path.join(run, 'out', 'sales-summary.txt'), 'utf8')).toBe('total 42');
    expect(lstatSync(path.join(run, 'library')).isSymbolicLink()).toBe(true);
    expect(runner.calls[0]!.cwd).toBe(run);
    const prompt = runner.calls[0]!.args[1]!;
    expect(prompt).toContain('only into ./out/');
    expect(prompt).toContain('./library/');
    expect(prompt).toContain('lowercase, hyphens, no spaces');
    expect(prompt).toContain('in/data.png');

    // Listing and download, paths relative to the app folder.
    const top = (await files('')).json();
    expect(top).toMatchObject({ app: 'wa-bot', path: '' });
    expect(top.entries.map((e: { name: string }) => e.name).sort()).toEqual(['library', 'tasks']);
    const out = (await files(`tasks/${today()}/${r.id}/out`)).json();
    expect(out.entries).toEqual([expect.objectContaining({ name: 'sales-summary.txt', path: `tasks/${today()}/${r.id}/out/sales-summary.txt`, type: 'file', size: 8 })]);
    const dl = await files(`tasks/${today()}/${r.id}/out/sales-summary.txt`);
    expect(dl.statusCode).toBe(200);
    expect(dl.body).toBe('total 42');
    // The plain token has its own app folder.
    const rb = (await task(B)).json();
    expect(rb.app).toMatch(/^token-[0-9a-f]{8}$/);
    expect(existsSync(path.join(filesDir, rb.app, 'tasks', today(), rb.id, 'out', 'sales-summary.txt'))).toBe(true);
  });

  it('keeps apps apart and refuses traversal and symlinks', async () => {
    await start();
    const r = (await task(A)).json();
    const p = `tasks/${today()}/${r.id}/out/sales-summary.txt`;
    expect((await files(p, B)).statusCode).toBe(404);
    expect((await app.inject({ method: 'DELETE', url: `/v1/files?path=${encodeURIComponent(p)}`, headers: B })).statusCode).toBe(404);
    expect((await app.inject({ method: 'GET', url: `/v1/tasks/${r.id}/artifacts/sales-summary.txt`, headers: B })).statusCode).toBe(404);
    const bApp = (await files('', B)).json().app as string;
    for (const bad of [`../wa-bot/${p}`, `../${bApp}`, '..', `${filesDir}/wa-bot/${p}`, 'tasks\\..\\..', 'tasks/./x', 'tasks//x', '/../../etc/passwd']) {
      const res = await files(bad, B);
      expect(res.statusCode, bad).toBeGreaterThanOrEqual(400);
      expect(res.body).not.toContain('total 42');
    }
    // A symlink planted in an app folder is never followed.
    mkdirSync(path.join(filesDir, bApp), { recursive: true });
    symlinkSync(path.join(filesDir, 'wa-bot'), path.join(filesDir, bApp, 'evil'), 'junction');
    expect((await files(`evil/${p}`, B)).statusCode).toBe(404);
    expect((await files('evil', B)).statusCode).toBe(404);
    // Run-folder library links are listed as links but cannot be entered.
    expect((await files(`tasks/${today()}/${r.id}/library`)).statusCode).toBe(404);
  });

  it('library: upload, list, read, delete; runs see it read-only; deleting a run keeps it', async () => {
    await start();
    const put = await app.inject({ method: 'PUT', url: '/v1/library/price-list.csv', headers: { ...A, 'content-type': 'text/csv' }, payload: 'item,price\napple,3\n' });
    expect(put.statusCode).toBe(201);
    expect((await app.inject({ method: 'GET', url: '/v1/library', headers: A })).json().entries).toEqual([expect.objectContaining({ name: 'price-list.csv', path: 'library/price-list.csv' })]);
    expect((await app.inject({ method: 'GET', url: '/v1/library/price-list.csv', headers: A })).body).toContain('apple,3');
    expect((await app.inject({ method: 'GET', url: '/v1/library/price-list.csv', headers: B })).statusCode).toBe(404);
    expect((await app.inject({ method: 'PUT', url: '/v1/library/..%2Fx.csv', headers: { ...A, 'content-type': 'text/csv' }, payload: 'a' })).statusCode).toBe(400);
    expect((await app.inject({ method: 'PUT', url: '/v1/library/run.exe', headers: { ...A, 'content-type': 'application/octet-stream' }, payload: 'MZ' })).statusCode).toBe(415);

    const r = (await task(A)).json();
    const run = path.join(filesDir, 'wa-bot', 'tasks', today(), r.id);
    expect(readFileSync(path.join(run, 'library', 'price-list.csv'), 'utf8')).toContain('apple');
    const policy = new WorkspacePolicy(run, ['in', 'out'], [path.join(run, 'library')]);
    expect(await policy.decide({ toolCall: { kind: 'read', locations: [{ path: 'library/price-list.csv' }] } })).toMatchObject({ allow: true, paths: ['library/price-list.csv'] });
    expect((await policy.decide({ toolCall: { kind: 'edit', locations: [{ path: 'library/price-list.csv' }] } })).allow).toBe(false);

    // Deleting the task folder removes the link, not the library.
    expect((await app.inject({ method: 'DELETE', url: `/v1/files?path=tasks/${today()}/${r.id}`, headers: A })).json()).toMatchObject({ deleted: true });
    expect(existsSync(run)).toBe(false);
    expect(existsSync(path.join(filesDir, 'wa-bot', 'library', 'price-list.csv'))).toBe(true);
    await app.inject({ method: 'DELETE', url: `/v1/tasks/${r.id}`, headers: A });
    expect(existsSync(path.join(filesDir, 'wa-bot', 'library', 'price-list.csv'))).toBe(true);
    expect((await app.inject({ method: 'DELETE', url: '/v1/library/price-list.csv', headers: A })).json()).toMatchObject({ deleted: true });
    expect((await app.inject({ method: 'DELETE', url: '/v1/files?path=', headers: A })).statusCode).toBe(400);
  });

  it('quota: 507 when an upload would go over FILES_MAX_BYTES_PER_APP', async () => {
    await start({ FILES_MAX_BYTES_PER_APP: '1000' });
    const big = Buffer.concat([PNG, Buffer.alloc(2000, 1)]);
    const r = await task(A, { files: [{ name: 'big.png', mime: 'image/png', contentBase64: big.toString('base64') }] });
    expect(r.statusCode).toBe(507);
    expect(r.json()).toMatchObject({ error: 'quota_exceeded' });
    const put = await app.inject({ method: 'PUT', url: '/v1/library/big.png', headers: { ...A, 'content-type': 'image/png' }, payload: big });
    expect(put.statusCode).toBe(507);
    // Another app is not affected.
    expect((await task(B)).json().status).toBe('succeeded');
  });

  it('closing a session keeps its files unless deleteFiles=1', async () => {
    await start();
    const s1 = (await app.inject({ method: 'POST', url: '/v1/sessions', headers: A, payload: { text: 'ARTIFACT' } })).json();
    expect(s1).toMatchObject({ app: 'wa-bot', folder: `sessions/${s1.id}` });
    const sdir = path.join(filesDir, 'wa-bot', 'sessions', s1.id);
    await until(() => existsSync(path.join(sdir, 'out', 'result.txt')), 10_000);
    expect((await app.inject({ method: 'DELETE', url: `/v1/files?path=sessions/${s1.id}`, headers: A })).statusCode).toBe(409);
    expect((await app.inject({ method: 'DELETE', url: `/v1/sessions/${s1.id}`, headers: A })).json()).toMatchObject({ closed: true, filesDeleted: false });
    expect(existsSync(path.join(sdir, 'out', 'result.txt'))).toBe(true);
    expect((await files(`sessions/${s1.id}/out`)).json().entries.map((e: { name: string }) => e.name)).toContain('result.txt');

    const s2 = (await app.inject({ method: 'POST', url: '/v1/sessions', headers: A, payload: {} })).json();
    expect((await app.inject({ method: 'DELETE', url: `/v1/sessions/${s2.id}?deleteFiles=1`, headers: A })).json()).toMatchObject({ closed: true, filesDeleted: true });
    expect(existsSync(path.join(filesDir, 'wa-bot', 'sessions', s2.id))).toBe(false);
  });
});

describe('FileStore retention', () => {
  let dir: string;
  let cleanup: () => void;
  beforeEach(() => ({ dir, cleanup } = tempDir()));
  afterEach(() => cleanup());

  const day = 86_400_000;
  const make = (rel: string) => {
    const p = path.join(dir, ...rel.split('/'));
    mkdirSync(path.join(p, 'out'), { recursive: true });
    writeFileSync(path.join(p, 'out', 'x.txt'), 'x');
    return p;
  };
  const age = (p: string, days: number) => {
    const t = new Date(Date.now() - days * day);
    for (const q of [path.join(p, 'out', 'x.txt'), path.join(p, 'out'), p]) utimesSync(q, t, t);
  };

  it('removes expired task and session folders, keeps fresh ones, live ones and the library', async () => {
    const old = new Date(Date.now() - 40 * day).toISOString().slice(0, 10);
    const oldTask = make(`app1/tasks/${old}/11111111-1111-4111-8111-111111111111`);
    const liveTask = make(`app1/tasks/${old}/22222222-2222-4222-8222-222222222222`);
    const newTask = make(`app1/tasks/${today()}/33333333-3333-4333-8333-333333333333`);
    const oldSession = make('app1/sessions/44444444-4444-4444-8444-444444444444');
    const newSession = make('app1/sessions/55555555-5555-4555-8555-555555555555');
    const lib = make('app1/library');
    age(oldSession, 40);
    age(lib, 400);
    const store = new FileStore({ dir, retentionDays: 30, maxBytesPerApp: 0 });
    const removed = await store.cleanup((d) => path.resolve(d) === path.resolve(liveTask));
    expect(removed).toBe(2);
    expect(existsSync(oldTask)).toBe(false);
    expect(existsSync(oldSession)).toBe(false);
    for (const keep of [liveTask, newTask, newSession, lib]) expect(existsSync(keep), keep).toBe(true);
  });

  it('FILES_RETENTION_DAYS=0 keeps everything', async () => {
    const old = new Date(Date.now() - 400 * day).toISOString().slice(0, 10);
    const t = make(`app1/tasks/${old}/11111111-1111-4111-8111-111111111111`);
    expect(await new FileStore({ dir, retentionDays: 0, maxBytesPerApp: 0 }).cleanup(() => false)).toBe(0);
    expect(existsSync(t)).toBe(true);
  });
});

describe('redaction of file store paths', () => {
  it('turns absolute run-folder and library paths into relative ones; other apps paths stay relative to their run', () => {
    const { dir, cleanup } = tempDir();
    try {
      const cfg = loadConfig({ AGY_GATEWAY_TOKENS: TOKEN_A, WORKSPACE_DIR: path.join(dir, 'ws'), FILES_DIR: path.join(dir, 'files'), LOG_LEVEL: 'silent' });
      const r = createRedactor(cfg);
      const id = '0f8fad5b-d9cb-469f-a165-70867728950e';
      const root = path.join(dir, 'files').replace(/\\/g, '/');
      expect(r.redact(`saved ${root}/wa-bot/tasks/2026-12-02/${id}/out/total.txt ok`)).toBe('saved out/total.txt ok');
      expect(r.redact(`saved ${root}/wa-bot/sessions/${id}/out/a.png ok`)).toBe('saved out/a.png ok');
      expect(r.redact(`read ${root}/wa-bot/library/prices.csv ok`)).toBe('read library/prices.csv ok');
      expect(r.redact(`see ${root}/wa-bot/secret.txt`)).toBe('see [path]');
    } finally {
      cleanup();
    }
  });
});
