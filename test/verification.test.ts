import { mkdirSync } from 'node:fs';
import path from 'node:path';
import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AccountRegistry } from '../src/accounts.js';
import { acpRunner } from '../src/acp-runner.js';
import { buildApp } from '../src/app.js';
import { createRedactor } from '../src/config.js';
import type { SessionEvent } from '../src/events.js';
import { SessionManager } from '../src/sessions.js';
import { Slots } from '../src/slots.js';
import { TaskManager } from '../src/tasks.js';
import { findVerificationMessage, findVerificationUrls, isVerificationReply, isVerificationUrl, scanAgyLogs, snapshotAgyLogs } from '../src/verification.js';
// @ts-expect-error plain .mjs test stub
import { writeAgyBlockLog } from './fake-agy-log.mjs';
import { FAKE_ACP, fakeRunner, ok, setupAccounts, TOKEN_A, tempDir, testConfig, until } from './helpers.js';

const URL_OK = 'https://accounts.google.com/v3/signin/continue?plt=FAKE123&flowName=VerifyAccount';
const BLOCK = '\n⚠ Verification Required\n';
const auth = { authorization: `Bearer ${TOKEN_A}` };
const silent = { info: () => {}, warn: () => {} };
const cliLog = (home: string) => path.join(home, '.gemini', 'antigravity-cli', 'cli.log');

describe('verification helpers', () => {
  it('recognises the block reply, not a normal answer that mentions it', () => {
    expect(isVerificationReply(BLOCK)).toBe(true);
    expect(isVerificationReply('Please verify your account in your browser to continue:')).toBe(true);
    expect(isVerificationReply('Hello world')).toBe(false);
    expect(isVerificationReply(`Here is how 2FA works. ${'x'.repeat(500)} verification required`)).toBe(false);
  });

  it('only allows https links on Google / Antigravity hosts', () => {
    expect(isVerificationUrl(URL_OK)).toBe(true);
    expect(isVerificationUrl('https://support.google.com/accounts?p=al_alert')).toBe(true);
    expect(isVerificationUrl('https://antigravity.google/appeal')).toBe(true);
    expect(isVerificationUrl('http://accounts.google.com/x')).toBe(false);
    expect(isVerificationUrl('https://accounts.google.com.evil.example/x')).toBe(false);
    expect(isVerificationUrl('https://user:pw@accounts.google.com/x')).toBe(false);
    expect(isVerificationUrl('https://evil.example/?u=https://accounts.google.com')).toBe(false);
  });

  it('prefers validation_url over other links, decodes JSON escapes, skips the OAuth page', () => {
    const text = `see https://support.google.com/accounts?p=al_alert and https://accounts.google.com/o/oauth2/auth?x=1
      "validation_url": "https://accounts.google.com/v3/signin/continue?a=1\\u0026b=2"`;
    expect(findVerificationUrls(text)).toEqual(['https://accounts.google.com/v3/signin/continue?a=1&b=2', 'https://support.google.com/accounts?p=al_alert']);
    expect(findVerificationMessage('"validation_error_message": "Verify your account to continue."')).toBe('Verify your account to continue.');
  });

  it('reads only what agy logged after the snapshot', async () => {
    const { dir, cleanup } = tempDir();
    try {
      writeAgyBlockLog(cliLog(dir));
      const snap = await snapshotAgyLogs(dir);
      expect((await scanAgyLogs(dir, snap)).seen).toBe(false);
      writeAgyBlockLog(cliLog(dir));
      expect(await scanAgyLogs(dir, snap)).toMatchObject({ seen: true, urls: [URL_OK], message: 'Verify your account to continue.' });
    } finally {
      cleanup();
    }
  });
});

describe('"Verification Required" (print engine, HTTP API)', () => {
  let dir: string;
  let cleanup: () => void;
  let app: FastifyInstance;
  let tasks: TaskManager;
  beforeEach(() => ({ dir, cleanup } = tempDir()));
  afterEach(async () => {
    await app?.close();
    await tasks?.close();
    cleanup();
  });

  async function start() {
    const cfg = testConfig(path.join(dir, 'ws'), { ACCOUNTS_DIR: path.join(dir, 'accounts'), TASK_ENGINE: 'print' });
    const acc = await setupAccounts(cfg.accountsDir, { main: { email: 'main@example.com', loggedIn: true }, spare: { loggedIn: true } });
    // `agy -p` for account "main" answers like agy did live: only the header, status SUCCESS; the
    // link is in agy's cli.log.
    const runner = fakeRunner({
      result: (req) => {
        if (path.basename(req.env.HOME!) !== 'main') return ok('fine');
        writeAgyBlockLog(cliLog(req.env.HOME!));
        return ok(BLOCK);
      },
    });
    tasks = new TaskManager(cfg, runner, acc.registry, silent);
    await tasks.init();
    app = await buildApp({ cfg, tasks, accounts: acc.registry });
    await app.ready();
    return { runner, ...acc };
  }

  const create = (body: Record<string, unknown>) => app.inject({ method: 'POST', url: '/v1/tasks', headers: auth, payload: { mode: 'sync', ...body } });
  const accounts = async (q = '') => (await app.inject({ method: 'GET', url: `/v1/accounts${q}`, headers: auth })).json().accounts as Record<string, unknown>[];

  it('fails the task with the link, marks the account, routes around it, re-checks on refresh', async () => {
    const { runner } = await start();
    const r = await create({ prompt: 'hi', account: 'main' });
    const body = r.json();
    expect(body.status).toBe('failed');
    expect(body.error).toMatchObject({ code: 'account_verification_required', verificationUrl: URL_OK });
    expect(body.error.message).toContain('Verify your account to continue.');

    const main = (await accounts()).find((a) => a.id === 'main')!;
    expect(main).toMatchObject({ verificationRequired: true, verification: { url: URL_OK } });
    expect((await accounts()).find((a) => a.id === 'spare')).toMatchObject({ verificationRequired: false, verification: null });

    // Round-robin skips the blocked account; pinning it answers 409 with the link.
    for (let i = 0; i < 3; i++) expect((await create({ prompt: 'x' })).json()).toMatchObject({ status: 'succeeded', account: 'spare' });
    const pinned = await create({ prompt: 'x', account: 'main' });
    expect(pinned.statusCode).toBe(409);
    expect(pinned.json()).toMatchObject({ error: 'account_verification_required', account: 'main', verificationUrl: URL_OK });
    expect(runner.calls.filter((c) => path.basename(c.env.HOME!) === 'main')).toHaveLength(1);

    // ?refresh=1 re-checks; the stub's probe does not answer the block, so it is cleared.
    expect((await accounts('?refresh=1')).find((a) => a.id === 'main')).toMatchObject({ verificationRequired: false });
  });
});

describe('"Verification Required" (ACP engine)', () => {
  let dir: string;
  let cleanup: () => void;
  beforeEach(() => ({ dir, cleanup } = tempDir()));
  afterEach(() => cleanup());

  it('task: failed with code and link instead of succeeded', async () => {
    const cfg = testConfig(path.join(dir, 'ws'), { ACCOUNTS_DIR: path.join(dir, 'accounts') });
    const { registry } = await setupAccounts(cfg.accountsDir, { main: { loggedIn: true } });
    const runner = acpRunner({ command: process.execPath, prefixArgs: [FAKE_ACP], killGraceMs: 500, stopGraceMs: 500, mode: 'default' });
    const m = new TaskManager(cfg, runner, registry, silent);
    await m.init();
    try {
      const rec = await m.create({ ownerId: 'o', prompt: 'VERIFY', files: [], mode: 'sync' });
      await m.wait(rec.id);
      expect(m.get(rec.id, 'o')).toMatchObject({ status: 'failed', error: { code: 'account_verification_required', verificationUrl: URL_OK } });
      expect(registry.get('main')!.verification).toMatchObject({ url: URL_OK });
      expect(registry.usable()).toHaveLength(0);
      // With no other account, a new task is refused with the same code and the link.
      await expect(m.create({ ownerId: 'o', prompt: 'hi', files: [], mode: 'sync' })).rejects.toMatchObject({ code: 'account_verification_required' });
    } finally {
      await m.close();
    }
  });

  it('session: error event with code and link, done is not end_turn, the next turn does not reach agy', async () => {
    const cfg = testConfig(path.join(dir, 'ws'), { ACCOUNTS_DIR: path.join(dir, 'accounts') });
    const { registry } = await setupAccounts(cfg.accountsDir, { main: { loggedIn: true } });
    const mgr = new SessionManager({ cfg, accounts: registry, redactor: createRedactor(cfg), slots: new Slots(4, 2), agy: { command: process.execPath, prefixArgs: [FAKE_ACP] } });
    await mgr.init();
    try {
      const s = await mgr.create({ ownerId: 'o', account: 'main' });
      const ev: SessionEvent[] = [];
      s.events.subscribe((e) => ev.push(e));
      const done = (id: string) => ev.find((e) => e.type === 'done' && e.turnId === id)?.data as { stopReason: string } | undefined;
      const t1 = (await s.send('VERIFY', [], 'queue')).turnId;
      await until(() => done(t1) !== undefined, 10_000);
      expect(ev.find((e) => e.type === 'error' && e.turnId === t1)?.data).toMatchObject({ code: 'account_verification_required', verificationUrl: URL_OK });
      expect(done(t1)!.stopReason).toBe('error');

      const t2 = (await s.send('hi', [], 'queue')).turnId;
      await until(() => done(t2) !== undefined, 10_000);
      expect(ev.find((e) => e.type === 'error' && e.turnId === t2)?.data).toMatchObject({ code: 'account_verification_required' });
      expect(ev.some((e) => e.type === 'text.delta' && e.turnId === t2)).toBe(false);
    } finally {
      await mgr.close();
    }
  });

  it('session without a logged link: error with verificationUrl null', async () => {
    const cfg = testConfig(path.join(dir, 'ws'), { ACCOUNTS_DIR: path.join(dir, 'accounts') });
    const { registry } = await setupAccounts(cfg.accountsDir, { main: { loggedIn: true } });
    const mgr = new SessionManager({ cfg, accounts: registry, redactor: createRedactor(cfg), slots: new Slots(4, 2), agy: { command: process.execPath, prefixArgs: [FAKE_ACP] } });
    await mgr.init();
    try {
      const s = await mgr.create({ ownerId: 'o' });
      const ev: SessionEvent[] = [];
      s.events.subscribe((e) => ev.push(e));
      const t1 = (await s.send('VERIFY_NOLINK', [], 'queue')).turnId;
      await until(() => ev.some((e) => e.type === 'done' && e.turnId === t1), 10_000);
      expect(ev.find((e) => e.type === 'error')?.data).toMatchObject({ code: 'account_verification_required', verificationUrl: null });
    } finally {
      await mgr.close();
    }
  });
});

describe('"Verification Required" (health probe)', () => {
  it('marks an account whose `agy models` run logs the block', async () => {
    const { dir, cleanup } = tempDir();
    try {
      mkdirSync(path.join(dir, 'main', '.gemini', 'antigravity-cli'), { recursive: true });
      const reg = new AccountRegistry({
        accountsDir: dir,
        trustedDir: '/workspace/tasks',
        forceFileTokenStorage: true,
        refreshIntervalMs: 60_000,
        exec: async (args, env) => {
          if (args[0] === '--version') return { code: 0, stdout: '1.5.21\n' };
          writeAgyBlockLog(cliLog(env.HOME!));
          return { code: 0, stdout: 'gemini-3.8-flash-low\tGemini\n' };
        },
      });
      await reg.refresh();
      expect(reg.get('main')).toMatchObject({ loggedIn: true, verification: { url: URL_OK } });
      expect(reg.usable()).toHaveLength(0);
    } finally {
      cleanup();
    }
  });
});
