import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AccountRegistry, CREDENTIAL_FILE } from '../src/accounts.js';
import { buildApp } from '../src/app.js';
import { LoginManager } from '../src/login.js';
import { TaskManager } from '../src/tasks.js';
import { fakeRunner, ok, tempDir, testConfig, TOKEN_A, TOKEN_B, until } from './helpers.js';

const FAKE_LOGIN = path.join(__dirname, 'fake-agy-login.mjs');
const auth = { authorization: `Bearer ${TOKEN_A}` };
const alive = (pid: number) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};
const cred = (over: Record<string, unknown> = {}) => ({
  token: { access_token: 'ya29.imported-access-token-123456', token_type: 'Bearer', refresh_token: '1//0imported-refresh-token-abcdef', expiry: '2030-01-01T00:00:00Z', expires_in: 3599 },
  auth_method: 'personal',
  id_token_email: 'owner.person@example.com',
  writer_id: 'some-writer-id',
  ...over,
});

describe('account sign-in over the API (agy mocked)', () => {
  let dir: string;
  let cleanup: () => void;
  let app: FastifyInstance;
  let tasks: TaskManager;
  let accounts: AccountRegistry;
  let logins: LoginManager;

  async function start(opts: { timeoutMs?: number; taskOutput?: string } = {}) {
    const cfg = testConfig(path.join(dir, 'ws'), { ACCOUNTS_DIR: path.join(dir, 'accounts'), RATE_LIMIT_PER_MIN: '1000' });
    // `agy models` succeeds exactly when the account HOME holds agy's credential file.
    accounts = new AccountRegistry({
      accountsDir: cfg.accountsDir,
      trustedDir: [],
      forceFileTokenStorage: true,
      refreshIntervalMs: 60_000,
      exec: async (args, env) => {
        if (args[0] === '--version') return { code: 0, stdout: '1.5.20\n' };
        const file = path.join(env.HOME!, '.gemini', 'antigravity-cli', CREDENTIAL_FILE);
        const c = existsSync(file) ? (JSON.parse(readFileSync(file, 'utf8')) as { token: { refresh_token: string } }) : null;
        return c && !c.token.refresh_token.includes('REVOKED') ? { code: 0, stdout: 'gemini-x\tGemini X\n' } : { code: 1, stdout: 'Please sign in\n' };
      },
    });
    await accounts.scan();
    tasks = new TaskManager(cfg, fakeRunner({ result: () => ok(opts.taskOutput ?? 'done') }), accounts, { info: () => {}, warn: () => {} });
    await tasks.init();
    logins = new LoginManager(accounts, tasks.redactor, { agyBin: process.execPath, prefixArgs: [FAKE_LOGIN], timeoutMs: opts.timeoutMs ?? 30_000, killGraceMs: 500 });
    app = await buildApp({ cfg, tasks, accounts, logins });
    await app.ready();
  }
  const req = (method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', url: string, payload?: object, headers = auth) => app.inject({ method, url, payload, headers });
  const pidOf = (id: string) => Number(readFileSync(path.join(accounts.homeOf(id), 'login.pid'), 'utf8'));

  beforeEach(() => ({ dir, cleanup } = tempDir()));
  afterEach(async () => {
    logins?.close();
    await app?.close();
    await tasks?.close();
    cleanup();
  });

  it('creates an account, signs it in with URL + code, records the e-mail, and leaves no process', async () => {
    await start();
    const created = await req('POST', '/v1/accounts', { id: 'main', label: 'Main' });
    expect(created.statusCode).toBe(201);
    expect(created.json()).toMatchObject({ id: 'main', label: 'Main', loggedIn: null });
    expect((await req('POST', '/v1/accounts', { id: 'main' })).statusCode).toBe(409);
    expect((await req('POST', '/v1/accounts', { id: 'Bad Id' })).statusCode).toBe(400);

    const s = await req('POST', '/v1/accounts/main/login');
    expect(s.statusCode).toBe(202);
    const body = s.json();
    expect(body).toMatchObject({ status: 'waiting_for_code', codeUrl: '/v1/accounts/main/login/code' });
    // The sign-in URL reaches the client intact, through the redaction net.
    expect(body.url).toBe(
      'https://accounts.google.com/o/oauth2/auth?access_type=offline&client_id=123-abc.apps.googleusercontent.com&code_challenge=Zm9vYmFy&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback&response_type=code&scope=openid&state=xyz',
    );
    expect((await req('POST', '/v1/accounts/main/login')).statusCode).toBe(409);
    expect((await req('GET', '/v1/accounts/main/login')).json()).toMatchObject({ status: 'waiting_for_code' });
    const pid = pidOf('main');

    const done = await req('POST', '/v1/accounts/main/login/code', { code: 'https://antigravity.google/oauth-callback?code=GOOD-123&state=xyz' });
    expect(done.json()).toMatchObject({ status: 'succeeded', error: null, account: { id: 'main', loggedIn: true, email: 'signed.in@example.com' } });
    await until(() => !alive(pid));
    const list = (await req('GET', '/v1/accounts')).json();
    expect(list.accounts[0]).toMatchObject({ id: 'main', loggedIn: true, email: 'signed.in@example.com', login: 'succeeded' });
    expect(JSON.stringify(list)).not.toMatch(/fake-access|fake-refresh/);
    // Survives a restart: a new registry finds the credential on disk.
    const again = new AccountRegistry({ accountsDir: path.join(dir, 'accounts'), trustedDir: [], forceFileTokenStorage: true, refreshIntervalMs: 60_000, exec: (accounts as unknown as { opts: { exec: never } }).opts.exec });
    await again.refresh();
    expect(again.get('main')).toMatchObject({ loggedIn: true, email: 'signed.in@example.com' });
  });

  it('a wrong code fails cleanly; a sign-in can be cancelled or expire; the process is always gone', async () => {
    await start({ timeoutMs: 1500 });
    await req('POST', '/v1/accounts', { id: 'main' });
    await req('POST', '/v1/accounts/main/login');
    const bad = await req('POST', '/v1/accounts/main/login/code', { code: 'WRONG' });
    expect(bad.json()).toMatchObject({ status: 'failed', error: 'Invalid authorization code. Please copy the code again and retry.' });
    expect(accounts.get('main')!.loggedIn).not.toBe(true);
    expect((await req('POST', '/v1/accounts/main/login/code', { code: 'GOOD' })).statusCode).toBe(409);

    await req('POST', '/v1/accounts/main/login');
    const p1 = pidOf('main');
    expect((await req('DELETE', '/v1/accounts/main/login')).json()).toMatchObject({ status: 'cancelled' });
    await until(() => !alive(p1));

    await req('POST', '/v1/accounts/main/login');
    const p2 = pidOf('main');
    await until(async () => (await req('GET', '/v1/accounts/main/login')).json().status === 'expired', 5000);
    await until(() => !alive(p2));
    expect((await req('POST', '/v1/accounts/nope/login')).statusCode).toBe(404);
    expect((await req('POST', '/v1/accounts/main/login', undefined, { authorization: `Bearer ${TOKEN_B}x` })).statusCode).toBe(401);
  });

  it('imports a login made on another computer, never echoes it, and can sign out', async () => {
    await start();
    const put = await req('PUT', '/v1/accounts/laptop/credential', cred());
    expect(put.statusCode).toBe(200);
    expect(put.json()).toMatchObject({ id: 'laptop', loggedIn: true, email: 'owner.person@example.com' });
    expect(put.body).not.toMatch(/imported-access|imported-refresh|some-writer/);
    const file = accounts.credentialPath('laptop');
    expect(file.endsWith(path.join('.gemini', 'antigravity-cli', 'antigravity-oauth-token'))).toBe(true);
    expect(JSON.parse(readFileSync(file, 'utf8'))).toEqual(cred());
    if (process.platform !== 'win32') expect(statSync(file).mode & 0o777).toBe(0o600);
    const list = (await req('GET', '/v1/accounts')).json();
    expect(list.accounts.find((a: { id: string }) => a.id === 'laptop')).toMatchObject({ loggedIn: true, email: 'owner.person@example.com' });

    const out = await req('DELETE', '/v1/accounts/laptop/credential');
    expect(out.json()).toMatchObject({ id: 'laptop', loggedIn: false, removed: true });
    expect(existsSync(file)).toBe(false);
    expect((await req('POST', '/v1/accounts/laptop/logout')).json()).toMatchObject({ removed: false });
  });

  it('rejects malformed or unusable credentials without keeping or echoing them', async () => {
    await start();
    const bad = await req('PUT', '/v1/accounts/x1/credential', { token: { access_token: 'ya29.secret-value-9876543210' } });
    expect(bad.statusCode).toBe(400);
    expect(bad.json()).toEqual({ error: 'invalid_credential', fields: ['token.refresh_token'] });
    expect(bad.body).not.toContain('secret-value');
    const revoked = await req('PUT', '/v1/accounts/x2/credential', cred({ token: { access_token: 'ya29.a', refresh_token: '1//0REVOKED-refresh-123456' } }));
    expect(revoked.statusCode).toBe(422);
    expect(revoked.json()).toMatchObject({ error: 'credential_rejected' });
    expect(existsSync(accounts.credentialPath('x2'))).toBe(false);
    expect((await req('PUT', '/v1/accounts/Bad Id/credential', cred())).statusCode).toBe(400);
  });

  it('values from an imported credential are redacted from AI output', async () => {
    await start({ taskOutput: 'leak 1//0imported-refresh-token-abcdef and ya29.imported-access-token-123456 for owner.person@example.com' });
    await req('PUT', '/v1/accounts/laptop/credential', cred());
    const t = (await req('POST', '/v1/tasks', { prompt: 'x', mode: 'sync', account: 'laptop' })).json();
    expect(t.output.text).toBe('leak [REDACTED] and [REDACTED] for [email]');
  });
});
