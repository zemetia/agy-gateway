import { Writable } from 'node:stream';
import path from 'node:path';
import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { buildApp } from '../src/app.js';
import { createRedactor } from '../src/config.js';
import type { SessionEvent } from '../src/events.js';
import { SessionManager } from '../src/sessions.js';
import { Slots } from '../src/slots.js';
import { TaskManager } from '../src/tasks.js';
import { FAKE_ACP, fakeRunner, ok, setupAccounts, textOf, TOKEN_A, TOKEN_B, tempDir, testConfig, until } from './helpers.js';

const authA = { authorization: `Bearer ${TOKEN_A}` };
const authB = { authorization: `Bearer ${TOKEN_B}` };
type Frame = SessionEvent & { requestId?: string; ok?: boolean; result?: Record<string, unknown>; error?: { code: string } };

describe('sessions over HTTP, WebSocket and SSE', () => {
  let dir: string;
  let cleanup: () => void;
  let app: FastifyInstance;
  let sessions: SessionManager;
  let tasks: TaskManager;
  let base: string;
  let wsBase: string;

  async function start(env: Record<string, string> = {}, runner = fakeRunner()) {
    const cfg = testConfig(path.join(dir, 'ws'), { ACCOUNTS_DIR: path.join(dir, 'accounts'), RATE_LIMIT_PER_MIN: '1000', ...env });
    const { registry } = await setupAccounts(cfg.accountsDir, { main: { email: 'main@example.com', loggedIn: true } });
    const redactor = createRedactor(cfg);
    const slots = new Slots(cfg.maxConcurrency, cfg.maxConcurrencyPerAccount);
    tasks = new TaskManager(cfg, runner, registry, { info: () => {}, warn: () => {} }, { slots, redactor });
    await tasks.init();
    sessions = new SessionManager({ cfg, accounts: registry, redactor, slots, agy: { command: process.execPath, prefixArgs: [FAKE_ACP] } });
    await sessions.init();
    app = await buildApp({ cfg, tasks, accounts: registry, sessions });
    const addr = await app.listen({ host: '127.0.0.1', port: 0 });
    base = addr;
    wsBase = addr.replace(/^http/, 'ws');
  }

  const create = async (body: object = {}, headers = authA) => {
    const res = await fetch(`${base}/v1/sessions`, { method: 'POST', headers: { ...headers, 'content-type': 'application/json' }, body: JSON.stringify(body) });
    return { status: res.status, body: (await res.json()) as Record<string, unknown> & { id: string } };
  };

  function connect(id: string, headers: Record<string, string> = authA, query = ''): Promise<{ ws: WebSocket; frames: Frame[] }> {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(`${wsBase}/v1/sessions/${id}/ws${query}`, { headers });
      const frames: Frame[] = [];
      ws.on('message', (d) => frames.push(JSON.parse(String(d)) as Frame));
      ws.on('open', () => resolve({ ws, frames }));
      ws.on('unexpected-response', (_req, res) => reject(Object.assign(new Error(`HTTP ${res.statusCode}`), { status: res.statusCode })));
      ws.on('error', reject);
    });
  }

  /** Reads an SSE stream until `stop` says so; returns the parsed events. */
  async function sse(id: string, headers: Record<string, string>, stop: (evs: Frame[]) => boolean) {
    const ctrl = new AbortController();
    const res = await fetch(`${base}/v1/sessions/${id}/events`, { headers, signal: ctrl.signal });
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toMatch(/text\/event-stream/);
    const reader = res.body!.getReader();
    const evs: Frame[] = [];
    const ids: (number | null)[] = [];
    let buf = '';
    const dec = new TextDecoder();
    while (!stop(evs)) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      for (let i = buf.indexOf('\n\n'); i >= 0; i = buf.indexOf('\n\n')) {
        const block = buf.slice(0, i);
        buf = buf.slice(i + 2);
        const data = block.split('\n').find((l) => l.startsWith('data: '));
        if (!data) continue;
        const idLine = block.split('\n').find((l) => l.startsWith('id: '));
        ids.push(idLine ? Number(idLine.slice(4)) : null);
        evs.push(JSON.parse(data.slice(6)) as Frame);
      }
    }
    ctrl.abort();
    return { evs, ids };
  }

  beforeEach(() => {
    ({ dir, cleanup } = tempDir());
  });
  afterEach(async () => {
    await app?.close();
    await sessions?.close();
    await tasks?.close();
    cleanup();
  });

  it('creates, lists, gets and closes sessions; other tokens see nothing', async () => {
    await start();
    const { status, body } = await create({ effort: 'low' });
    expect(status).toBe(201);
    expect(body).toMatchObject({ state: 'idle', account: 'main', effort: 'low', links: { ws: `/v1/sessions/${body.id}/ws`, events: `/v1/sessions/${body.id}/events` } });
    const list = await (await fetch(`${base}/v1/sessions`, { headers: authA })).json();
    expect(list.sessions.map((s: { id: string }) => s.id)).toEqual([body.id]);
    expect((await (await fetch(`${base}/v1/sessions`, { headers: authB })).json()).sessions).toEqual([]);
    expect((await fetch(`${base}/v1/sessions/${body.id}`, { headers: authB })).status).toBe(404);
    expect((await fetch(`${base}/v1/sessions/${body.id}/events`, { headers: authB })).status).toBe(404);
    await expect(connect(body.id, authB)).rejects.toMatchObject({ status: 404 });
    const del = await fetch(`${base}/v1/sessions/${body.id}`, { method: 'DELETE', headers: authA });
    expect(await del.json()).toMatchObject({ id: body.id, closed: true, filesDeleted: false, folder: `sessions/${body.id}` });
    expect((await fetch(`${base}/v1/sessions/${body.id}`, { headers: authA })).status).toBe(404);
  });

  it('WebSocket: auth only by header, never by query string; Origin is checked', async () => {
    await start({ WS_ALLOWED_ORIGINS: 'https://app.example.com' });
    const { body } = await create();
    await expect(connect(body.id, {})).rejects.toMatchObject({ status: 401 });
    await expect(connect(body.id, {}, `?token=${TOKEN_A}`)).rejects.toMatchObject({ status: 400 });
    await expect(connect(body.id, authA, `?access_token=${TOKEN_A}`)).rejects.toMatchObject({ status: 400 });
    await expect(connect(body.id, { ...authA, origin: 'https://evil.example.com' })).rejects.toMatchObject({ status: 403 });
    const { ws } = await connect(body.id, { ...authA, origin: 'https://app.example.com' });
    ws.close();
  });

  it('WebSocket: send, receive events, stop, queue and interrupt on one connection', async () => {
    await start();
    const { body } = await create();
    const { ws, frames } = await connect(body.id);
    const reply = (rid: string) => frames.find((f) => f.type === ('reply' as never) && f.requestId === rid);
    ws.send(JSON.stringify({ type: 'message', requestId: 'r1', text: 'hi' }));
    await until(() => !!reply('r1'));
    const t1 = reply('r1')!.result!.turnId as string;
    await until(() => frames.some((f) => f.type === 'done' && f.turnId === t1));
    expect(textOf(frames, t1)).toBe('Hello world');

    ws.send(JSON.stringify({ type: 'message', requestId: 'r2', text: 'SLOW' }));
    await until(() => !!reply('r2'));
    const t2 = reply('r2')!.result!.turnId as string;
    await until(() => textOf(frames, t2).length > 0);
    ws.send(JSON.stringify({ type: 'message', requestId: 'r3', text: 'HISTORY' }));
    await until(() => !!reply('r3'));
    expect(reply('r3')!.result).toMatchObject({ handling: 'queued' });
    ws.send(JSON.stringify({ type: 'message', requestId: 'r4', text: 'HISTORY', onBusy: 'interrupt' }));
    await until(() => !!reply('r4'));
    expect(reply('r4')!.result).toMatchObject({ handling: 'interrupting' });
    const t3 = reply('r3')!.result!.turnId as string;
    const t4 = reply('r4')!.result!.turnId as string;
    await until(() => frames.some((f) => f.type === 'done' && f.turnId === t3), 10_000);
    const done = (t: string) => (frames.find((f) => f.type === 'done' && f.turnId === t)!.data as { stopReason: string }).stopReason;
    expect(done(t2)).toBe('cancelled');
    // The interrupting message ran first, then the queued one; both saw the earlier turns.
    expect(textOf(frames, t4)).toBe('earlier prompts: 2');
    expect(textOf(frames, t3)).toBe('earlier prompts: 3');

    ws.send(JSON.stringify({ type: 'message', requestId: 'r5', text: 'SLOW' }));
    await until(() => !!reply('r5'));
    const t5 = reply('r5')!.result!.turnId as string;
    await until(() => textOf(frames, t5).length > 0);
    ws.send(JSON.stringify({ type: 'stop', requestId: 'r6' }));
    await until(() => frames.some((f) => f.type === 'done' && f.turnId === t5));
    expect(done(t5)).toBe('cancelled');
    expect(reply('r6')!.result).toEqual({ stopped: true, dropped: 0 });

    ws.send(JSON.stringify({ type: 'message', requestId: 'r7', text: 'x', onBusy: 'steer' }));
    await until(() => !!reply('r7'));
    expect(reply('r7')).toMatchObject({ ok: false, error: { code: 'invalid_request' } });
    ws.send('not json');
    await until(() => frames.some((f) => f.type === ('reply' as never) && f.requestId === null && f.ok === false));
    ws.close();
  });

  it('WebSocket: oversized frames close the connection (1009)', async () => {
    await start({ WS_MAX_MESSAGE_BYTES: '2048' });
    const { body } = await create();
    const { ws } = await connect(body.id);
    const code = await new Promise<number>((resolve) => {
      ws.on('close', (c) => resolve(c));
      ws.send(JSON.stringify({ type: 'message', text: 'x'.repeat(5000) }));
    });
    expect(code).toBe(1009);
  });

  it('WebSocket: reconnect resumes after the last event id (header or ?after=)', async () => {
    await start();
    const { body } = await create();
    const first = await connect(body.id);
    first.ws.send(JSON.stringify({ type: 'message', requestId: 'a', text: 'hi' }));
    await until(() => first.frames.some((f) => f.type === 'done'));
    const evs = first.frames.filter((f) => typeof f.id === 'number');
    const mid = evs[1]!.id;
    first.ws.close();
    const again = await connect(body.id, { ...authA, 'last-event-id': String(mid) });
    await until(() => again.frames.some((f) => f.type === 'done'));
    expect(again.frames.map((f) => f.id)).toEqual(evs.filter((e) => e.id > mid).map((e) => e.id));
    again.ws.close();
    const viaQuery = await connect(body.id, authA, `?after=${mid}`);
    await until(() => viaQuery.frames.some((f) => f.type === 'done'));
    expect(viaQuery.frames[0]!.id).toBe(mid + 1);
    viaQuery.ws.close();
  });

  it('SSE + POST: same event model, resume with Last-Event-ID, gap notice past the buffer', async () => {
    await start({ EVENT_BUFFER_MAX: '10' });
    const { body } = await create();
    const post = await fetch(`${base}/v1/sessions/${body.id}/messages`, { method: 'POST', headers: { ...authA, 'content-type': 'application/json' }, body: JSON.stringify({ text: 'LEAK' }) });
    expect(post.status).toBe(202);
    const first = ((await post.json()) as { turnId: string }).turnId;
    const sid = body.id;
    const turns = async () => ((await (await fetch(`${base}/v1/sessions/${sid}`, { headers: authA })).json()) as { turns: number }).turns;
    await until(async () => (await turns()) === 1);
    const post1 = await fetch(`${base}/v1/sessions/${sid}/messages`, { method: 'POST', headers: { ...authA, 'content-type': 'application/json' }, body: JSON.stringify({ text: 'hi' }) });
    const turnId = ((await post1.json()) as { turnId: string }).turnId;
    expect(turnId).not.toBe(first);
    await until(async () => (await turns()) === 2);
    const { evs, ids } = await sse(body.id, { ...authA, 'last-event-id': '0' }, (e) => e.some((x) => x.type === 'done' && x.turnId === turnId));
    // 10 events buffered at most: the start was dropped, so the stream begins with a gap notice.
    expect(evs[0]).toMatchObject({ type: 'gap', requestedAfter: 0 });
    expect(ids[0]).toBeNull();
    expect(evs.slice(1).every((e, i) => e.id === ids[i + 1])).toBe(true);
    expect(evs.filter((e) => e.type === 'done').at(-1)!.turnId).toBe(turnId);

    const last = evs.at(-1)!.id;
    const post2 = await fetch(`${base}/v1/sessions/${body.id}/messages`, { method: 'POST', headers: { ...authA, 'content-type': 'application/json' }, body: JSON.stringify({ text: 'hi' }) });
    const t2 = ((await post2.json()) as { turnId: string }).turnId;
    const resumed = await sse(body.id, { ...authA, 'last-event-id': String(last) }, (e) => e.some((x) => x.type === 'done' && x.turnId === t2));
    expect(resumed.evs[0]!.id).toBe(last + 1);
    expect(textOf(resumed.evs, t2)).toBe('Hello world');
  });

  it('SSE: a stream joined mid-way still never shows the split secret or path', async () => {
    await start();
    const { body } = await create();
    const streamP = sse(body.id, authA, (e) => e.some((x) => x.type === 'done'));
    await new Promise((r) => setTimeout(r, 100));
    await fetch(`${base}/v1/sessions/${body.id}/messages`, { method: 'POST', headers: { ...authA, 'content-type': 'application/json' }, body: JSON.stringify({ text: 'LEAK' }) });
    const { evs } = await streamP;
    const text = textOf(evs);
    expect(text).toBe('Saved [total.txt](out/total.txt) and token [REDACTED] done.');
    expect(JSON.stringify(evs)).not.toMatch(/ya29\.|file:\/\/|agy-gw-test/);
  });

  it('HTTP: stop, interrupt validation, steer refused, artifacts redacted, close kills agy', async () => {
    await start();
    const { body } = await create({ text: 'ARTIFACT' });
    expect(body.firstMessage).toMatchObject({ handling: 'started' });
    await until(async () => ((await (await fetch(`${base}/v1/sessions/${body.id}`, { headers: authA })).json()) as { turns: number }).turns === 1);
    const view = (await (await fetch(`${base}/v1/sessions/${body.id}`, { headers: authA })).json()) as { artifacts: { name: string; url: string }[] };
    const txt = view.artifacts.find((a) => a.name === 'result.txt')!;
    const dl = await fetch(`${base}${txt.url}`, { headers: authA });
    expect(await dl.text()).toBe('total in out/total.txt key [REDACTED]\n');
    expect(dl.headers.get('content-disposition')).toBe('attachment; filename="result.txt"');

    const steer = await fetch(`${base}/v1/sessions/${body.id}/messages`, { method: 'POST', headers: { ...authA, 'content-type': 'application/json' }, body: JSON.stringify({ text: 'x', onBusy: 'steer' }) });
    expect(steer.status).toBe(400);
    expect(JSON.stringify(await steer.json())).toMatch(/steer is not supported/);

    await fetch(`${base}/v1/sessions/${body.id}/messages`, { method: 'POST', headers: { ...authA, 'content-type': 'application/json' }, body: JSON.stringify({ text: 'SLOW' }) });
    const stop = await fetch(`${base}/v1/sessions/${body.id}/stop`, { method: 'POST', headers: { ...authA, 'content-type': 'application/json' }, body: '{}' });
    expect(await stop.json()).toEqual({ stopped: true, dropped: 0 });

    const sess = [...(sessions as unknown as { sessions: Map<string, { pid?: number }> }).sessions.values()][0]!;
    const pid = sess.pid!;
    await fetch(`${base}/v1/sessions/${body.id}`, { method: 'DELETE', headers: authA });
    await until(() => {
      try {
        process.kill(pid, 0);
        return false;
      } catch {
        return true;
      }
    });
  });

  it('log lines are redacted, and logging a request stays cheap (regression: 30 s per request)', async () => {
    const lines: string[] = [];
    const stream = new Writable({ write: (c, _e, cb) => (lines.push(String(c)), cb()) });
    const cfg = testConfig(path.join(dir, 'ws'), { ACCOUNTS_DIR: path.join(dir, 'accounts'), LOG_LEVEL: 'info', RATE_LIMIT_PER_MIN: '1000' });
    const { registry } = await setupAccounts(cfg.accountsDir, { main: { loggedIn: true } });
    tasks = new TaskManager(cfg, fakeRunner(), registry, { info: () => {}, warn: () => {} });
    app = await buildApp({ cfg, tasks, accounts: registry, logStream: stream });
    const t = Date.now();
    for (let i = 0; i < 20; i++) expect((await app.inject({ method: 'GET', url: '/v1/accounts', headers: authA })).statusCode).toBe(200);
    expect(Date.now() - t).toBeLessThan(5000);
    const secret = `gh${'p_'}${'Q'.repeat(36)}`;
    app.log.info({ detail: `at /home/budi/x.txt with ${secret}`, nested: { list: ['C:\\Users\\budi\\a.txt'] } }, `file:///C:/Users/budi/y.txt ${secret}`);
    const out = lines.join('');
    expect(out).toContain('"route":"/v1/accounts"');
    expect(out).not.toMatch(/budi|ghp_|authorization|Bearer/);
    expect(out).not.toContain(TOKEN_A);
  });

  it('every JSON response passes the redactor; /v1/accounts keeps e-mails', async () => {
    const leaky = `see file:///C:/Users/someone/secret%20dir/x.txt and ${'AIza'}${'B'.repeat(35)} mail bob@corp.example.com host db.internal`;
    await start({}, fakeRunner({ result: () => ({ ...ok(leaky) }) }));
    const res = await fetch(`${base}/v1/tasks`, { method: 'POST', headers: { ...authA, 'content-type': 'application/json' }, body: JSON.stringify({ prompt: 'x', mode: 'sync' }) });
    const out = (await res.json()) as { output: { text: string } };
    expect(out.output.text).toBe('see [path] and [REDACTED] mail [email] host [REDACTED]');
    const acc = await (await fetch(`${base}/v1/accounts`, { headers: authA })).json();
    expect(acc.accounts[0].email).toBe('main@example.com');
  });
});
