import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { readArtifact } from '../src/artifacts.js';
import { createRedactor } from '../src/config.js';
import type { SessionEvent } from '../src/events.js';
import { SessionManager, type Session } from '../src/sessions.js';
import { Slots } from '../src/slots.js';
import { setupAccounts, sleep, tempDir, testConfig, until } from './helpers.js';

export const FAKE_ACP = path.join(__dirname, 'fake-acp.mjs');

const alive = (pid: number) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

export const textOf = (events: SessionEvent[], turnId?: string) =>
  events
    .filter((e) => e.type === 'text.delta' && (!turnId || e.turnId === turnId))
    .map((e) => (e.data as { text: string }).text)
    .join('');

const doneOf = (events: SessionEvent[], turnId: string) => events.find((e) => e.type === 'done' && e.turnId === turnId)?.data as { stopReason: string } | undefined;

describe('sessions (agy acp mocked)', () => {
  let dir: string;
  let cleanup: () => void;
  let mgr: SessionManager;

  async function make(env: Record<string, string> = {}) {
    const cfg = testConfig(path.join(dir, 'ws'), { ACCOUNTS_DIR: path.join(dir, 'accounts'), KILL_GRACE_SEC: '1', SESSION_STOP_GRACE_SEC: '2', ...env });
    const { registry } = await setupAccounts(cfg.accountsDir, { main: { loggedIn: true }, spare: { loggedIn: true } });
    const redactor = createRedactor(cfg);
    const slots = new Slots(cfg.maxConcurrency, cfg.maxConcurrencyPerAccount);
    mgr = new SessionManager({ cfg, accounts: registry, redactor, slots, agy: { command: process.execPath, prefixArgs: [FAKE_ACP] } });
    await mgr.init();
    return { cfg, redactor, slots };
  }

  function record(s: Session): SessionEvent[] {
    const out: SessionEvent[] = [...s.events.since(0).events];
    s.events.subscribe((e) => out.push(e));
    return out;
  }

  const turnDone = (events: SessionEvent[], turnId: string, ms = 10_000) => until(() => doneOf(events, turnId) !== undefined, ms);

  beforeEach(() => {
    ({ dir, cleanup } = tempDir());
  });
  afterEach(async () => {
    await mgr?.close();
    cleanup();
  });

  it('streams a reply as typed, versioned events with increasing ids', async () => {
    await make();
    const s = await mgr.create({ ownerId: 'o1' });
    const ev = record(s);
    const { turnId, handling } = await s.send('hi', [], 'queue');
    expect(handling).toBe('started');
    await turnDone(ev, turnId);
    expect(textOf(ev, turnId)).toBe('Hello world');
    expect(doneOf(ev, turnId)).toMatchObject({ stopReason: 'end_turn', usage: { totalTokens: 15 } });
    const ids = ev.map((e) => e.id);
    expect(ids).toEqual([...ids].sort((a, b) => a - b));
    expect(new Set(ids).size).toBe(ids.length);
    expect(ev.every((e) => e.v === 1 && e.sessionId === s.id)).toBe(true);
    expect(s.view()).toMatchObject({ state: 'idle', turns: 1, queued: 0 });
  });

  it('keeps the conversation across turns (multi-turn)', async () => {
    await make();
    const s = await mgr.create({ ownerId: 'o1' });
    const ev = record(s);
    await turnDone(ev, (await s.send('first', [], 'queue')).turnId);
    const t2 = (await s.send('HISTORY', [], 'queue')).turnId;
    await turnDone(ev, t2);
    expect(textOf(ev, t2)).toBe('earlier prompts: 1');
  });

  it('stop cancels the current turn only: same process, session stays usable', async () => {
    await make();
    const s = await mgr.create({ ownerId: 'o1' });
    const ev = record(s);
    const pid = s.pid!;
    const t1 = (await s.send('SLOW', [], 'queue')).turnId;
    await until(() => textOf(ev, t1).length > 0);
    expect(s.stop()).toEqual({ stopped: true, dropped: 0 });
    await turnDone(ev, t1);
    expect(doneOf(ev, t1)!.stopReason).toBe('cancelled');
    expect(s.pid).toBe(pid);
    expect(alive(pid)).toBe(true);
    const t2 = (await s.send('HISTORY', [], 'queue')).turnId;
    await turnDone(ev, t2);
    expect(textOf(ev, t2)).toBe('earlier prompts: 1');
  });

  it('queue (default): a message during a turn runs after it, in order', async () => {
    await make();
    const s = await mgr.create({ ownerId: 'o1' });
    const ev = record(s);
    const t1 = (await s.send('SLOW', [], 'queue')).turnId;
    const r2 = await s.send('HISTORY', [], 'queue');
    expect(r2.handling).toBe('queued');
    expect(s.view().queued).toBe(1);
    await turnDone(ev, r2.turnId, 15_000);
    expect(doneOf(ev, t1)!.stopReason).toBe('end_turn');
    expect(textOf(ev, r2.turnId)).toBe('earlier prompts: 1');
    const started = ev.filter((e) => e.type === 'message' && (e.data as { state: string }).state === 'started').map((e) => e.turnId);
    expect(started).toEqual([t1, r2.turnId]);
  });

  it('interrupt: cancels the running turn, then runs the new message with context kept', async () => {
    await make();
    const s = await mgr.create({ ownerId: 'o1' });
    const ev = record(s);
    const t1 = (await s.send('SLOW', [], 'queue')).turnId;
    await until(() => textOf(ev, t1).length > 0);
    const r2 = await s.send('HISTORY', [], 'interrupt');
    expect(r2.handling).toBe('interrupting');
    await turnDone(ev, r2.turnId);
    expect(doneOf(ev, t1)!.stopReason).toBe('cancelled');
    expect(textOf(ev, r2.turnId)).toBe('earlier prompts: 1');
    const d1 = ev.findIndex((e) => e.type === 'done' && e.turnId === t1);
    const s2 = ev.findIndex((e) => e.type === 'message' && e.turnId === r2.turnId && (e.data as { state: string }).state === 'started');
    expect(d1).toBeLessThan(s2);
  });

  it('an agy that ignores cancel is killed; the next message resumes the conversation in a new process', async () => {
    await make({ SESSION_STOP_GRACE_SEC: '1' });
    const s = await mgr.create({ ownerId: 'o1' });
    const ev = record(s);
    const pid = s.pid!;
    const t1 = (await s.send('HANG', [], 'queue')).turnId;
    await until(() => textOf(ev, t1).length > 0);
    s.stop();
    await turnDone(ev, t1);
    expect(doneOf(ev, t1)!.stopReason).toBe('cancelled');
    expect(ev.some((e) => e.type === 'error' && (e.data as { code: string }).code === 'cancel_forced')).toBe(true);
    await until(() => !alive(pid));
    const t2 = (await s.send('HISTORY', [], 'queue')).turnId;
    await turnDone(ev, t2);
    expect(textOf(ev, t2)).toBe('earlier prompts: 1');
    expect(s.pid).not.toBe(pid);
  });

  it('a crashed agy reports an error; the next message restarts and resumes', async () => {
    await make();
    const s = await mgr.create({ ownerId: 'o1' });
    const ev = record(s);
    const t1 = (await s.send('CRASH', [], 'queue')).turnId;
    await turnDone(ev, t1);
    expect(doneOf(ev, t1)!.stopReason).toBe('error');
    expect(ev.some((e) => e.type === 'error' && e.turnId === t1)).toBe(true);
    const t2 = (await s.send('HISTORY', [], 'queue')).turnId;
    await turnDone(ev, t2);
    expect(textOf(ev, t2)).toBe('earlier prompts: 1');
  });

  it('denies permission requests by default and reports them', async () => {
    await make();
    const s = await mgr.create({ ownerId: 'o1' });
    const ev = record(s);
    const t1 = (await s.send('PERMISSION', [], 'queue')).turnId;
    await turnDone(ev, t1);
    expect(textOf(ev, t1)).toContain('"optionId":"deny"');
    const perm = ev.find((e) => e.type === 'permission')!;
    expect(perm.data).toMatchObject({ toolCallId: 'call_1', decision: 'denied' });
    // The tool title carried an absolute path: it reaches the client redacted.
    expect(JSON.stringify(ev)).not.toContain(dir.replace(/\\/g, '\\\\'));
    expect(JSON.stringify(ev)).not.toContain('rawInput');
  });

  it('redacts a secret and a file:// workspace path split across deltas', async () => {
    await make();
    const s = await mgr.create({ ownerId: 'o1' });
    const ev = record(s);
    const t1 = (await s.send('LEAK', [], 'queue')).turnId;
    await turnDone(ev, t1);
    const text = textOf(ev, t1);
    expect(text).toBe('Saved [total.txt](out/total.txt) and token [REDACTED] done.');
    expect(ev.filter((e) => e.type === 'text.delta').length).toBeGreaterThan(1);
  });

  it('announces artifacts; text artifacts are redacted, binary ones are passed through', async () => {
    const { cfg, redactor } = await make();
    const s = await mgr.create({ ownerId: 'o1' });
    const ev = record(s);
    const t1 = (await s.send('ARTIFACT', [], 'queue')).turnId;
    await turnDone(ev, t1);
    const arts = ev.filter((e) => e.type === 'artifact').map((e) => e.data as { name: string; url: string });
    expect(arts.map((a) => a.name).sort()).toEqual(['pic.png', 'result.txt']);
    expect(arts.find((a) => a.name === 'result.txt')!.url).toBe(`/v1/sessions/${s.id}/artifacts/result.txt`);
    const tool = ev.find((e) => e.type === 'tool' && (e.data as { toolCallId: string }).toolCallId === 'call_2')!;
    expect((tool.data as { title: string }).title).toBe('Write out/result.txt');
    const txt = await readArtifact(redactor, s.outDir, 'result.txt', { maxBytes: cfg.artifactMaxBytes, maxTextBytes: cfg.artifactMaxTextBytes });
    expect(txt!.data.toString()).toBe('total in out/total.txt key [REDACTED]\n');
    const png = await readArtifact(redactor, s.outDir, 'pic.png', { maxBytes: cfg.artifactMaxBytes, maxTextBytes: cfg.artifactMaxTextBytes });
    expect(png!.data.length).toBe(11);
  });

  it('close kills the whole process tree, including processes agy started', async () => {
    await make();
    const s = await mgr.create({ ownerId: 'o1' });
    const ev = record(s);
    const t1 = (await s.send('SPAWN SLOW', [], 'queue')).turnId;
    const pidFile = path.join(s.dir, 'spawned.pid');
    await until(() => existsSync(pidFile) && textOf(ev, t1).includes('spawned'));
    const child = Number(readFileSync(pidFile, 'utf8'));
    const agy = s.pid!;
    expect(alive(child)).toBe(true);
    await s.close('test');
    await until(() => !alive(agy) && !alive(child), 5000);
    expect(existsSync(s.dir)).toBe(false);
    expect(ev.at(-1)).toMatchObject({ type: 'status', data: { state: 'closed', reason: 'test' } });
    expect(mgr.list('o1')).toEqual([]);
  });

  it('closes sessions on idle timeout and after the last client disconnected', async () => {
    await make({ SESSION_IDLE_SEC: '60', SESSION_DISCONNECT_GRACE_SEC: '5' });
    const a = await mgr.create({ ownerId: 'o1' });
    const b = await mgr.create({ ownerId: 'o1' });
    const pa = a.pid!;
    const off = b.attach(() => undefined);
    mgr.sweep(Date.now() + 10_000);
    expect(a.closed || b.closed).toBe(false);
    off();
    mgr.sweep(Date.now() + 6_000);
    await until(() => b.closed && mgr.list('o1').length === 1);
    mgr.sweep(Date.now() + 61_000);
    await until(() => mgr.list('o1').length === 0);
    await until(() => !alive(pa));
  });

  it('enforces ownership and session limits per token, per account and globally', async () => {
    await make({ MAX_SESSIONS: '3', MAX_SESSIONS_PER_TOKEN: '2', MAX_SESSIONS_PER_ACCOUNT: '2' });
    const a = await mgr.create({ ownerId: 'o1', account: 'main' });
    expect(mgr.get(a.id, 'o2')).toBeUndefined();
    expect(mgr.get(a.id, 'o1')).toBe(a);
    await mgr.create({ ownerId: 'o1', account: 'main' });
    await expect(mgr.create({ ownerId: 'o1' })).rejects.toMatchObject({ code: 'too_many_sessions', statusCode: 429 });
    await expect(mgr.create({ ownerId: 'o2', account: 'main' })).rejects.toMatchObject({ code: 'too_many_sessions' });
    const c = await mgr.create({ ownerId: 'o2' });
    expect(c.account).toBe('spare');
    await expect(mgr.create({ ownerId: 'o3' })).rejects.toMatchObject({ code: 'too_many_sessions', statusCode: 503 });
  });

  it('shares concurrency slots: a turn waits while the account is busy', async () => {
    await make({ MAX_CONCURRENCY: '1' });
    const a = await mgr.create({ ownerId: 'o1', account: 'main' });
    const b = await mgr.create({ ownerId: 'o1', account: 'spare' });
    const ea = record(a);
    const eb = record(b);
    const ta = (await a.send('SLOW', [], 'queue')).turnId;
    await until(() => textOf(ea, ta).length > 0);
    const tb = (await b.send('hi', [], 'queue')).turnId;
    await sleep(200);
    expect(b.view().state).toBe('queued');
    a.stop();
    await turnDone(eb, tb);
    expect(textOf(eb, tb)).toBe('Hello world');
  });

  it('rejects options agy does not offer', async () => {
    await make();
    await expect(mgr.create({ ownerId: 'o1', effort: 'max' })).rejects.toMatchObject({ code: 'option_rejected', statusCode: 400 });
    const s = await mgr.create({ ownerId: 'o1', model: 'gemini-4-hydrogen-low', effort: 'low' });
    expect(s.view()).toMatchObject({ model: 'gemini-4-hydrogen-low', effort: 'low' });
  });
});
