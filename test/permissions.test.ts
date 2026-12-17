import { existsSync, mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { acpRunner } from '../src/acp-runner.js';
import { createRedactor } from '../src/config.js';
import type { SessionEvent } from '../src/events.js';
import { WorkspacePolicy } from '../src/permissions.js';
import { SessionManager } from '../src/sessions.js';
import { Slots } from '../src/slots.js';
import { TaskManager } from '../src/tasks.js';
import { FAKE_ACP, setupAccounts, tempDir, testConfig, textOf, until } from './helpers.js';

const ask = (toolCall: Record<string, unknown>) => ({ toolCall: { toolCallId: 'c1', ...toolCall }, options: [] });

describe('WorkspacePolicy', () => {
  let dir: string;
  let cleanup: () => void;
  let root: string;
  let outside: string;
  let policy: WorkspacePolicy;
  beforeEach(() => {
    ({ dir, cleanup } = tempDir());
    root = path.join(dir, 'run');
    outside = path.join(dir, 'elsewhere');
    mkdirSync(path.join(root, 'in'), { recursive: true });
    mkdirSync(path.join(root, 'out'), { recursive: true });
    mkdirSync(outside, { recursive: true });
    policy = new WorkspacePolicy(root);
  });
  afterEach(() => cleanup());

  it('allows edits inside out/ and in/, given as relative, absolute or file:// paths', async () => {
    for (const p of ['out/total.txt', path.join(root, 'out', 'sub', 'new.png'), pathToFileURL(path.join(root, 'out', 'a b.txt')).href, 'in/notes.md']) {
      const d = await policy.decide(ask({ kind: 'edit', locations: [{ path: p }] }));
      expect(d, p).toMatchObject({ allow: true, kind: 'edit' });
    }
    expect((await policy.decide(ask({ kind: 'edit', rawInput: { TargetFile: 'out/x.csv' } }))).paths).toEqual(['out/x.csv']);
  });

  it('denies writes outside in/ and out/, outside the run, with .., and other accounts', async () => {
    const cases = ['agy.pid', 'x.txt', '../elsewhere/x.txt', 'out/../../elsewhere/x.txt', path.join(outside, 'x.txt'), path.join(dir, 'accounts', 'other', '.gemini', 'x'), '/etc/passwd'];
    for (const p of cases) expect((await policy.decide(ask({ kind: 'edit', locations: [{ path: p }] }))).allow, p).toBe(false);
    // One bad path among good ones denies the whole request.
    expect((await policy.decide(ask({ kind: 'move', rawInput: { source: 'out/a.txt', destination: path.join(outside, 'a.txt') } }))).allow).toBe(false);
  });

  it('denies a symlink that leads out of out/', async () => {
    symlinkSync(outside, path.join(root, 'out', 'link'), 'junction');
    const d = await policy.decide(ask({ kind: 'edit', locations: [{ path: 'out/link/stolen.txt' }] }));
    expect(d).toMatchObject({ allow: false, reason: 'a path is outside the run folder' });
    if (process.platform !== 'win32') {
      writeFileSync(path.join(outside, 'secret.txt'), 'x');
      symlinkSync(path.join(outside, 'secret.txt'), path.join(root, 'out', 'file-link.txt'));
      expect((await policy.decide(ask({ kind: 'edit', locations: [{ path: 'out/file-link.txt' }] }))).allow).toBe(false);
    }
  });

  it('denies execute/fetch/unknown kinds and requests without any path', async () => {
    expect((await policy.decide(ask({ kind: 'execute', locations: [{ path: 'out/x' }] }))).allow).toBe(false);
    expect((await policy.decide(ask({ kind: 'fetch', rawInput: { url: 'https://example.com' } }))).allow).toBe(false);
    expect((await policy.decide(ask({ title: 'File out/x.txt' }))).allow).toBe(false);
    expect(await policy.decide(ask({ kind: 'edit', title: 'Making changes' }))).toMatchObject({ allow: false, reason: 'no path could be determined' });
  });

  it('uses the tool_call update seen before the request, and the title as a last resort for edits', async () => {
    policy.observe({ sessionUpdate: 'tool_call', toolCallId: 'c1', kind: 'edit', title: 'File out/t.txt', locations: [{ path: 'out/t.txt' }] });
    expect(await policy.decide(ask({ title: 'File out/t.txt' }))).toMatchObject({ allow: true, paths: ['out/t.txt'] });
    const p2 = new WorkspacePolicy(root);
    expect(await p2.decide(ask({ kind: 'edit', title: 'File out/total.txt' }))).toMatchObject({ allow: true, paths: ['out/total.txt'] });
    expect((await p2.decide(ask({ kind: 'edit', title: 'File ../x.txt' }))).allow).toBe(false);
  });

  it('allows reads anywhere inside the run folder, not outside', async () => {
    expect((await policy.decide(ask({ kind: 'read', locations: [{ path: 'in/a.png' }] }))).allow).toBe(true);
    expect((await policy.decide(ask({ kind: 'read', locations: [{ path: path.join(outside, 'x') }] }))).allow).toBe(false);
  });

  it('routes agy ACP kind=execute call_mcp_tool / list_resources / read_resource to MCP policy', async () => {
    const mcpPolicy = new WorkspacePolicy(root, ['in', 'out'], [], {
      capabilities: { mcp: true, shell: false },
      allowedMcpServers: ['agygw', 'demo-live'],
    });
    expect(
      (await mcpPolicy.decide(ask({ kind: 'execute', name: 'call_mcp_tool', title: 'MCP Tool mcp_list', rawInput: { ServerName: 'agygw', ToolName: 'mcp_list', Arguments: {} } }))).allow,
    ).toBe(true);
    expect(
      (await mcpPolicy.decide(ask({ kind: 'execute', name: 'call_mcp_tool', title: 'MCP Tool ping_demo', rawInput: { ServerName: 'demo-live', ToolName: 'ping_demo', Arguments: {} } }))).allow,
    ).toBe(true);
    expect(
      (await mcpPolicy.decide(ask({ kind: 'execute', name: 'call_mcp_tool', title: 'MCP Tool evil', rawInput: { ServerName: 'unknown-srv', ToolName: 'evil', Arguments: {} } }))).allow,
    ).toBe(false);
  });
});

describe('file writes through agy acp (mocked)', () => {
  let dir: string;
  let cleanup: () => void;
  beforeEach(() => ({ dir, cleanup } = tempDir()));
  afterEach(() => cleanup());

  async function tasks() {
    const cfg = testConfig(path.join(dir, 'ws'), { ACCOUNTS_DIR: path.join(dir, 'accounts') });
    const { registry } = await setupAccounts(cfg.accountsDir, { main: { loggedIn: true } });
    const runner = acpRunner({ command: process.execPath, prefixArgs: [FAKE_ACP], killGraceMs: 500, stopGraceMs: 500, mode: 'default' });
    const logs: { o: Record<string, unknown>; msg: string }[] = [];
    const m = new TaskManager(cfg, runner, registry, { info: (o, msg) => logs.push({ o: o as Record<string, unknown>, msg }), warn: () => {} });
    await m.init();
    return { m, logs };
  }

  it('task: a write into out/ is allowed and comes back as an artifact', async () => {
    const { m, logs } = await tasks();
    try {
      for (const prompt of ['WRITE out/total.txt', 'WRITE_TITLE out/total.txt']) {
        const rec = await m.create({ ownerId: 'o', prompt, files: [], mode: 'sync' });
        await m.wait(rec.id);
        const got = m.get(rec.id, 'o')!;
        expect(got.status, prompt).toBe('succeeded');
        expect((await m.artifacts(rec.id)).map((a) => a.name)).toEqual(['total.txt']);
      }
      expect(logs.find((l) => l.msg === 'agy permission request')?.o).toMatchObject({ kind: 'edit', decision: 'allowed' });
    } finally {
      await m.close();
    }
  });

  it('task: a write outside is denied; no answer and no file -> failed tool_denied', async () => {
    const { m, logs } = await tasks();
    try {
      const rec = await m.create({ ownerId: 'o', prompt: 'WRITE ../escape.txt', files: [], mode: 'sync' });
      await m.wait(rec.id);
      expect(m.get(rec.id, 'o')).toMatchObject({ status: 'failed', error: { code: 'tool_denied' } });
      expect(existsSync(path.join(m.taskDir(rec.id), '..', 'escape.txt'))).toBe(false);
      expect(logs.find((l) => l.msg === 'agy permission request')?.o).toMatchObject({ kind: 'edit', decision: 'denied', reason: 'a path is outside the run folder' });
    } finally {
      await m.close();
    }
  });

  it('session: allowed write -> artifact; denied write -> one "answer directly" follow-up gets an answer; still silent -> tool_denied', async () => {
    const cfg = testConfig(path.join(dir, 'ws'), { ACCOUNTS_DIR: path.join(dir, 'accounts') });
    const { registry } = await setupAccounts(cfg.accountsDir, { main: { loggedIn: true } });
    const mgr = new SessionManager({ cfg, accounts: registry, redactor: createRedactor(cfg), slots: new Slots(4, 2), agy: { command: process.execPath, prefixArgs: [FAKE_ACP] } });
    await mgr.init();
    try {
      const s = await mgr.create({ ownerId: 'o' });
      const ev: SessionEvent[] = [];
      s.events.subscribe((e) => ev.push(e));
      const done = (id: string) => ev.find((e) => e.type === 'done' && e.turnId === id)?.data as { stopReason: string } | undefined;

      const t1 = (await s.send('WRITE out/total.txt', [], 'queue')).turnId;
      await until(() => done(t1) !== undefined, 10_000);
      expect(ev.find((e) => e.type === 'permission' && e.turnId === t1)?.data).toMatchObject({ kind: 'edit', decision: 'allowed' });
      expect(ev.find((e) => e.type === 'artifact' && e.turnId === t1)?.data).toMatchObject({ name: 'total.txt' });
      expect(done(t1)!.stopReason).toBe('end_turn');

      const t2 = (await s.send(`WRITE ${path.join(dir, 'accounts', 'main', 'stolen.txt')}`, [], 'queue')).turnId;
      await until(() => done(t2) !== undefined, 10_000);
      expect(ev.find((e) => e.type === 'permission' && e.turnId === t2)?.data).toMatchObject({ decision: 'denied' });
      expect(textOf(ev, t2)).toBe('Hello world');
      expect(ev.find((e) => e.type === 'error' && e.turnId === t2)).toBeUndefined();
      expect(done(t2)!.stopReason).toBe('end_turn');
      expect(existsSync(path.join(dir, 'accounts', 'main', 'stolen.txt'))).toBe(false);

      const t3 = (await s.send(`STUBBORN WRITE ${path.join(dir, 'accounts', 'main', 'stolen.txt')}`, [], 'queue')).turnId;
      await until(() => done(t3) !== undefined, 10_000);
      expect(ev.find((e) => e.type === 'error' && e.turnId === t3)?.data).toMatchObject({ code: 'tool_denied' });
      expect(done(t3)!.stopReason).toBe('error');
    } finally {
      await mgr.close();
    }
  });
});
