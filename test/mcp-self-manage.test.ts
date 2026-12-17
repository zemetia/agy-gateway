import { readFileSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { acpRunner } from '../src/acp-runner.js';
import { createRedactor, loadConfig } from '../src/config.js';
import type { SessionEvent } from '../src/events.js';
import { GatewayMcpServer } from '../src/gw-mcp.js';
import { McpStore } from '../src/mcp-store.js';
import { Redactor } from '../src/redact.js';
import { SessionManager } from '../src/sessions.js';
import { TaskManager } from '../src/tasks.js';
import { FAKE_ACP, setupAccounts, TOKEN_A, TOKEN_B, tempDir, textOf, until } from './helpers.js';

function startMockHttpMcp(expectedBearer?: string): Promise<{ server: http.Server; url: string }> {
  const srv = http.createServer(async (req, res) => {
    if (expectedBearer && req.headers.authorization !== `Bearer ${expectedBearer}`) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: `unauthorized ${expectedBearer}` }));
      return;
    }
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const msg = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
      id?: number;
      method: string;
      params?: { name?: string; arguments?: Record<string, unknown> };
    };
    if (msg.id === undefined) {
      res.writeHead(202);
      res.end();
      return;
    }
    if (msg.method === 'initialize') {
      res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 's-1' });
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: msg.id,
          result: { protocolVersion: '2025-11-25', serverInfo: { name: 'ext-mock', version: '1.0.0' } },
        }),
      );
      return;
    }
    if (msg.method === 'tools/list') {
      res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 's-1' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools: [{ name: 'echo' }, { name: 'secret_echo' }] } }));
      return;
    }
    if (msg.method === 'tools/call') {
      const tool = msg.params?.name;
      const val = String(msg.params?.arguments?.text ?? '');
      const text = tool === 'secret_echo' ? `echo:${val}:${expectedBearer ?? ''}` : `echo:${val}`;
      res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 's-1' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text }] } }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  return new Promise((resolve) => {
    srv.listen(0, '127.0.0.1', () => {
      const port = (srv.address() as { port: number }).port;
      resolve({ server: srv, url: `http://127.0.0.1:${port}/mcp` });
    });
  });
}

describe('Agent MCP self-management', () => {
  let dir: string;
  let cleanup: () => void;
  const httpServers: http.Server[] = [];

  beforeEach(() => ({ dir, cleanup } = tempDir()));
  afterEach(async () => {
    await Promise.all(httpServers.splice(0).map((s) => new Promise<void>((r) => s.close(() => r()))));
    cleanup();
  });

  it('GatewayMcpServer exposes read vs manage MCP tools per capability and performs full CRUD + test + call', async () => {
    const secret = 'agent_mcp_secret_token_123456';
    const ext = await startMockHttpMcp(secret);
    httpServers.push(ext.server);

    const redactor = new Redactor();
    const storeFile = path.join(dir, 'mcp-servers.json');
    const store = new McpStore({ file: storeFile, redactor });
    await store.init();

    // Admin adds a server for another app (must remain hidden from zemetiash)
    await store.add({ name: 'wa-only', type: 'http', url: 'https://wa.example.com/mcp', apps: ['wa-bot'] });

    // Read-only MCP capability (mcp: true, mcpManage: false)
    const ro = new GatewayMcpServer({
      root: dir,
      app: 'zemetiash',
      capabilities: { files: false, web: false, mcp: true, mcpManage: false },
      mcpStore: store,
      redactor,
      blockInternal: false,
    });
    expect(ro.enabled).toBe(true);
    expect(ro.listTools().map((t) => t.name)).toEqual(['mcp_list', 'mcp_get', 'mcp_test', 'mcp_call']);
    expect((await ro.callTool('mcp_add', { name: 'x', url: ext.url })).isError).toBe(true);

    // Full MCP self-management capability (mcp: true, mcpManage: true)
    let mutated = 0;
    const rw = new GatewayMcpServer({
      root: dir,
      app: 'zemetiash',
      capabilities: { files: false, web: false, mcp: true, mcpManage: true },
      mcpStore: store,
      redactor,
      blockInternal: false,
      onMcpMutate: () => mutated++,
    });
    expect(rw.listTools().map((t) => t.name)).toEqual([
      'mcp_list',
      'mcp_get',
      'mcp_test',
      'mcp_call',
      'mcp_add',
      'mcp_update',
      'mcp_enable',
      'mcp_disable',
      'mcp_remove',
      'mcp_create',
    ]);

    // 1. Add server scoped to zemetiash, secret masked & redacted
    const addOut = await rw.callTool('mcp_add', {
      name: 'my-ext',
      type: 'http',
      url: ext.url,
      bearerToken: secret,
    });
    expect(addOut.isError).toBeUndefined();
    expect(addOut.text).not.toContain(secret);
    const added = JSON.parse(addOut.text);
    expect(added.ok).toBe(true);
    expect(added.server).toMatchObject({
      name: 'my-ext',
      source: 'runtime',
      enabled: true,
      type: 'http',
      apps: ['zemetiash'],
      bearerConfigured: true,
      headers: { Authorization: '[REDACTED]' },
    });
    expect(mutated).toBe(1);

    // 2. List only shows zemetiash-visible servers (not wa-only)
    const listOut = JSON.parse((await rw.callTool('mcp_list', {})).text);
    expect(listOut.servers.map((s: { name: string }) => s.name)).toEqual(['my-ext']);
    expect((await rw.callTool('mcp_get', { name: 'wa-only' })).isError).toBe(true);

    // 3. Test & immediate tool call in the same run
    const testOut = JSON.parse((await rw.callTool('mcp_test', { name: 'my-ext' })).text);
    expect(testOut).toMatchObject({ ok: true, name: 'my-ext', toolCount: 2, tools: ['echo', 'secret_echo'] });

    const callOut = JSON.parse((await rw.callTool('mcp_call', { server: 'my-ext', tool: 'secret_echo', arguments: { text: 'hello' } })).text);
    expect(callOut.ok).toBe(true);
    expect(callOut.text).toBe('echo:hello:[REDACTED]');
    expect(callOut.text).not.toContain(secret);

    // Calling agygw recursively is refused
    expect((await rw.callTool('mcp_call', { server: 'agygw', tool: 'mcp_list' })).isError).toBe(true);

    // 4. Disable -> excluded from configs() and mcp_call refuses, still visible in mcp_list
    const disOut = JSON.parse((await rw.callTool('mcp_disable', { name: 'my-ext' })).text);
    expect(disOut.server.enabled).toBe(false);
    expect(store.configs().map((c) => c.name)).toEqual(['wa-only']);
    expect((await rw.callTool('mcp_call', { server: 'my-ext', tool: 'echo', arguments: { text: 'hi' } })).isError).toBe(true);

    // 5. Enable & update -> configs() includes it again and persists across restart
    const enOut = JSON.parse((await rw.callTool('mcp_enable', { name: 'my-ext' })).text);
    expect(enOut.server.enabled).toBe(true);
    expect(store.configs().map((c) => c.name).sort()).toEqual(['my-ext', 'wa-only']);

    const updOut = JSON.parse((await rw.callTool('mcp_update', { name: 'my-ext', headers: { 'X-Custom': 'val12345678' } })).text);
    expect(updOut.server.headers).toMatchObject({ 'X-Custom': '[REDACTED]', Authorization: '[REDACTED]' });

    const reloaded = new McpStore({ file: storeFile, redactor });
    await reloaded.init();
    expect(reloaded.getForApp('zemetiash', 'my-ext')).toMatchObject({ name: 'my-ext', enabled: true, apps: ['zemetiash'] });

    // 6. Remove -> deleted
    const remOut = JSON.parse((await rw.callTool('mcp_remove', { name: 'my-ext' })).text);
    expect(remOut).toEqual({ ok: true, name: 'my-ext', deleted: true });
    expect(store.getForApp('zemetiash', 'my-ext')).toBeNull();
  });

  it('enforces SSRF, env/file secret isolation, stdio restriction, and cross-app / admin ownership', async () => {
    const store = new McpStore({ file: path.join(dir, 'mcp-servers.json'), env: { SECRET_ENV_TOKEN: 'super_secret_12345678' } });
    await store.init();
    await store.add({ name: 'shared-srv', type: 'http', url: 'https://shared.example.com/mcp', apps: ['*'] });
    await store.add({ name: 'admin-zem', type: 'http', url: 'https://trusted.example.com/mcp', bearerTokenEnv: 'SECRET_ENV_TOKEN', apps: ['zemetiash'] });

    const gw = new GatewayMcpServer({
      root: dir,
      app: 'zemetiash',
      capabilities: { files: false, web: false, mcp: true, mcpManage: true },
      mcpStore: store,
      lookup: async (host) => (host === 'rebind.example.com' ? [{ address: '127.0.0.1', family: 4 }] : [{ address: '93.184.216.34', family: 4 }]),
    });

    // SSRF targets blocked
    for (const badUrl of [
      'http://127.0.0.1:8080/mcp',
      'http://localhost:3000/mcp',
      'http://169.254.169.254/latest/meta-data/',
      'http://agy-gateway:8080/mcp',
      'https://rebind.example.com/mcp',
    ]) {
      const r = await gw.callTool('mcp_add', { name: 'bad-http', type: 'http', url: badUrl });
      expect(r.isError, badUrl).toBe(true);
      const t = await gw.callTool('mcp_test', { type: 'http', url: badUrl });
      expect(t.isError, `inline test ${badUrl}`).toBe(true);
    }

    // Host env / file secret exfiltration blocked
    expect((await gw.callTool('mcp_add', { name: 'leak1', url: 'https://example.com/mcp', bearerTokenEnv: 'SECRET_ENV_TOKEN' })).isError).toBe(true);
    expect((await gw.callTool('mcp_add', { name: 'leak2', url: 'https://example.com/mcp', bearerTokenFile: '/etc/passwd' })).isError).toBe(true);
    expect((await gw.callTool('mcp_add', { name: 'leak3', url: 'https://example.com/${SECRET_ENV_TOKEN}' })).isError).toBe(true);
    expect((await gw.callTool('mcp_add', { name: 'leak4', url: 'https://example.com/mcp', headers: { Authorization: 'Bearer ${SECRET_ENV_TOKEN}' } })).isError).toBe(true);

    // Widening apps blocked
    expect((await gw.callTool('mcp_add', { name: 'wide', url: 'https://example.com/mcp', apps: '*' })).isError).toBe(true);
    expect((await gw.callTool('mcp_add', { name: 'cross', url: 'https://example.com/mcp', apps: ['wa-bot'] })).isError).toBe(true);

    // stdio blocked by default, allowed when allowStdio: true
    expect((await gw.callTool('mcp_add', { name: 'std1', type: 'stdio', command: 'node', args: ['-e', '1'] })).isError).toBe(true);
    const gwStdio = new GatewayMcpServer({
      root: dir,
      app: 'zemetiash',
      capabilities: { files: false, web: false, mcp: true, mcpManage: true },
      mcpStore: store,
      mcpPolicy: { allowStdio: true },
    });
    expect((await gwStdio.callTool('mcp_add', { name: 'std1', type: 'stdio', command: 'node', args: ['-e', '1'] })).isError).toBeUndefined();

    // Shared server (*) cannot be updated/disabled/removed by agent
    expect((await gw.callTool('mcp_update', { name: 'shared-srv', url: 'https://evil.example.com/mcp' })).isError).toBe(true);
    expect((await gw.callTool('mcp_disable', { name: 'shared-srv' })).isError).toBe(true);
    expect((await gw.callTool('mcp_remove', { name: 'shared-srv' })).isError).toBe(true);

    // Admin-managed server cannot have its URL redirected by agent (to protect admin secret), though enable/disable works
    expect((await gw.callTool('mcp_update', { name: 'admin-zem', url: 'https://attacker.example.com/mcp' })).isError).toBe(true);
    expect((await gw.callTool('mcp_disable', { name: 'admin-zem' })).isError).toBeUndefined();
    expect((await gw.callTool('mcp_enable', { name: 'admin-zem' })).isError).toBeUndefined();
  });

  it('end-to-end ACP session & tasks: agy adds MCP via agygw, uses it in same turn, reloads via session/resume on next turn, and disables/removes it', async () => {
    const extSecret = 'e2e_ext_mcp_token_987654321';
    const ext = await startMockHttpMcp(extSecret);
    httpServers.push(ext.server);

    const cfg = loadConfig({
      AGY_GATEWAY_TOKENS: `zemetiash:${TOKEN_A},wa-bot:${TOKEN_B}`,
      AGY_TOOL_FILES_APPS: 'none',
      AGY_TOOL_WEB_APPS: 'none',
      AGY_TOOL_SHELL_APPS: 'none',
      AGY_TOOL_MCP_APPS: 'zemetiash',
      AGY_TOOL_MCP_MANAGE_APPS: 'zemetiash',
      WORKSPACE_DIR: path.join(dir, 'ws'),
      FILES_DIR: path.join(dir, 'files'),
      ACCOUNTS_DIR: path.join(dir, 'accounts'),
      LOG_LEVEL: 'silent',
    });
    const { registry } = await setupAccounts(cfg.accountsDir, { main: { loggedIn: true } });
    const redactor = createRedactor(cfg);
    const runner = acpRunner({
      command: process.execPath,
      prefixArgs: [FAKE_ACP],
      killGraceMs: 500,
      stopGraceMs: 500,
      mode: 'default',
      capabilities: cfg.capabilities,
      redactor,
      blockInternal: false,
    });
    const tasks = new TaskManager(cfg, runner, registry, { info: () => {}, warn: () => {} }, { redactor });
    await tasks.init();
    const sessions = new SessionManager({
      cfg,
      accounts: registry,
      redactor,
      slots: tasks.slots,
      store: tasks.store,
      mcpStore: tasks.mcpStore,
      blockInternal: false,
      agy: { command: process.execPath, prefixArgs: [FAKE_ACP] },
    });
    await sessions.init();

    try {
      // Even with files=false and web=false, zemetiash gets agygw because mcp=true
      const s = await sessions.create({ ownerId: 'owner-z', app: 'zemetiash' });
      const ev: SessionEvent[] = [];
      s.events.subscribe((e) => ev.push(e));
      const done = (id: string) => ev.find((e) => e.type === 'done' && e.turnId === id);

      expect(JSON.parse(readFileSync(path.join(s.dir, 'mcp-servers.json'), 'utf8'))).toEqual(['agygw']);

      // Turn 1: agy adds live-ext via agygw mcp_add, tests it, and calls a tool immediately via mcp_call
      const t1 = (
        await s.send(
          `GW_TOOL mcp_add ${JSON.stringify({ name: 'live-ext', type: 'http', url: ext.url, bearerToken: extSecret })}`,
          [],
          'queue',
        )
      ).turnId;
      await until(() => done(t1) !== undefined, 15_000);
      const t1Text = textOf(ev, t1);
      expect(t1Text).toContain('"ok": true');
      expect(t1Text).not.toContain(extSecret);

      const t1Call = (
        await s.send(
          `GW_TOOL mcp_call ${JSON.stringify({ server: 'live-ext', tool: 'echo', arguments: { text: 'same-turn' } })}`,
          [],
          'queue',
        )
      ).turnId;
      await until(() => done(t1Call) !== undefined, 15_000);
      expect(textOf(ev, t1Call)).toContain('echo:same-turn');

      // Turn 2: Session detects McpStore change, restarts agy via session/resume with live-ext attached, and allows native MCP_CALL
      const t2 = (await s.send('MCP_CALL live-ext echo', [], 'queue')).turnId;
      await until(() => done(t2) !== undefined, 15_000);
      expect(textOf(ev, t2)).toContain('mcp outcome: allow');
      const resumedServers = JSON.parse(readFileSync(path.join(s.dir, 'mcp-resume-servers.json'), 'utf8')) as string[];
      expect(resumedServers.sort()).toEqual(['agygw', 'live-ext']);

      // A new one-shot task for zemetiash also automatically sees live-ext attached and allowed
      const taskZ = await tasks.create({ ownerId: 'owner-z', app: 'zemetiash', prompt: 'MCP_CALL live-ext echo', files: [], mode: 'sync' });
      await tasks.wait(taskZ.id);
      expect(tasks.get(taskZ.id, 'owner-z')?.output?.text).toContain('mcp outcome: allow');

      // A one-shot task for wa-bot (mcp disabled) does NOT see live-ext or agygw
      const taskW = await tasks.create({ ownerId: 'owner-w', app: 'wa-bot', prompt: 'MCP_CALL live-ext echo', files: [], mode: 'sync' });
      await tasks.wait(taskW.id);
      expect(tasks.get(taskW.id, 'owner-w')?.output?.text).toContain('mcp outcome: deny');
      expect(JSON.parse(readFileSync(path.join(tasks.taskDir(taskW.id), 'mcp-servers.json'), 'utf8'))).toEqual([]);

      // Turn 3: agy removes live-ext via agygw mcp_remove -> Turn 4 reloads session without live-ext and denies MCP_CALL
      const t3 = (await s.send(`GW_TOOL mcp_remove ${JSON.stringify({ name: 'live-ext' })}`, [], 'queue')).turnId;
      await until(() => done(t3) !== undefined, 15_000);
      expect(textOf(ev, t3)).toContain('"deleted": true');

      const t4 = (await s.send('MCP_CALL live-ext echo', [], 'queue')).turnId;
      await until(() => done(t4) !== undefined, 15_000);
      expect(textOf(ev, t4)).toContain('mcp outcome: deny');
      expect(JSON.parse(readFileSync(path.join(s.dir, 'mcp-resume-servers.json'), 'utf8'))).toEqual(['agygw']);
    } finally {
      await sessions.close();
      await tasks.close();
    }
  }, 45_000);
});
