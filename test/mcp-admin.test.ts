import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { acpRunner } from '../src/acp-runner.js';
import { buildApp } from '../src/app.js';
import { createRedactor, loadConfig } from '../src/config.js';
import { TaskManager } from '../src/tasks.js';
import { FAKE_ACP, setupAccounts, TOKEN_A, TOKEN_B, tempDir } from './helpers.js';

const ADMIN_TOKEN = 'adm_' + 'c'.repeat(40);
const adminAuth = { authorization: `Bearer ${ADMIN_TOKEN}` };
const appAuthZ = { authorization: `Bearer ${TOKEN_A}` };
const appAuthW = { authorization: `Bearer ${TOKEN_B}` };

describe('Admin MCP API & runtime store', () => {
  let dir: string;
  let cleanup: () => void;
  let app: FastifyInstance | undefined;
  let tasks: TaskManager | undefined;
  let logChunks: string[];
  const httpServers: http.Server[] = [];

  async function boot(env: Record<string, string> = {}, includeAdmin = true) {
    logChunks = [];
    const logStream = new PassThrough();
    logStream.on('data', (c: Buffer) => logChunks.push(c.toString('utf8')));

    const cfg = loadConfig({
      AGY_GATEWAY_TOKENS: `zemetiash:${TOKEN_A},wa-bot:${TOKEN_B}`,
      ...(includeAdmin ? { AGY_ADMIN_TOKENS: ADMIN_TOKEN } : {}),
      WORKSPACE_DIR: path.join(dir, 'ws'),
      FILES_DIR: path.join(dir, 'files'),
      ACCOUNTS_DIR: path.join(dir, 'accounts'),
      LOG_LEVEL: 'info',
      ...env,
    });
    const { registry } = await setupAccounts(cfg.accountsDir, { main: { loggedIn: true } });
    const redactor = createRedactor(cfg, env);
    const runner = acpRunner({
      command: process.execPath,
      prefixArgs: [FAKE_ACP],
      killGraceMs: 500,
      stopGraceMs: 500,
      mode: 'default',
      capabilities: cfg.capabilities,
      getMcpServers: () => tasks!.mcpStore.configs(),
      redactor,
    });
    tasks = new TaskManager(cfg, runner, registry, { info: () => {}, warn: () => {} }, { redactor });
    await tasks.init();
    app = await buildApp({ cfg, tasks, accounts: registry, logStream });
    await app.ready();
    return { cfg, tasks, app };
  }

  async function shutdown() {
    await app?.close();
    await tasks?.close();
    app = undefined;
    tasks = undefined;
  }

  beforeEach(() => {
    ({ dir, cleanup } = tempDir());
    logChunks = [];
  });

  afterEach(async () => {
    await shutdown();
    await Promise.all(httpServers.splice(0).map((s) => new Promise<void>((r) => s.close(() => r()))));
    cleanup();
  });

  it('has NO MCP servers by default (ignoring legacy ZEMETIA_STUDIO_MCP_* env vars)', async () => {
    await boot({
      ZEMETIA_STUDIO_MCP_KEY: 'legacy-secret-that-must-be-ignored-1234',
      ZEMETIA_STUDIO_MCP_URL: 'https://legacy-ignored.example.com/api/mcp',
    });

    const listRes = await app!.inject({ method: 'GET', url: '/v1/admin/mcp-servers', headers: adminAuth });
    expect(listRes.statusCode).toBe(200);
    expect(listRes.json()).toEqual({ servers: [] });

    // zemetiash task still gets gateway internal tools (agygw) as capabilities, and NO external MCP servers
    const t = await app!.inject({
      method: 'POST',
      url: '/v1/tasks',
      headers: appAuthZ,
      payload: { mode: 'sync', prompt: 'hello' },
    });
    expect(t.statusCode).toBe(200);
    const attached = JSON.parse(readFileSync(path.join(tasks!.taskDir(t.json().id), 'mcp-servers.json'), 'utf8')) as string[];
    expect(attached).toEqual(['agygw']);
  });

  it('enforces separate admin auth: rejects app tokens (403), missing/bad tokens (401), query tokens (400), and blocks admin tokens on app routes', async () => {
    await boot();

    const adminRoutes: [string, string, Record<string, unknown>?][] = [
      ['GET', '/v1/admin/mcp-servers'],
      ['GET', '/v1/admin/mcp-servers/foo'],
      ['POST', '/v1/admin/mcp-servers', { name: 'foo', type: 'http', url: 'https://example.com/mcp' }],
      ['PATCH', '/v1/admin/mcp-servers/foo', { url: 'https://example.com/v2' }],
      ['PUT', '/v1/admin/mcp-servers/foo', { type: 'http', url: 'https://example.com/v2' }],
      ['DELETE', '/v1/admin/mcp-servers/foo'],
      ['POST', '/v1/admin/mcp-servers/test', { name: 'foo', type: 'http', url: 'https://example.com/mcp' }],
      ['POST', '/v1/admin/mcp-servers/foo/test'],
    ];

    for (const [method, url, payload] of adminRoutes) {
      // App tokens (zemetiash and wa-bot) -> 403
      for (const hdr of [appAuthZ, appAuthW]) {
        const res = await app!.inject({ method, url, headers: hdr, payload });
        expect(res.statusCode, `app token on ${method} ${url}`).toBe(403);
        expect(res.json().error).toBe('forbidden');
      }
      // Missing / wrong token -> 401
      const noAuth = await app!.inject({ method, url, payload });
      expect(noAuth.statusCode).toBe(401);
      const wrong = await app!.inject({ method, url, headers: { authorization: `Bearer ${'x'.repeat(40)}` }, payload });
      expect(wrong.statusCode).toBe(401);
      // Query string token -> 400
      const q = await app!.inject({ method, url: `${url}?token=${ADMIN_TOKEN}`, headers: adminAuth, payload });
      expect(q.statusCode).toBe(400);
      expect(q.json().error).toBe('token_in_query');
    }

    // Admin token cannot call app routes
    for (const [method, url] of [
      ['GET', '/v1/accounts'],
      ['GET', '/v1/sessions'],
      ['POST', '/v1/tasks'],
    ] as const) {
      const res = await app!.inject({ method, url, headers: adminAuth, payload: method === 'POST' ? { prompt: 'hi' } : undefined });
      expect(res.statusCode, `admin token on ${method} ${url}`).toBe(401);
    }

    // Even when AGY_ADMIN_TOKENS is not configured, app tokens still get 403 on admin routes
    await shutdown();
    await boot({}, false);
    const rNoAdmin = await app!.inject({ method: 'GET', url: '/v1/admin/mcp-servers', headers: appAuthZ });
    expect(rNoAdmin.statusCode).toBe(403);

    // Short AGY_ADMIN_TOKENS (<32 chars) refused at startup; AGY_ADMIN_TOKENS_FILE works
    expect(() => loadConfig({ AGY_GATEWAY_TOKENS: TOKEN_A, AGY_ADMIN_TOKENS: 'too-short' })).toThrow(/AGY_ADMIN_TOKENS/);
    const admFile = path.join(dir, 'admin-token');
    writeFileSync(admFile, `${ADMIN_TOKEN}\n`);
    const cfgFile = loadConfig({ AGY_GATEWAY_TOKENS: TOKEN_A, AGY_ADMIN_TOKENS_FILE: admFile });
    expect(cfgFile.adminTokens).toEqual([ADMIN_TOKEN]);
  });

  it('adds, updates, masks secrets in responses/logs, persists across restarts, applies live to runs, and removes MCP servers', async () => {
    await boot();
    const secretBearer = 'mcp_live_secret_bearer_abcdef123456';
    const secretHeader = 'hdr_secret_key_zyxwvu987654';
    const updatedBearer = 'mcp_rotated_bearer_secret_654321';

    // 1. Add runtime HTTP server with bearerToken and custom header
    const addRes = await app!.inject({
      method: 'POST',
      url: '/v1/admin/mcp-servers',
      headers: adminAuth,
      payload: {
        name: 'my-mcp',
        type: 'http',
        url: 'https://mcp.example.com/api',
        bearerToken: secretBearer,
        headers: { 'X-Api-Key': secretHeader },
        apps: ['zemetiash'],
      },
    });
    expect(addRes.statusCode).toBe(201);
    expect(addRes.headers.location).toBe('/v1/admin/mcp-servers/my-mcp');
    const addedBody = addRes.json();
    expect(addedBody.server).toMatchObject({
      name: 'my-mcp',
      source: 'runtime',
      type: 'http',
      url: 'https://mcp.example.com/api',
      apps: ['zemetiash'],
      headers: { 'X-Api-Key': '[REDACTED]', Authorization: '[REDACTED]' },
      bearerConfigured: true,
      bearerSource: 'inline',
    });
    expect(addRes.body).not.toContain(secretBearer);
    expect(addRes.body).not.toContain(secretHeader);

    // Duplicate add -> 409; reserved name agygw -> 400
    expect((await app!.inject({ method: 'POST', url: '/v1/admin/mcp-servers', headers: adminAuth, payload: { name: 'my-mcp', url: 'https://mcp.example.com/api' } })).statusCode).toBe(409);
    expect((await app!.inject({ method: 'POST', url: '/v1/admin/mcp-servers', headers: adminAuth, payload: { name: 'agygw', url: 'https://mcp.example.com/api' } })).statusCode).toBe(400);

    // 2. List & Get mask secrets
    const listRes = await app!.inject({ method: 'GET', url: '/v1/admin/mcp-servers', headers: adminAuth });
    expect(listRes.statusCode).toBe(200);
    expect(listRes.json().servers).toHaveLength(1);
    expect(listRes.body).not.toContain(secretBearer);
    expect(listRes.body).not.toContain(secretHeader);

    const getRes = await app!.inject({ method: 'GET', url: '/v1/admin/mcp-servers/my-mcp', headers: adminAuth });
    expect(getRes.statusCode).toBe(200);
    expect(getRes.body).not.toContain(secretBearer);

    // 3. Stored on gateway data volume (.gateway/mcp-servers.json) with restricted permissions on POSIX
    const storeFile = path.join(dir, 'files', '.gateway', 'mcp-servers.json');
    expect(existsSync(storeFile)).toBe(true);
    if (process.platform !== 'win32') {
      expect(statSync(storeFile).mode & 0o777).toBe(0o600);
    }

    // 4. Takes effect immediately on new task without redeploy, and redacts any leaked secret in output
    const task1 = await app!.inject({
      method: 'POST',
      url: '/v1/tasks',
      headers: appAuthZ,
      payload: { mode: 'sync', prompt: 'MCP_CALL my-mcp ping' },
    });
    expect(task1.statusCode).toBe(200);
    expect(task1.json().output.text).toContain('mcp outcome: allow');
    const attached1 = JSON.parse(readFileSync(path.join(tasks!.taskDir(task1.json().id), 'mcp-servers.json'), 'utf8')) as string[];
    expect(attached1.sort()).toEqual(['agygw', 'my-mcp']);
    expect(tasks!.redactor.redact(`echo ${secretBearer} and ${secretHeader}`)).toBe('echo [REDACTED] and [REDACTED]');

    // 5. Patch URL (preserves existing bearer token), then rotate bearerToken
    const patchUrl = await app!.inject({
      method: 'PATCH',
      url: '/v1/admin/mcp-servers/my-mcp',
      headers: adminAuth,
      payload: { url: 'https://mcp.example.com/v2' },
    });
    expect(patchUrl.statusCode).toBe(200);
    expect(patchUrl.json().server.url).toBe('https://mcp.example.com/v2');
    expect(patchUrl.json().server.bearerConfigured).toBe(true);

    const patchToken = await app!.inject({
      method: 'PATCH',
      url: '/v1/admin/mcp-servers/my-mcp',
      headers: adminAuth,
      payload: { bearerToken: updatedBearer },
    });
    expect(patchToken.statusCode).toBe(200);
    expect(patchToken.body).not.toContain(updatedBearer);

    // 6. Survives gateway restart (new TaskManager + buildApp on same FILES_DIR)
    await shutdown();
    await boot();
    const afterRestart = await app!.inject({ method: 'GET', url: '/v1/admin/mcp-servers', headers: adminAuth });
    expect(afterRestart.statusCode).toBe(200);
    expect(afterRestart.json().servers).toHaveLength(1);
    expect(afterRestart.json().servers[0]).toMatchObject({
      name: 'my-mcp',
      url: 'https://mcp.example.com/v2',
      bearerConfigured: true,
      headers: { 'X-Api-Key': '[REDACTED]', Authorization: '[REDACTED]' },
    });
    expect(afterRestart.body).not.toContain(secretBearer);
    expect(afterRestart.body).not.toContain(updatedBearer);
    expect(afterRestart.body).not.toContain(secretHeader);
    expect(tasks!.redactor.redact(`after restart ${updatedBearer}`)).toBe('after restart [REDACTED]');

    // 7. Remove server -> subsequent runs no longer attach it
    const delRes = await app!.inject({ method: 'DELETE', url: '/v1/admin/mcp-servers/my-mcp', headers: adminAuth });
    expect(delRes.statusCode).toBe(200);
    expect(delRes.json()).toEqual({ name: 'my-mcp', deleted: true });
    expect((await app!.inject({ method: 'GET', url: '/v1/admin/mcp-servers/my-mcp', headers: adminAuth })).statusCode).toBe(404);

    const task2 = await app!.inject({
      method: 'POST',
      url: '/v1/tasks',
      headers: appAuthZ,
      payload: { mode: 'sync', prompt: 'MCP_CALL my-mcp ping' },
    });
    expect(task2.statusCode).toBe(200);
    expect(task2.json().output.text).toContain('mcp outcome: deny');

    // Logs must never contain any secret or admin token
    const allLogs = logChunks.join('');
    expect(allLogs).not.toContain(secretBearer);
    expect(allLogs).not.toContain(updatedBearer);
    expect(allLogs).not.toContain(secretHeader);
    expect(allLogs).not.toContain(ADMIN_TOKEN);
  });

  it('lists env-configured servers as read-only (409 on modify/delete) and tests HTTP & stdio connections', async () => {
    const httpSecret = 'http_probe_secret_token_123456';
    const stdioSecret = 'stdio_probe_secret_token_654321';

    // Real local HTTP MCP server speaking JSON-RPC (JSON + SSE)
    let useSse = false;
    const mcpSrv = http.createServer(async (req, res) => {
      if (req.headers.authorization !== `Bearer ${httpSecret}`) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: `invalid token ${httpSecret}` }));
        return;
      }
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const msg = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { id?: number; method: string };
      if (msg.id === undefined) {
        res.writeHead(202);
        res.end();
        return;
      }
      const payload =
        msg.method === 'initialize'
          ? { jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-11-25', serverInfo: { name: 'mock-http-mcp', version: '2.1.0' } } }
          : { jsonrpc: '2.0', id: msg.id, result: { tools: [{ name: 'ping' }, { name: 'echo' }] } };
      if (useSse) {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'mcp-session-id': 'sess-1' });
        res.end(`event: message\ndata: ${JSON.stringify(payload)}\n\n`);
      } else {
        res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 'sess-1' });
        res.end(JSON.stringify(payload));
      }
    });
    httpServers.push(mcpSrv);
    await new Promise<void>((r) => mcpSrv.listen(0, '127.0.0.1', () => r()));
    const port = (mcpSrv.address() as { port: number }).port;

    await boot({
      AGY_MCP_SERVERS: JSON.stringify([
        { name: 'env-http', type: 'http', url: `http://127.0.0.1:${port}/mcp`, bearerToken: httpSecret, apps: ['zemetiash'] },
      ]),
    });

    // Env server listed as source: 'env' and cannot be modified/deleted
    const listRes = await app!.inject({ method: 'GET', url: '/v1/admin/mcp-servers', headers: adminAuth });
    expect(listRes.statusCode).toBe(200);
    expect(listRes.json().servers[0]).toMatchObject({ name: 'env-http', source: 'env', bearerConfigured: true, headers: { Authorization: '[REDACTED]' } });
    expect(listRes.body).not.toContain(httpSecret);
    expect((await app!.inject({ method: 'PATCH', url: '/v1/admin/mcp-servers/env-http', headers: adminAuth, payload: { apps: ['*'] } })).statusCode).toBe(409);
    expect((await app!.inject({ method: 'DELETE', url: '/v1/admin/mcp-servers/env-http', headers: adminAuth })).statusCode).toBe(409);

    // Test-connect saved env HTTP server (JSON mode)
    const tJson = await app!.inject({ method: 'POST', url: '/v1/admin/mcp-servers/env-http/test', headers: adminAuth });
    expect(tJson.statusCode).toBe(200);
    expect(tJson.json()).toMatchObject({
      ok: true,
      name: 'env-http',
      type: 'http',
      protocolVersion: '2025-11-25',
      serverInfo: { name: 'mock-http-mcp', version: '2.1.0' },
      toolCount: 2,
      tools: ['ping', 'echo'],
    });

    // Test-connect saved env HTTP server (SSE mode)
    useSse = true;
    const tSse = await app!.inject({ method: 'POST', url: '/v1/admin/mcp-servers/env-http/test', headers: adminAuth });
    expect(tSse.statusCode).toBe(200);
    expect(tSse.json()).toMatchObject({ ok: true, toolCount: 2, tools: ['ping', 'echo'] });

    // Inline test-connect with wrong secret fails cleanly AND redacts any echoed secret
    const tBad = await app!.inject({
      method: 'POST',
      url: '/v1/admin/mcp-servers/test',
      headers: adminAuth,
      payload: { type: 'http', url: `http://127.0.0.1:${port}/mcp`, bearerToken: 'wrong-secret-token-0000' },
    });
    expect(tBad.statusCode).toBe(200);
    expect(tBad.json().ok).toBe(false);
    expect(tBad.json().statusCode).toBe(401);
    expect(tBad.body).not.toContain(httpSecret);

    // Add & test-connect a real stdio MCP server
    const stdioScript = `
      let buf = '';
      process.stdin.setEncoding('utf8').on('data', d => {
        buf += d;
        for (let i = buf.indexOf('\\n'); i >= 0; i = buf.indexOf('\\n')) {
          const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
          if (!line) continue;
          const m = JSON.parse(line);
          if (m.id === undefined) continue;
          if (m.method === 'initialize') process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-11-25', serverInfo: { name: 'mock-stdio', version: '0.1' } } }) + '\\n');
          if (m.method === 'tools/list') process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'hello' }] } }) + '\\n');
        }
      });
    `;
    const addStdio = await app!.inject({
      method: 'POST',
      url: '/v1/admin/mcp-servers',
      headers: adminAuth,
      payload: {
        name: 'local-stdio',
        type: 'stdio',
        command: process.execPath,
        args: ['-e', stdioScript],
        env: { STDIO_TOKEN: stdioSecret },
        apps: ['zemetiash'],
      },
    });
    expect(addStdio.statusCode).toBe(201);
    expect(addStdio.json().server.env).toEqual({ STDIO_TOKEN: '[REDACTED]' });
    expect(addStdio.body).not.toContain(stdioSecret);

    const tStdio = await app!.inject({ method: 'POST', url: '/v1/admin/mcp-servers/local-stdio/test', headers: adminAuth });
    expect(tStdio.statusCode).toBe(200);
    expect(tStdio.json()).toMatchObject({
      ok: true,
      name: 'local-stdio',
      type: 'stdio',
      serverInfo: { name: 'mock-stdio', version: '0.1' },
      toolCount: 1,
      tools: ['hello'],
    });
  });
});
