import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { acpRunner } from '../src/acp-runner.js';
import { resolveAppCapabilities } from '../src/capabilities.js';
import { createRedactor, loadConfig } from '../src/config.js';
import type { SessionEvent } from '../src/events.js';
import { WorkspacePolicy } from '../src/permissions.js';
import { SessionManager } from '../src/sessions.js';
import { composePrompt, TaskManager } from '../src/tasks.js';
import { FAKE_ACP, setupAccounts, TOKEN_A, TOKEN_B, tempDir, textOf, until } from './helpers.js';

describe('per-app capabilities & MCP config', () => {
  let dir: string;
  let cleanup: () => void;
  beforeEach(() => ({ dir, cleanup } = tempDir()));
  afterEach(() => cleanup());

  it('has NO MCP servers by default (even for zemetiash), keeps internal capabilities, and supports AGY_MCP_SERVERS / _FILE', () => {
    const cfg = loadConfig({
      AGY_GATEWAY_TOKENS: `zemetiash:${TOKEN_A},wa-bot:${TOKEN_B}`,
      WORKSPACE_DIR: path.join(dir, 'ws'),
    });

    const z = resolveAppCapabilities(cfg.capabilities, 'zemetiash');
    expect(z.capabilities).toEqual({ files: true, mcp: true, mcpManage: true, web: true, shell: true });
    expect(z.mcpServers).toEqual([]);

    const w = resolveAppCapabilities(cfg.capabilities, 'wa-bot');
    expect(w.capabilities).toEqual({ files: false, mcp: false, mcpManage: false, web: false, shell: false });
    expect(w.mcpServers).toEqual([]);

    // Explicit AGY_MCP_SERVERS + toggle overrides
    const cfg2 = loadConfig({
      AGY_GATEWAY_TOKENS: `zemetiash:${TOKEN_A},wa-bot:${TOKEN_B}`,
      AGY_TOOL_FILES_APPS: 'wa-bot',
      AGY_TOOL_WEB_APPS: 'none',
      AGY_TOOL_SHELL_APPS: 'none',
      AGY_TOOL_MCP_APPS: '*',
      AGY_MCP_SERVERS: JSON.stringify([
        { name: 'custom-mcp', type: 'http', url: 'https://mcp.example.com/mcp', bearerToken: 'inline-secret-value-1234', apps: ['wa-bot'] },
      ]),
      WORKSPACE_DIR: path.join(dir, 'ws'),
    });

    expect(resolveAppCapabilities(cfg2.capabilities, 'zemetiash').capabilities).toEqual({ files: false, mcp: true, mcpManage: true, web: false, shell: false });
    expect(resolveAppCapabilities(cfg2.capabilities, 'zemetiash').mcpServers).toEqual([]);
    const w2 = resolveAppCapabilities(cfg2.capabilities, 'wa-bot');
    expect(w2.capabilities).toEqual({ files: true, mcp: true, mcpManage: true, web: false, shell: false });
    expect(w2.mcpServers.map((s) => s.name)).toEqual(['custom-mcp']);

    // AGY_TOOL_MCP_MANAGE_APPS can restrict self-management separately from AGY_TOOL_MCP_APPS
    const cfgManage = loadConfig({
      AGY_GATEWAY_TOKENS: `zemetiash:${TOKEN_A},wa-bot:${TOKEN_B}`,
      AGY_TOOL_MCP_APPS: '*',
      AGY_TOOL_MCP_MANAGE_APPS: 'zemetiash',
      WORKSPACE_DIR: path.join(dir, 'ws'),
    });
    expect(resolveAppCapabilities(cfgManage.capabilities, 'zemetiash').capabilities.mcpManage).toBe(true);
    expect(resolveAppCapabilities(cfgManage.capabilities, 'wa-bot').capabilities).toMatchObject({ mcp: true, mcpManage: false });

    // AGY_MCP_SERVERS_FILE + bearerTokenFile + ${VAR} interpolation + stdio
    const mcpFile = path.join(dir, 'mcp.json');
    const tokenFile = path.join(dir, 'mcp-bearer.txt');
    writeFileSync(tokenFile, 'file-secret-value-5678\n');
    writeFileSync(
      mcpFile,
      JSON.stringify([
        { name: 'file-http', type: 'http', url: 'https://${MCP_HOST}/mcp', bearerTokenFile: tokenFile },
        { name: 'local-stdio', type: 'stdio', command: 'node', args: ['srv.js'], env: { API_KEY: '${STDIO_KEY}' }, apps: ['zemetiash'] },
      ]),
    );
    const cfg3 = loadConfig({
      AGY_GATEWAY_TOKENS: `zemetiash:${TOKEN_A},wa-bot:${TOKEN_B}`,
      AGY_MCP_SERVERS_FILE: mcpFile,
      MCP_HOST: 'mcp.example.org',
      STDIO_KEY: 'stdio-secret-value-9012',
      WORKSPACE_DIR: path.join(dir, 'ws'),
    });
    const z3 = resolveAppCapabilities(cfg3.capabilities, 'zemetiash');
    expect(z3.mcpServers).toEqual([
      {
        name: 'file-http',
        type: 'http',
        url: 'https://mcp.example.org/mcp',
        headers: [{ name: 'Authorization', value: 'Bearer file-secret-value-5678' }],
      },
      {
        name: 'local-stdio',
        type: 'stdio',
        command: 'node',
        args: ['srv.js'],
        env: [{ name: 'API_KEY', value: 'stdio-secret-value-9012' }],
      },
    ]);

    // Embedded MCP secrets are masked by createRedactor
    const redactor = createRedactor(cfg3, {});
    expect(redactor.redact('leak file-secret-value-5678 and stdio-secret-value-9012')).toBe('leak [REDACTED] and [REDACTED]');
  });

  it('composePrompt reflects enabled and disabled capabilities', () => {
    const off = composePrompt('hello', []);
    expect(off).toMatch(/There is no shell/);
    expect(off).toMatch(/Web access is blocked/);
    expect(off).toContain('NOT enabled');
    expect(composePrompt('hello', [], { app: 'career' })).toContain('"career"');
    expect(composePrompt('hello', [], { app: 'career' })).toContain('AGY_TOOL_MCP_MANAGE_APPS');

    const on = composePrompt('hello', [], {
      capabilities: { files: true, mcp: true, mcpManage: true, web: true, shell: true },
      mcpServers: ['agygw', 'custom-mcp'],
    });
    expect(on).toContain('file_delete');
    expect(on).toContain('web_fetch');
    expect(on).toContain('custom-mcp');
    expect(on).toContain('mcp_add');
    expect(on).toContain('mcp_list');
    expect(on).not.toContain('agygw');
    expect(on).toContain('constrained commands');
  });

  it('WorkspacePolicy enforces capabilities for delete/move, MCP, web fetch/search, and shell', async () => {
    const root = path.join(dir, 'run');
    const enabled = new WorkspacePolicy(root, ['in', 'out'], [path.join(root, 'library')], {
      capabilities: { files: true, mcp: true, mcpManage: true, web: true, shell: true },
      allowedMcpServers: ['agygw', 'custom-mcp'],
      lookup: async () => [{ address: '93.184.216.34', family: 4 }],
    });

    expect((await enabled.decide({ toolCall: { toolCallId: '1', kind: 'delete', locations: [{ path: 'out/old.txt' }] } })).allow).toBe(true);
    expect((await enabled.decide({ toolCall: { toolCallId: '2', kind: 'delete', locations: [{ path: 'library/ref.csv' }] } })).allow).toBe(false);
    expect((await enabled.decide({ toolCall: { toolCallId: '3', kind: 'delete', locations: [{ path: '../escape.txt' }] } })).allow).toBe(false);
    expect((await enabled.decide({ toolCall: { toolCallId: '4', kind: 'other', name: 'mcp_custom-mcp_list_items' } })).allow).toBe(true);
    expect((await enabled.decide({ toolCall: { toolCallId: '5', kind: 'other', name: 'mcp_unknown_evil' } })).allow).toBe(false);
    expect((await enabled.decide({ toolCall: { toolCallId: '6', kind: 'fetch', rawInput: { url: 'https://example.com' } } })).allow).toBe(true);
    expect((await enabled.decide({ toolCall: { toolCallId: '7', kind: 'fetch', rawInput: { url: 'http://127.0.0.1:8080/health' } } })).allow).toBe(false);
    expect((await enabled.decide({ toolCall: { toolCallId: '8', kind: 'execute', rawInput: { CommandLine: 'ls out' } } })).allow).toBe(true);
    expect((await enabled.decide({ toolCall: { toolCallId: '9', kind: 'execute', rawInput: { CommandLine: 'rm ../escape.txt' } } })).allow).toBe(false);
    expect((await enabled.decide({ toolCall: { toolCallId: '10', kind: 'search', rawInput: { query: 'news' } } })).allow).toBe(true);

    // Disabled policy denies all of them
    const disabled = new WorkspacePolicy(root);
    expect((await disabled.decide({ toolCall: { toolCallId: '1', kind: 'delete', locations: [{ path: 'out/old.txt' }] } })).allow).toBe(false);
    expect((await disabled.decide({ toolCall: { toolCallId: '4', kind: 'other', name: 'mcp_custom-mcp_list_items' } })).allow).toBe(false);
    expect((await disabled.decide({ toolCall: { toolCallId: '6', kind: 'fetch', rawInput: { url: 'https://example.com' } } })).allow).toBe(false);
    expect((await disabled.decide({ toolCall: { toolCallId: '8', kind: 'execute', rawInput: { CommandLine: 'ls out' } } })).allow).toBe(false);
    expect((await disabled.decide({ toolCall: { toolCallId: '10', kind: 'search', rawInput: { query: 'news' } } })).allow).toBe(false);
  });

  it('end-to-end tasks & sessions attach configured MCP servers for allowed apps, scrub secrets from agy env, and isolate other apps', async () => {
    const secretKey = 'custom_live_secret_token_9876543210';
    const cfg = loadConfig({
      AGY_GATEWAY_TOKENS: `zemetiash:${TOKEN_A},wa-bot:${TOKEN_B}`,
      AGY_MCP_SERVERS: JSON.stringify([
        { name: 'custom-mcp', type: 'http', url: 'https://mcp.example.com/mcp', bearerTokenEnv: 'CUSTOM_MCP_KEY', apps: ['zemetiash'] },
      ]),
      CUSTOM_MCP_KEY: secretKey,
      WORKSPACE_DIR: path.join(dir, 'ws'),
      ACCOUNTS_DIR: path.join(dir, 'accounts'),
      LOG_LEVEL: 'silent',
    });
    const { registry } = await setupAccounts(cfg.accountsDir, { main: { loggedIn: true } });
    const redactor = createRedactor(cfg, { CUSTOM_MCP_KEY: secretKey });
    const runner = acpRunner({
      command: process.execPath,
      prefixArgs: [FAKE_ACP],
      killGraceMs: 500,
      stopGraceMs: 500,
      mode: 'default',
      capabilities: cfg.capabilities,
      redactor,
    });
    const tasks = new TaskManager(cfg, runner, registry, { info: () => {}, warn: () => {} }, { redactor });
    await tasks.init();
    const sessions = new SessionManager({ cfg, accounts: registry, redactor, slots: tasks.slots, store: tasks.store, mcpStore: tasks.mcpStore, agy: { command: process.execPath, prefixArgs: [FAKE_ACP] } });
    await sessions.init();

    try {
      // 1) zemetiash task receives custom-mcp + agygw MCP servers and allows MCP + delete
      const tZem = await tasks.create({ ownerId: 'owner-z', app: 'zemetiash', prompt: 'MCP_CALL custom-mcp list_items', files: [], mode: 'sync' });
      await tasks.wait(tZem.id);
      const gotZ = tasks.get(tZem.id, 'owner-z')!;
      expect(gotZ.status).toBe('succeeded');
      expect(gotZ.output?.text).toContain('mcp outcome: allow');
      const attached = JSON.parse(readFileSync(path.join(tasks.taskDir(tZem.id), 'mcp-servers.json'), 'utf8')) as string[];
      expect(attached.sort()).toEqual(['agygw', 'custom-mcp']);

      // 2) wa-bot task gets NO MCP servers and denies MCP_CALL / DELETE
      const tWa = await tasks.create({ ownerId: 'owner-w', app: 'wa-bot', prompt: 'MCP_CALL custom-mcp list_items', files: [], mode: 'sync' });
      await tasks.wait(tWa.id);
      const gotW = tasks.get(tWa.id, 'owner-w')!;
      expect(gotW.output?.text).toContain('mcp outcome: deny');
      const attachedWa = JSON.parse(readFileSync(path.join(tasks.taskDir(tWa.id), 'mcp-servers.json'), 'utf8')) as string[];
      expect(attachedWa).toEqual([]);

      // 3) zemetiash session allows DELETE in out/, denies outside, blocks SSRF fetch, and never leaks secrets into agy env
      const s = await sessions.create({ ownerId: 'owner-z', app: 'zemetiash' });
      const ev: SessionEvent[] = [];
      s.events.subscribe((e) => ev.push(e));
      const done = (id: string) => ev.find((e) => e.type === 'done' && e.turnId === id);

      const t1 = (await s.send('DELETE out/stale.txt', [], 'queue')).turnId;
      await until(() => done(t1) !== undefined);
      expect(textOf(ev, t1)).toContain('delete outcome: allow');

      const t2 = (await s.send('DELETE ../outside.txt', [], 'queue')).turnId;
      await until(() => done(t2) !== undefined);
      expect(textOf(ev, t2)).toContain('delete outcome: deny');

      const t3 = (await s.send('FETCH http://127.0.0.1:8080/health', [], 'queue')).turnId;
      await until(() => done(t3) !== undefined);
      expect(textOf(ev, t3)).toContain('fetch outcome: deny');

      const t4 = (await s.send('EXEC ls out', [], 'queue')).turnId;
      await until(() => done(t4) !== undefined);
      expect(textOf(ev, t4)).toContain('exec outcome: allow');

      const t5 = (await s.send('ENV_DUMP', [], 'queue')).turnId;
      await until(() => done(t5) !== undefined);
      expect(textOf(ev, t5)).toBe('env keys: AGY_CLI_FORCE_FILE_TOKEN_STORAGE');
      expect(existsSync(path.join(s.dir, 'mcp-servers.json'))).toBe(true);
    } finally {
      await sessions.close();
      await tasks.close();
    }
  }, 45_000);
});
