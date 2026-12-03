import { existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { GatewayMcpServer } from '../src/gw-mcp.js';
import { Redactor } from '../src/redact.js';
import { tempDir } from './helpers.js';

describe('GatewayMcpServer', () => {
  let dir: string;
  let cleanup: () => void;
  let root: string;
  let outside: string;
  let lib: string;
  const servers: http.Server[] = [];

  beforeEach(() => {
    ({ dir, cleanup } = tempDir());
    root = path.join(dir, 'run');
    outside = path.join(dir, 'outside');
    lib = path.join(dir, 'library');
    mkdirSync(path.join(root, 'in'), { recursive: true });
    mkdirSync(path.join(root, 'out'), { recursive: true });
    mkdirSync(outside, { recursive: true });
    mkdirSync(lib, { recursive: true });
    writeFileSync(path.join(root, 'in', 'input.txt'), 'hello in');
    writeFileSync(path.join(root, 'out', 'draft.txt'), 'hello out');
    writeFileSync(path.join(lib, 'ref.csv'), 'k,v\na,1\n');
    writeFileSync(path.join(outside, 'secret.txt'), 'secret');
    symlinkSync(lib, path.join(root, 'library'), 'junction');
  });

  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => new Promise<void>((r) => s.close(() => r()))));
    cleanup();
  });

  it('exposes only tools matching enabled capabilities', () => {
    const none = new GatewayMcpServer({ root, capabilities: { files: false, web: false } });
    expect(none.enabled).toBe(false);
    expect(none.listTools()).toEqual([]);

    const filesOnly = new GatewayMcpServer({ root, capabilities: { files: true, web: false } });
    expect(filesOnly.listTools().map((t) => t.name)).toEqual(['file_list', 'file_mkdir', 'file_delete', 'file_move', 'file_copy']);

    const both = new GatewayMcpServer({ root, capabilities: { files: true, web: true } });
    expect(both.listTools().map((t) => t.name)).toContain('web_fetch');
  });

  it('allows file_list, file_mkdir, file_copy, file_move, file_delete inside in/ and out/ only', async () => {
    let mutated = 0;
    const mcp = new GatewayMcpServer({ root, capabilities: { files: true, web: false }, onMutate: () => mutated++ });

    expect((await mcp.callTool('file_mkdir', { path: 'out/sub/nested' })).isError).toBeUndefined();
    expect(existsSync(path.join(root, 'out', 'sub', 'nested'))).toBe(true);

    expect((await mcp.callTool('file_copy', { from: 'library/ref.csv', to: 'out/sub/ref.csv' })).isError).toBeUndefined();
    expect(readFileSync(path.join(root, 'out', 'sub', 'ref.csv'), 'utf8')).toBe('k,v\na,1\n');

    expect((await mcp.callTool('file_move', { from: 'out/draft.txt', to: 'out/sub/renamed.txt' })).isError).toBeUndefined();
    expect(existsSync(path.join(root, 'out', 'draft.txt'))).toBe(false);
    expect(readFileSync(path.join(root, 'out', 'sub', 'renamed.txt'), 'utf8')).toBe('hello out');

    const listing = await mcp.callTool('file_list', { path: 'out/sub' });
    expect(JSON.parse(listing.text).entries.map((e: { name: string }) => e.name)).toEqual(['nested', 'ref.csv', 'renamed.txt']);

    expect((await mcp.callTool('file_delete', { path: 'out/sub/renamed.txt' })).isError).toBeUndefined();
    expect(existsSync(path.join(root, 'out', 'sub', 'renamed.txt'))).toBe(false);
    expect(mutated).toBe(4);
  });

  it('denies file mutations on library/, in/out roots, outside paths, traversal, and symlinks', async () => {
    symlinkSync(outside, path.join(root, 'out', 'escape-link'), 'junction');
    const mcp = new GatewayMcpServer({ root, capabilities: { files: true, web: false } });

    const deniedCalls: [string, Record<string, unknown>][] = [
      ['file_delete', { path: 'out' }],
      ['file_delete', { path: 'in' }],
      ['file_delete', { path: 'library/ref.csv' }],
      ['file_delete', { path: '../outside/secret.txt' }],
      ['file_delete', { path: 'out/../../outside/secret.txt' }],
      ['file_delete', { path: 'out/escape-link/secret.txt' }],
      ['file_delete', { path: 'out/escape-link' }],
      ['file_move', { from: 'out/draft.txt', to: 'library/draft.txt' }],
      ['file_move', { from: 'library/ref.csv', to: 'out/ref.csv' }],
      ['file_move', { from: 'out/draft.txt', to: '../outside/draft.txt' }],
      ['file_mkdir', { path: 'library/newdir' }],
      ['file_mkdir', { path: '../outside/newdir' }],
      ['file_copy', { from: '../outside/secret.txt', to: 'out/stolen.txt' }],
      ['file_copy', { from: 'out/draft.txt', to: 'library/draft.txt' }],
      ['file_list', { path: '../outside' }],
    ];
    for (const [name, args] of deniedCalls) {
      const r = await mcp.callTool(name, args);
      expect(r.isError, `${name} ${JSON.stringify(args)}`).toBe(true);
    }
    expect(existsSync(path.join(outside, 'secret.txt'))).toBe(true);
    expect(existsSync(path.join(lib, 'ref.csv'))).toBe(true);
  });

  it('serves authenticated MCP JSON-RPC over HTTP and redacts web_fetch output while blocking SSRF targets', async () => {
    const redactor = new Redactor({ secrets: ['super-secret-token-9999'] });
    const mcp = new GatewayMcpServer({ root, capabilities: { files: true, web: true }, redactor });
    await mcp.start();
    try {
      const cfg = mcp.acpConfig();
      const authHeader = cfg.headers[0]!.value;

      // Unauthorized request fails with 401
      const unauth = await fetch(cfg.url, { method: 'POST', body: '{}' });
      expect(unauth.status).toBe(401);

      // server/discover + tools/list work
      const disc = await fetch(cfg.url, {
        method: 'POST',
        headers: { Authorization: authHeader, 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'server/discover', params: {} }),
      });
      expect(disc.status).toBe(200);
      expect((await disc.json()).result.serverInfo.name).toBe('agygw');

      const listRes = await fetch(cfg.url, {
        method: 'POST',
        headers: { Authorization: authHeader, 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
      });
      expect((await listRes.json()).result.tools.map((t: { name: string }) => t.name)).toContain('web_fetch');

      // SSRF targets are blocked when calling web_fetch
      for (const bad of ['http://127.0.0.1:8080/health', 'http://localhost:8080/', 'http://169.254.169.254/latest/meta-data/', 'http://agy-gateway:8080/']) {
        const callRes = await fetch(cfg.url, {
          method: 'POST',
          headers: { Authorization: authHeader, 'Content-Type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'web_fetch', arguments: { url: bad } } }),
        });
        const j = await callRes.json();
        expect(j.result.isError, bad).toBe(true);
      }
    } finally {
      await mcp.close();
    }
  });

  it('redacts secrets returned in web_fetch responses', async () => {
    const srv = http.createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('token=super-secret-token-9999 email=alice@example.com');
    });
    servers.push(srv);
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    const port = (srv.address() as { port: number }).port;

    const redactor = new Redactor({ secrets: ['super-secret-token-9999'] });
    const mcp = new GatewayMcpServer({ root, capabilities: { files: false, web: true }, redactor, blockInternal: false });
    const out = await mcp.callTool('web_fetch', { url: `http://127.0.0.1:${port}/` });
    expect(out.isError).toBeUndefined();
    expect(out.text).not.toContain('super-secret-token-9999');
    expect(out.text).not.toContain('alice@example.com');
    expect(out.text).toContain('[REDACTED]');
    expect(out.text).toContain('[email]');
  });
});
