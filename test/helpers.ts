import { mkdtempSync, rmSync } from 'node:fs';
import { writeFile, mkdir } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { loadConfig, type Config } from '../src/config.js';
import type { RunRequest, RunResult, Runner } from '../src/runner.js';

export const TOKEN_A = 'a'.repeat(40);
export const TOKEN_B = 'b'.repeat(40);

export const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(32, 1)]);
export const PDF = Buffer.from('%PDF-1.4\n%fake\n');

export function tempDir(): { dir: string; cleanup: () => void } {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'agy-gw-test-'));
  return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

export function testConfig(workspaceDir: string, env: Record<string, string> = {}): Config {
  return loadConfig({
    AGY_GATEWAY_TOKENS: `${TOKEN_A},${TOKEN_B}`,
    WORKSPACE_DIR: workspaceDir,
    LOG_LEVEL: 'silent',
    ...env,
  });
}

export const ok = (response: string): RunResult => ({
  exitCode: 0,
  signal: null,
  stdout: JSON.stringify({ conversation_id: 'c1', status: 'SUCCESS', response, duration_seconds: 1, num_turns: 1, usage: { total_tokens: 10 } }),
  stderr: '',
  timedOut: false,
  cancelled: false,
});

/** A mock agy: records calls, optionally writes output files, and honours timeout/abort. */
export function fakeRunner(opts: {
  outputs?: Record<string, string | Buffer>;
  delayMs?: number;
  result?: (req: RunRequest) => RunResult;
} = {}): Runner & { calls: RunRequest[] } {
  const calls: RunRequest[] = [];
  const runner = (async (req: RunRequest) => {
    calls.push(req);
    const delay = opts.delayMs ?? 0;
    const outcome = await new Promise<'done' | 'timeout' | 'abort'>((resolve) => {
      const t = setTimeout(() => resolve('done'), delay);
      const t2 = setTimeout(() => resolve('timeout'), req.timeoutMs);
      req.signal.addEventListener('abort', () => {
        clearTimeout(t);
        clearTimeout(t2);
        resolve('abort');
      });
      if (delay < req.timeoutMs) clearTimeout(t2);
      else clearTimeout(t);
    });
    if (outcome !== 'done') {
      return { exitCode: null, signal: 'SIGTERM', stdout: '', stderr: '', timedOut: outcome === 'timeout', cancelled: outcome === 'abort' };
    }
    for (const [name, content] of Object.entries(opts.outputs ?? {})) {
      const p = path.join(req.cwd, 'out', name);
      await mkdir(path.dirname(p), { recursive: true });
      await writeFile(p, content);
    }
    return opts.result ? opts.result(req) : ok('done');
  }) as Runner & { calls: RunRequest[] };
  runner.calls = calls;
  return runner;
}

/** Builds a multipart/form-data body for app.inject(). */
export function multipartBody(
  fields: Record<string, string>,
  files: { field?: string; name: string; type?: string; data: Buffer }[] = [],
): { payload: Buffer; headers: Record<string, string> } {
  const boundary = '----agygwtest' + Math.random().toString(16).slice(2);
  const chunks: Buffer[] = [];
  for (const [k, v] of Object.entries(fields)) {
    chunks.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`));
  }
  for (const f of files) {
    chunks.push(
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="${f.field ?? 'files'}"; filename="${f.name}"\r\nContent-Type: ${f.type ?? 'application/octet-stream'}\r\n\r\n`,
      ),
      f.data,
      Buffer.from('\r\n'),
    );
  }
  chunks.push(Buffer.from(`--${boundary}--\r\n`));
  return { payload: Buffer.concat(chunks), headers: { 'content-type': `multipart/form-data; boundary=${boundary}` } };
}

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function until(cond: () => boolean | Promise<boolean>, timeoutMs = 5000): Promise<void> {
  const start = Date.now();
  while (!(await cond())) {
    if (Date.now() - start > timeoutMs) throw new Error('condition not met in time');
    await sleep(20);
  }
}

/** Creates account dirs and a registry whose `agy models` probe answers per account. */
export async function setupAccounts(
  accountsDir: string,
  spec: Record<string, { email?: string; loggedIn: boolean }>,
): Promise<{ registry: import('../src/accounts.js').AccountRegistry; setLoggedIn: (id: string, v: boolean) => void; execCalls: string[][] }> {
  const { AccountRegistry } = await import('../src/accounts.js');
  const state = new Map(Object.entries(spec).map(([id, s]) => [id, s.loggedIn]));
  const execCalls: string[][] = [];
  for (const [id, s] of Object.entries(spec)) {
    await mkdir(path.join(accountsDir, id, '.gemini', 'antigravity-cli'), { recursive: true });
    // A fake token file: must never show up in any API response.
    await writeFile(path.join(accountsDir, id, '.gemini', 'antigravity-cli', 'oauth_tokens.json'), '{"refresh_token":"SECRET-REFRESH-TOKEN"}');
    if (s.email) await writeFile(path.join(accountsDir, id, 'account.json'), JSON.stringify({ email: s.email }));
  }
  const registry = new AccountRegistry({
    accountsDir,
    trustedDir: '/workspace/tasks',
    forceFileTokenStorage: true,
    refreshIntervalMs: 60_000,
    exec: async (args, env) => {
      execCalls.push(args);
      if (args[0] === '--version') return { code: 0, stdout: '1.5.20\n' };
      const id = path.basename(env.HOME ?? '');
      return state.get(id)
        ? { code: 0, stdout: 'Fetching available models...\ngemini-3.8-flash-low\tGemini 3.8 Flash (Low)\n' }
        : { code: 1, stdout: 'Fetching available models...\n' };
    },
  });
  await registry.refresh();
  return { registry, setLoggedIn: (id, v) => state.set(id, v), execCalls };
}

export const FAKE_ACP = path.join(__dirname, 'fake-acp.mjs');

export const textOf = (events: { type: string; turnId: string | null; data: object }[], turnId?: string) =>
  events
    .filter((e) => e.type === 'text.delta' && (!turnId || e.turnId === turnId))
    .map((e) => (e.data as { text: string }).text)
    .join('');
