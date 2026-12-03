import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { baseChildEnv, secretValues } from '../src/accounts.js';
import { createRedactor } from '../src/config.js';
import { setupAccounts, tempDir, testConfig, TOKEN_A } from './helpers.js';

describe('account token files and child env', () => {
  let dir: string;
  let cleanup: () => void;
  beforeEach(() => ({ dir, cleanup } = tempDir()));
  afterEach(() => cleanup());

  it('extracts values from JSON and key=value credential files', () => {
    expect(secretValues('{"access_token":"opaque-access-123456","expiry":1234567890,"nested":{"refresh":"opaque-refresh-654321"},"ok":true}').sort()).toEqual([
      'opaque-access-123456',
      'opaque-refresh-654321',
    ]);
    expect(secretValues('TOKEN="opaque-env-value-9999"\nshort=x\n')).toEqual(['opaque-env-value-9999']);
  });

  it('the redactor learns token file contents of every account, and forgets nothing still in flight', async () => {
    const cfg = testConfig(path.join(dir, 'ws'), { ACCOUNTS_DIR: path.join(dir, 'accounts') });
    const { registry } = await setupAccounts(cfg.accountsDir, { main: { loggedIn: true } });
    const store = path.join(cfg.accountsDir, 'main', '.gemini', 'antigravity-cli');
    mkdirSync(store, { recursive: true });
    writeFileSync(path.join(store, 'credentials.json'), JSON.stringify({ token: 'opaque-file-token-abcdef' }));
    // Conversations are not credential files and are not read.
    mkdirSync(path.join(store, 'conversations'), { recursive: true });
    writeFileSync(path.join(store, 'conversations', 'token-chat.json'), JSON.stringify({ text: 'ordinary words of a chat' }));
    const r = createRedactor(cfg, {});
    await registry.syncSecrets(r);
    expect(r.redact('x opaque-file-token-abcdef y')).toBe('x [REDACTED] y');
    expect(r.redact('x SECRET-REFRESH-TOKEN y')).toBe('x [REDACTED] y');
    expect(r.redact('ordinary words of a chat')).toBe('ordinary words of a chat');
    // Rotated: the new value is learned; the old one stays masked.
    writeFileSync(path.join(store, 'credentials.json'), JSON.stringify({ token: 'opaque-file-token-NEW999' }));
    await registry.syncSecrets(r);
    expect(r.redact('opaque-file-token-NEW999 opaque-file-token-abcdef')).toBe('[REDACTED] [REDACTED]');
  });

  it('gateway tokens and secret-looking env values are masked by exact value, also encoded', () => {
    const cfg = testConfig(path.join(dir, 'ws'));
    const r = createRedactor(cfg, { SMTP_PASSWORD: 'p@ss-word-value-1', AGY_GATEWAY_TOKENS: TOKEN_A, PORT: '8080' });
    expect(r.redact(`a ${TOKEN_A} b`)).toBe('a [REDACTED] b');
    const b64 = Buffer.from(TOKEN_A).toString('base64');
    expect(r.redact(`a ${b64} b`)).toMatch(/^a \[REDACTED\]=* b$/);
    expect(r.redact('pw p@ss-word-value-1 and p%40ss-word-value-1')).toBe('pw [REDACTED] and [REDACTED]');
    expect(r.redact('port 8080')).toBe('port 8080');
  });

  it('agy child processes never get the gateway tokens or other secret env', () => {
    const saved = { ...process.env };
    try {
      Object.assign(process.env, {
        AGY_GATEWAY_TOKENS: TOKEN_A,
        MY_API_KEY: 'k',
        DB_PASSWORD: 'p',
        ZEMETIA_STUDIO_MCP_KEY: 'zmc_secret_999',
        AGY_MCP_SERVERS: '[{"name":"s","url":"https://x.test","bearerToken":"abc12345"}]',
        AGY_CLI_FORCE_FILE_TOKEN_STORAGE: 'true',
        PATH_EXTRA: 'ok',
      });
      const env = baseChildEnv();
      expect(env.AGY_GATEWAY_TOKENS).toBeUndefined();
      expect(env.MY_API_KEY).toBeUndefined();
      expect(env.DB_PASSWORD).toBeUndefined();
      expect(env.ZEMETIA_STUDIO_MCP_KEY).toBeUndefined();
      expect(env.AGY_MCP_SERVERS).toBeUndefined();
      expect(env.AGY_CLI_FORCE_FILE_TOKEN_STORAGE).toBe('true');
      expect(env.PATH_EXTRA).toBe('ok');
    } finally {
      for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
    }
  });

  it('REDACT_EXTRA_PATTERNS uses a linear grammar; anything else is refused at startup', () => {
    const cfg = testConfig(path.join(dir, 'ws'), { REDACT_EXTRA_PATTERNS: 'ACME-[A-Z0-9]{8,64};corp_[a-z0-9]{12}' });
    const r = createRedactor(cfg, {});
    expect(r.redact('a ACME-ABCDEFGH12 b corp_abcdefabcdef c')).toBe('a [REDACTED] b [REDACTED] c');
    expect(() => testConfig(path.join(dir, 'ws'), { REDACT_EXTRA_PATTERNS: '(a+)+$' })).toThrow(/REDACT_EXTRA_PATTERNS/);
  });
});
