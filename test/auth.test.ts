import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { RateLimiter, TokenAuth } from '../src/auth.js';
import { loadConfig, parseTokens } from '../src/config.js';
import { TOKEN_A, TOKEN_B, tempDir } from './helpers.js';

describe('TokenAuth', () => {
  const auth = new TokenAuth([TOKEN_A, TOKEN_B]);

  it('accepts configured tokens and gives each a distinct, non-secret owner id', () => {
    const a = auth.verify(`Bearer ${TOKEN_A}`);
    const b = auth.verify(`bearer ${TOKEN_B}`);
    expect(a).toMatch(/^[0-9a-f]{16}$/);
    expect(b).toMatch(/^[0-9a-f]{16}$/);
    expect(a).not.toBe(b);
    expect(a).not.toContain(TOKEN_A.slice(0, 8));
  });

  it('rejects missing, malformed and wrong tokens', () => {
    expect(auth.verify(undefined)).toBeNull();
    expect(auth.verify('')).toBeNull();
    expect(auth.verify(TOKEN_A)).toBeNull();
    expect(auth.verify(`Basic ${TOKEN_A}`)).toBeNull();
    expect(auth.verify(`Bearer ${TOKEN_A}x`)).toBeNull();
    expect(auth.verify(`Bearer ${TOKEN_A.slice(1)}`)).toBeNull();
    expect(auth.verify('Bearer ')).toBeNull();
  });
});

describe('RateLimiter', () => {
  it('allows `limit` hits per window, then returns retry-after seconds', () => {
    let now = 0;
    const rl = new RateLimiter(2, 60_000, () => now);
    expect(rl.hit('k')).toBe(0);
    expect(rl.hit('k')).toBe(0);
    expect(rl.hit('k')).toBe(60);
    expect(rl.hit('other')).toBe(0);
    now = 30_000;
    expect(rl.hit('k')).toBe(30);
    now = 60_000;
    expect(rl.hit('k')).toBe(0);
  });
});

describe('config', () => {
  let cleanup = () => {};
  afterEach(() => cleanup());

  it('parses comma/newline separated tokens and dedupes', () => {
    expect(parseTokens(` ${TOKEN_A}, ${TOKEN_B}\n${TOKEN_A}\n`)).toEqual([TOKEN_A, TOKEN_B]);
  });

  it('reads tokens from AGY_GATEWAY_TOKENS_FILE (Docker secret)', () => {
    const t = tempDir();
    cleanup = t.cleanup;
    const file = path.join(t.dir, 'tokens');
    writeFileSync(file, `${TOKEN_B}\n`);
    const cfg = loadConfig({ AGY_GATEWAY_TOKENS: TOKEN_A, AGY_GATEWAY_TOKENS_FILE: file });
    expect(cfg.tokens).toEqual([TOKEN_B]);
  });

  it('refuses to start without tokens or with short tokens', () => {
    expect(() => loadConfig({})).toThrow(/AGY_GATEWAY_TOKENS/);
    expect(() => loadConfig({ AGY_GATEWAY_TOKENS: 'short' })).toThrow(/shorter than 32/);
  });

  it('applies defaults for empty values and parses tiers', () => {
    const cfg = loadConfig({ AGY_GATEWAY_TOKENS: TOKEN_A, PORT: '', AGY_TIER_MODELS: 'flash=gemini-3.8-flash-medium, pro=gemini-4-hydrogen-high' });
    expect(cfg.port).toBe(8080);
    expect(cfg.tierModels).toEqual({ flash: 'gemini-3.8-flash-medium', pro: 'gemini-4-hydrogen-high' });
    expect(cfg.skipPermissions).toBe(false);
  });
});
