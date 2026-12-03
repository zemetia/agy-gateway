import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { parseModels } from '../src/accounts.js';
import { setupAccounts, tempDir } from './helpers.js';

describe('agy models', () => {
  let dir: string;
  let cleanup: () => void;
  beforeEach(() => ({ dir, cleanup } = tempDir()));
  afterEach(() => cleanup());

  it('parses `agy models` output', () => {
    const out = 'Fetching available models...\ngemini-4-hydrogen-high\tGemini 4 Hydrogen (High)\r\ngemini-4-hydrogen-low\tGemini 4 Hydrogen (Low)\nnoise line\n';
    expect(parseModels(out)).toEqual([
      { id: 'gemini-4-hydrogen-high', label: 'Gemini 4 Hydrogen (High)' },
      { id: 'gemini-4-hydrogen-low', label: 'Gemini 4 Hydrogen (Low)' },
    ]);
  });

  it('lists models with a usable account and caches them', async () => {
    const { registry, execCalls } = await setupAccounts(path.join(dir, 'accounts'), { main: { loggedIn: true } });
    const before = execCalls.length;
    expect(await registry.models()).toEqual([{ id: 'gemini-3.8-flash-low', label: 'Gemini 3.8 Flash (Low)' }]);
    await registry.models();
    expect(execCalls.length - before).toBe(1);
  });

  it('is empty when no account is signed in', async () => {
    const { registry } = await setupAccounts(path.join(dir, 'accounts'), { main: { loggedIn: false } });
    expect(await registry.models()).toEqual([]);
  });
});
