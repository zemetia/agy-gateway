import { readFileSync } from 'node:fs';
import { z } from 'zod';

const bool = z
  .string()
  .transform((v) => ['1', 'true', 'yes', 'on'].includes(v.trim().toLowerCase()));

const int = (def: number, min = 0) => z.coerce.number().int().min(min).default(def);

const EnvSchema = z.object({
  HOST: z.string().default('0.0.0.0'),
  PORT: int(8080, 1),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),

  AGY_BIN: z.string().default('agy'),
  AGY_DEFAULT_MODEL: z.string().default(''),
  AGY_ALLOWED_MODELS: z.string().default(''),
  AGY_TIER_MODELS: z.string().default(''),
  AGY_SKIP_PERMISSIONS: bool.default(false),
  AGY_HEALTH_CHECK: bool.default(true),
  AGY_HEALTH_CHECK_INTERVAL_SEC: int(300, 10),
  AGY_FORCE_FILE_TOKEN_STORAGE: bool.default(true),

  ACCOUNTS_DIR: z.string().default('/data/accounts'),
  DEFAULT_ACCOUNT: z.string().default(''),
  ACCOUNT_SELECTION: z.enum(['default', 'round-robin']).default('round-robin'),
  MAX_CONCURRENCY_PER_ACCOUNT: int(1, 1),

  WORKSPACE_DIR: z.string().default('/workspace'),
  MAX_CONCURRENCY: int(2, 1),
  MAX_QUEUE: int(50, 0),
  DEFAULT_TIMEOUT_SEC: int(300, 5),
  MAX_TIMEOUT_SEC: int(1800, 5),
  KILL_GRACE_SEC: int(5, 0),
  MAX_PROMPT_CHARS: int(50_000, 1),

  MAX_FILE_BYTES: int(10 * 1024 * 1024, 1),
  MAX_REQUEST_BYTES: int(25 * 1024 * 1024, 1),
  MAX_FILES: int(10, 0),
  INLINE_ARTIFACT_MAX_BYTES: int(5 * 1024 * 1024, 0),

  TASK_TTL_SEC: int(24 * 3600, 60),
  CLEANUP_INTERVAL_SEC: int(600, 10),

  RATE_LIMIT_PER_MIN: int(60, 1),
});

export type Config = {
  host: string;
  port: number;
  logLevel: z.infer<typeof EnvSchema>['LOG_LEVEL'];
  tokens: string[];
  agyBin: string;
  defaultModel: string | undefined;
  allowedModels: string[];
  tierModels: Record<string, string>;
  skipPermissions: boolean;
  healthCheck: boolean;
  healthCheckIntervalMs: number;
  forceFileTokenStorage: boolean;
  accountsDir: string;
  defaultAccount: string | undefined;
  accountSelection: 'default' | 'round-robin';
  maxConcurrencyPerAccount: number;
  workspaceDir: string;
  maxConcurrency: number;
  maxQueue: number;
  defaultTimeoutSec: number;
  maxTimeoutSec: number;
  killGraceMs: number;
  maxPromptChars: number;
  maxFileBytes: number;
  maxRequestBytes: number;
  maxFiles: number;
  inlineArtifactMaxBytes: number;
  taskTtlMs: number;
  cleanupIntervalMs: number;
  rateLimitPerMin: number;
};

const list = (v: string) =>
  v
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

/** Reads VAR, or the file named by VAR_FILE (Docker secrets). VAR_FILE wins if both are set. */
export function readSecretEnv(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const file = env[`${name}_FILE`];
  if (file) return readFileSync(file, 'utf8');
  return env[name];
}

export function parseTokens(raw: string | undefined): string[] {
  return [...new Set(list((raw ?? '').replace(/[\r\n]+/g, ',')))];
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  // Drop empty strings so defaults apply to "VAR=" lines in .env.
  const clean = Object.fromEntries(Object.entries(env).filter(([, v]) => v !== undefined && v !== ''));
  const e = EnvSchema.parse(clean);

  const tokens = parseTokens(readSecretEnv(env, 'AGY_GATEWAY_TOKENS'));
  if (tokens.length === 0) {
    throw new Error('AGY_GATEWAY_TOKENS (or AGY_GATEWAY_TOKENS_FILE) must contain at least one token');
  }
  const weak = tokens.filter((t) => t.length < 32);
  if (weak.length > 0) {
    throw new Error(`${weak.length} token(s) in AGY_GATEWAY_TOKENS are shorter than 32 characters`);
  }

  const tierModels: Record<string, string> = {};
  for (const pair of list(e.AGY_TIER_MODELS)) {
    const [tier, model] = pair.split('=').map((s) => s.trim());
    if (tier && model) tierModels[tier] = model;
  }

  if (e.ACCOUNT_SELECTION === 'default' && !e.DEFAULT_ACCOUNT) {
    throw new Error('ACCOUNT_SELECTION=default requires DEFAULT_ACCOUNT');
  }

  return {
    host: e.HOST,
    port: e.PORT,
    logLevel: e.LOG_LEVEL,
    tokens,
    agyBin: e.AGY_BIN,
    defaultModel: e.AGY_DEFAULT_MODEL || undefined,
    allowedModels: list(e.AGY_ALLOWED_MODELS),
    tierModels,
    skipPermissions: e.AGY_SKIP_PERMISSIONS,
    healthCheck: e.AGY_HEALTH_CHECK,
    healthCheckIntervalMs: e.AGY_HEALTH_CHECK_INTERVAL_SEC * 1000,
    forceFileTokenStorage: e.AGY_FORCE_FILE_TOKEN_STORAGE,
    accountsDir: e.ACCOUNTS_DIR,
    defaultAccount: e.DEFAULT_ACCOUNT || undefined,
    accountSelection: e.ACCOUNT_SELECTION,
    maxConcurrencyPerAccount: e.MAX_CONCURRENCY_PER_ACCOUNT,
    workspaceDir: e.WORKSPACE_DIR,
    maxConcurrency: e.MAX_CONCURRENCY,
    maxQueue: e.MAX_QUEUE,
    defaultTimeoutSec: Math.min(e.DEFAULT_TIMEOUT_SEC, e.MAX_TIMEOUT_SEC),
    maxTimeoutSec: e.MAX_TIMEOUT_SEC,
    killGraceMs: e.KILL_GRACE_SEC * 1000,
    maxPromptChars: e.MAX_PROMPT_CHARS,
    maxFileBytes: e.MAX_FILE_BYTES,
    maxRequestBytes: e.MAX_REQUEST_BYTES,
    maxFiles: e.MAX_FILES,
    inlineArtifactMaxBytes: e.INLINE_ARTIFACT_MAX_BYTES,
    taskTtlMs: e.TASK_TTL_SEC * 1000,
    cleanupIntervalMs: e.CLEANUP_INTERVAL_SEC * 1000,
    rateLimitPerMin: e.RATE_LIMIT_PER_MIN,
  };
}
