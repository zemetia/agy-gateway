import { readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { mcpSecrets, parseAppRule, parseMcpServers, parseShellAllowlist, type CapabilityConfig } from './capabilities.js';
import { compileExtraPattern, defaultHosts, Redactor, secretsFromEnv, workspaceRoots } from './redact.js';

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
  /** Persistent file store (the agy-files volume). Default: <WORKSPACE_DIR>/files (dev). */
  FILES_DIR: z.string().optional(),
  FILES_RETENTION_DAYS: int(30, 0),
  FILES_MAX_BYTES_PER_APP: int(5 * 1024 * 1024 * 1024, 0),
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

  MAX_SESSIONS: int(8, 1),
  MAX_SESSIONS_PER_ACCOUNT: int(4, 1),
  MAX_SESSIONS_PER_TOKEN: int(4, 1),
  SESSION_IDLE_SEC: int(900, 10),
  SESSION_DISCONNECT_GRACE_SEC: int(300, 1),
  SESSION_MAX_QUEUE: int(10, 1),
  SESSION_STOP_GRACE_SEC: int(10, 1),
  SESSION_MODE: z.enum(['default', 'accept-edits', 'auto', 'plan']).default('default'),
  TASK_ENGINE: z.enum(['acp', 'print']).default('acp'),
  TASK_MODE: z.enum(['default', 'accept-edits', 'auto', 'plan']).default('default'),
  EVENT_BUFFER_MAX: int(2000, 10),
  EVENT_BUFFER_BYTES: int(2 * 1024 * 1024, 1024),

  WS_ALLOWED_ORIGINS: z.string().default(''),
  WS_MAX_MESSAGE_BYTES: int(256 * 1024, 1024),
  WS_HEARTBEAT_SEC: int(30, 1),
  STREAM_MAX_BUFFERED_BYTES: int(4 * 1024 * 1024, 1024),

  REDACT_EXTRA_PATTERNS: z.string().default(''),
  REDACT_HOSTS: z.string().default(''),
  ARTIFACT_MAX_BYTES: int(100 * 1024 * 1024, 1),
  ARTIFACT_MAX_TEXT_BYTES: int(20 * 1024 * 1024, 1),
  AGY_LOGIN_TIMEOUT_SEC: int(600, 30),

  // --- Capabilities & MCP (default ON for zemetiash, OFF for others) ---
  AGY_TOOL_FILES_APPS: z.string().default('zemetiash'),
  AGY_TOOL_MCP_APPS: z.string().default('zemetiash'),
  AGY_TOOL_MCP_MANAGE_APPS: z.string().optional(),
  AGY_TOOL_WEB_APPS: z.string().default('zemetiash'),
  AGY_TOOL_SHELL_APPS: z.string().default('zemetiash'),
  AGY_MCP_SELF_ALLOW_STDIO: bool.default(false),
  AGY_MCP_CALL_TIMEOUT_SEC: int(30, 1),
  AGY_SHELL_ALLOWLIST: z.string().default(''),
  AGY_SHELL_TIMEOUT_SEC: int(30, 1),
  AGY_WEB_TIMEOUT_SEC: int(20, 1),
  AGY_WEB_MAX_BYTES: int(2 * 1024 * 1024, 1024),
  AGY_WEB_BLOCK_HOSTS: z.string().default(''),
});

export type Config = {
  host: string;
  port: number;
  logLevel: z.infer<typeof EnvSchema>['LOG_LEVEL'];
  tokens: string[];
  /** App name per token (same order as tokens; null = plain token, gets token-<id>). */
  tokenNames: (string | null)[];
  /** Optional admin bearer tokens (AGY_ADMIN_TOKENS) for /v1/admin/*. */
  adminTokens: string[];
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
  filesDir: string;
  filesRetentionDays: number;
  filesMaxBytesPerApp: number;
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
  maxSessions: number;
  maxSessionsPerAccount: number;
  maxSessionsPerToken: number;
  sessionIdleMs: number;
  disconnectGraceMs: number;
  maxSessionQueue: number;
  stopGraceMs: number;
  sessionMode: string;
  taskEngine: 'acp' | 'print';
  taskMode: string;
  eventBufferMax: number;
  eventBufferBytes: number;
  wsAllowedOrigins: string[];
  wsMaxMessageBytes: number;
  wsHeartbeatMs: number;
  streamMaxBufferedBytes: number;
  redactExtraPatterns: string[];
  redactHosts: string[];
  artifactMaxBytes: number;
  artifactMaxTextBytes: number;
  loginTimeoutMs: number;
  capabilities: CapabilityConfig;
};

const list = (v: string) =>
  v
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

/** The one redactor of a gateway process: built from the config and the process environment. */
export function createRedactor(cfg: Config, env: NodeJS.ProcessEnv = process.env): Redactor {
  const real = (d: string) => {
    try {
      return realpathSync(d);
    } catch {
      return undefined;
    }
  };
  return new Redactor({
    workspaceDirs: [...new Set([...workspaceRoots(cfg.filesDir, real(cfg.filesDir)), ...workspaceRoots(cfg.workspaceDir, real(cfg.workspaceDir))])],
    secrets: [...secretsFromEnv([...cfg.tokens, ...cfg.adminTokens], env), ...mcpSecrets(cfg.capabilities.mcpServers)],
    hosts: defaultHosts(cfg.redactHosts),
    extraPatterns: cfg.redactExtraPatterns,
  });
}

/** Reads VAR, or the file named by VAR_FILE (Docker secrets). VAR_FILE wins if both are set. */
export function readSecretEnv(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const file = env[`${name}_FILE`];
  if (file) return readFileSync(file, 'utf8');
  return env[name];
}

/** `name:token` entries name the calling app (a-z, 0-9, hyphen; 1-40 chars); plain tokens work too. */
export function parseTokenEntries(raw: string | undefined): { token: string; name: string | null }[] {
  const seen = new Set<string>();
  const out: { token: string; name: string | null }[] = [];
  for (const item of parseTokensRaw(raw)) {
    const m = /^([a-z0-9][a-z0-9-]{0,39}):(\S+)$/.exec(item);
    const token = m ? m[2]! : item;
    if (seen.has(token)) continue;
    seen.add(token);
    out.push({ token, name: m ? m[1]! : null });
  }
  return out;
}

export function parseTokens(raw: string | undefined): string[] {
  return parseTokenEntries(raw).map((x) => x.token);
}

function parseTokensRaw(raw: string | undefined): string[] {
  return [...new Set(list((raw ?? '').replace(/[\r\n]+/g, ',')))];
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  // Drop empty strings so defaults apply to "VAR=" lines in .env.
  const clean = Object.fromEntries(Object.entries(env).filter(([, v]) => v !== undefined && v !== ''));
  const e = EnvSchema.parse(clean);

  const entries = parseTokenEntries(readSecretEnv(env, 'AGY_GATEWAY_TOKENS'));
  const tokens = entries.map((x) => x.token);
  if (tokens.length === 0) {
    throw new Error('AGY_GATEWAY_TOKENS (or AGY_GATEWAY_TOKENS_FILE) must contain at least one token');
  }
  const weak = tokens.filter((t) => t.length < 32);
  if (weak.length > 0) {
    throw new Error(`${weak.length} token(s) in AGY_GATEWAY_TOKENS are shorter than 32 characters`);
  }

  const adminTokens = parseTokens(readSecretEnv(env, 'AGY_ADMIN_TOKENS'));
  const weakAdmin = adminTokens.filter((t) => t.length < 32);
  if (weakAdmin.length > 0) {
    throw new Error(`${weakAdmin.length} token(s) in AGY_ADMIN_TOKENS are shorter than 32 characters`);
  }

  const tierModels: Record<string, string> = {};
  for (const pair of list(e.AGY_TIER_MODELS)) {
    const [tier, model] = pair.split('=').map((s) => s.trim());
    if (tier && model) tierModels[tier] = model;
  }

  for (const p of e.REDACT_EXTRA_PATTERNS.split(';').map((x) => x.trim()).filter(Boolean)) compileExtraPattern(p);

  if (e.ACCOUNT_SELECTION === 'default' && !e.DEFAULT_ACCOUNT) {
    throw new Error('ACCOUNT_SELECTION=default requires DEFAULT_ACCOUNT');
  }

  const mcpServersJson = readSecretEnv(env, 'AGY_MCP_SERVERS');
  const capabilities: CapabilityConfig = {
    filesApps: parseAppRule(e.AGY_TOOL_FILES_APPS, 'zemetiash'),
    mcpApps: parseAppRule(e.AGY_TOOL_MCP_APPS, 'zemetiash'),
    mcpManageApps: parseAppRule(e.AGY_TOOL_MCP_MANAGE_APPS, e.AGY_TOOL_MCP_APPS),
    webApps: parseAppRule(e.AGY_TOOL_WEB_APPS, 'zemetiash'),
    shellApps: parseAppRule(e.AGY_TOOL_SHELL_APPS, 'zemetiash'),
    shellAllowlist: parseShellAllowlist(e.AGY_SHELL_ALLOWLIST),
    shellTimeoutMs: e.AGY_SHELL_TIMEOUT_SEC * 1000,
    webTimeoutMs: e.AGY_WEB_TIMEOUT_SEC * 1000,
    webMaxBytes: e.AGY_WEB_MAX_BYTES,
    webBlockHosts: [...list(e.REDACT_HOSTS), ...list(e.AGY_WEB_BLOCK_HOSTS)],
    mcpSelfAllowStdio: e.AGY_MCP_SELF_ALLOW_STDIO,
    mcpCallTimeoutMs: e.AGY_MCP_CALL_TIMEOUT_SEC * 1000,
    mcpServers: parseMcpServers(mcpServersJson, env),
  };

  return {
    host: e.HOST,
    port: e.PORT,
    logLevel: e.LOG_LEVEL,
    tokens,
    tokenNames: entries.map((x) => x.name),
    adminTokens,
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
    filesDir: e.FILES_DIR ?? path.join(e.WORKSPACE_DIR, 'files'),
    filesRetentionDays: e.FILES_RETENTION_DAYS,
    filesMaxBytesPerApp: e.FILES_MAX_BYTES_PER_APP,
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
    maxSessions: e.MAX_SESSIONS,
    maxSessionsPerAccount: e.MAX_SESSIONS_PER_ACCOUNT,
    maxSessionsPerToken: e.MAX_SESSIONS_PER_TOKEN,
    sessionIdleMs: e.SESSION_IDLE_SEC * 1000,
    disconnectGraceMs: e.SESSION_DISCONNECT_GRACE_SEC * 1000,
    maxSessionQueue: e.SESSION_MAX_QUEUE,
    stopGraceMs: e.SESSION_STOP_GRACE_SEC * 1000,
    sessionMode: e.SESSION_MODE,
    taskEngine: e.TASK_ENGINE,
    taskMode: e.TASK_MODE,
    eventBufferMax: e.EVENT_BUFFER_MAX,
    eventBufferBytes: e.EVENT_BUFFER_BYTES,
    wsAllowedOrigins: list(e.WS_ALLOWED_ORIGINS).map((o) => o.toLowerCase()),
    wsMaxMessageBytes: e.WS_MAX_MESSAGE_BYTES,
    wsHeartbeatMs: e.WS_HEARTBEAT_SEC * 1000,
    streamMaxBufferedBytes: e.STREAM_MAX_BUFFERED_BYTES,
    // ";" separates patterns: they may contain commas ({8,64}).
    redactExtraPatterns: e.REDACT_EXTRA_PATTERNS.split(';').map((p) => p.trim()).filter(Boolean),
    redactHosts: list(e.REDACT_HOSTS),
    artifactMaxBytes: e.ARTIFACT_MAX_BYTES,
    artifactMaxTextBytes: e.ARTIFACT_MAX_TEXT_BYTES,
    loginTimeoutMs: e.AGY_LOGIN_TIMEOUT_SEC * 1000,
    capabilities,
  };
}
