import { execFile } from 'node:child_process';
import { mkdir, readdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { DEFAULT_VERIFICATION_MESSAGE, findVerificationUrls, isVerificationReply, isVerificationUrl, scanAgyLogs, snapshotAgyLogs, VERIFICATION_CODE, type Verification } from './verification.js';

export const ACCOUNT_ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const ACCOUNT_META = 'account.json';
export const CREDENTIAL_FILE = 'antigravity-oauth-token';

/** agy's login: the JSON it keeps in the keyring or in CREDENTIAL_FILE. */
export type AgyCredential = { token: { access_token: string; refresh_token: string; token_type?: string; expiry?: string; expires_in?: number }; auth_method?: string; id_token_email?: string; writer_id?: string };

export type Account = {
  id: string;
  email: string | null;
  label: string | null;
  /** null = not probed yet */
  loggedIn: boolean | null;
  checkedAt: string | null;
  lastUsedAt: string | null;
  /** Google blocks this account until it is verified ("Verification Required"); kept in account.json. */
  verification: Verification | null;
};

export type AgyInfo = { installed: boolean | null; version: string | null; checkedAt: string | null };

export type Exec = (args: string[], env: NodeJS.ProcessEnv, timeoutMs: number) => Promise<{ code: number; stdout: string }>;

/** Environment variables that must never reach an agy child process. */
const SECRET_ENV = /^AGY_GATEWAY_|^AGY_ADMIN_|^AGY_MCP_|^AGY_TOOL_|^REDACT_|api[_-]?key|secret|passw|token|credential|bearer|_KEY$|_AUTH$/i;
/** Except these, which agy itself needs or which carry no secret. */
const CHILD_ENV_OK = /^AGY_CLI_FORCE_FILE_TOKEN_STORAGE$/;

export function baseChildEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) if (CHILD_ENV_OK.test(k) || !SECRET_ENV.test(k)) env[k] = v;
  return env;
}

/** Files under an account HOME that may hold credentials (agy's file token store and the like). */
const TOKEN_FILE = /token|cred|oauth|auth|secret|session|account/i;
const SKIP_DIRS = new Set(['conversations', 'brain', 'cache', 'log', 'logs', 'annotations', 'implicit', 'crashes', 'updater', 'node_modules', 'bin', 'builtin']);
const MAX_TOKEN_FILE = 256 * 1024;

/** Secret-looking values in a credential file: JSON string leaves, or plain lines. */
export function secretValues(content: string): string[] {
  const out: string[] = [];
  const add = (v: string) => {
    const t = v.trim();
    // Not secrets: flags, numbers, URLs, timestamps and e-mail addresses (the account's own e-mail
    // must stay visible in GET /v1/accounts; AI output masks e-mails by pattern anyway).
    if (t.length < 12 || /^(?:true|false|null|\d+(?:\.\d+)?)$/i.test(t) || /^https?:\/\/\S*$/.test(t)) return;
    if (/^\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?$/.test(t) || /^[^\s@]{1,64}@[^\s@]{1,255}$/.test(t)) return;
    out.push(t);
  };
  try {
    const walk = (v: unknown, depth: number): void => {
      if (depth > 20) return;
      if (typeof v === 'string') add(v);
      else if (Array.isArray(v)) v.forEach((x) => walk(x, depth + 1));
      else if (v && typeof v === 'object') Object.values(v).forEach((x) => walk(x, depth + 1));
    };
    walk(JSON.parse(content), 0);
  } catch {
    for (const line of content.split(/\r?\n/)) {
      const m = /^[^=:]{1,64}[=:]\s*(.+)$/.exec(line);
      add(m ? m[1]!.replace(/^["']|["']$/g, '') : line);
    }
  }
  return out;
}

export const defaultExec =
  (bin: string): Exec =>
  (args, env, timeoutMs) =>
    new Promise((resolve) => {
      execFile(bin, args, { timeout: timeoutMs, env, windowsHide: true, maxBuffer: 1024 * 1024 }, (err, stdout) => {
        const code = err ? (typeof (err as NodeJS.ErrnoException).code === 'number' ? Number((err as NodeJS.ErrnoException).code) : -1) : 0;
        resolve({ code, stdout: String(stdout) });
      });
    });

/** 409: Google requires this account to be verified first. Carries the link to do that. */
export class VerificationError extends Error {
  readonly statusCode = 409;
  readonly code = VERIFICATION_CODE;
  constructor(
    readonly account: string,
    readonly verification: Verification,
  ) {
    super(`account "${account}" must be verified with Google first: ${verification.message}`);
  }
}

export class AccountError extends Error {
  constructor(
    message: string,
    readonly statusCode: number,
    readonly code: string,
  ) {
    super(message);
  }
}

export type AccountRegistryOptions = {
  accountsDir: string;
  /** Directory added to each account's trustedWorkspaces so headless runs are not soft-denied. */
  trustedDir: string | string[];
  forceFileTokenStorage: boolean;
  exec: Exec;
  refreshIntervalMs: number;
  /** Re-checks Google's eligibility block for one account: 'ok', the block, or null (unknown). */
  verifyCheck?: (id: string) => Promise<'ok' | { message: string | null; url: string | null } | null>;
};

/**
 * Multiple Google accounts for agy. Each account is a directory `<accountsDir>/<id>/` that is used
 * as HOME (and XDG dirs) for every agy process of that account, so agy's ~/.gemini state and its
 * file-based token store are isolated per account. Optional metadata (email, label) lives in
 * `<id>/account.json`, written by the `add-account` helper. Login status is probed with
 * `agy models`, which exits non-zero with "Please sign in" when the account has no session.
 */
export class AccountRegistry {
  private accounts = new Map<string, Account>();
  private agy: AgyInfo = { installed: null, version: null, checkedAt: null };
  private timer: NodeJS.Timeout | undefined;
  private inflight: Promise<void> | null = null;
  private readonly fileCache = new Map<string, { mark: string; values: string[] }>();

  constructor(private readonly opts: AccountRegistryOptions) {}

  homeOf(id: string): string {
    return path.join(this.opts.accountsDir, id);
  }

  /** Env for an agy process running as account `id`. */
  envFor(id: string, base: NodeJS.ProcessEnv = baseChildEnv()): NodeJS.ProcessEnv {
    const home = this.homeOf(id);
    const env: NodeJS.ProcessEnv = {
      ...base,
      HOME: home,
      USERPROFILE: home,
      XDG_CONFIG_HOME: path.join(home, '.config'),
      XDG_CACHE_HOME: path.join(home, '.cache'),
      XDG_DATA_HOME: path.join(home, '.local', 'share'),
      XDG_STATE_HOME: path.join(home, '.local', 'state'),
    };
    if (process.platform === 'win32') {
      // Windows programs keep state under %APPDATA%/%LOCALAPPDATA%, not HOME: keep it per account too.
      env.APPDATA = path.join(home, 'AppData', 'Roaming');
      env.LOCALAPPDATA = path.join(home, 'AppData', 'Local');
    }
    if (this.opts.forceFileTokenStorage) env.AGY_CLI_FORCE_FILE_TOKEN_STORAGE = 'true';
    return env;
  }

  list(): Account[] {
    return [...this.accounts.values()].sort((a, b) => a.id.localeCompare(b.id));
  }

  get(id: string): Account | undefined {
    return this.accounts.get(id);
  }

  agyInfo(): AgyInfo {
    return this.agy;
  }

  /** Finds an account by id or (case-insensitive) email. */
  find(ref: string): Account | undefined {
    const byId = this.accounts.get(ref);
    if (byId) return byId;
    const lower = ref.toLowerCase();
    return this.list().find((a) => a.email?.toLowerCase() === lower);
  }

  /** Like find(), but throws a client-facing error when the account is unknown or signed out. */
  require(ref: string): Account {
    const acc = this.find(ref);
    if (!acc) throw new AccountError(`unknown account "${ref}"`, 404, 'unknown_account');
    if (acc.loggedIn === false) throw new AccountError(`account "${acc.id}" is not signed in to agy`, 409, 'account_logged_out');
    if (acc.verification) throw new VerificationError(acc.id, acc.verification);
    return acc;
  }

  /** Accounts that may receive work: signed in (or not probed yet) and not blocked by Google. */
  usable(): Account[] {
    return this.list().filter((a) => a.loggedIn !== false && !a.verification);
  }

  /** Why no account can take work: every signed-in one is blocked by Google, or none is signed in. */
  noneUsable(): AccountError | VerificationError {
    const blocked = this.list().find((a) => a.loggedIn !== false && a.verification);
    if (blocked?.verification) return new VerificationError(blocked.id, blocked.verification);
    return new AccountError('no signed-in agy account is available (run add-account in the container)', 503, 'no_account_available');
  }

  /** Records Google's "Verification Required" block; the account gets no work until it is cleared. */
  async markVerificationRequired(id: string, v: { message?: string | null; url?: string | null }): Promise<Verification | null> {
    const a = this.accounts.get(id);
    if (!a) return null;
    const url = v.url && isVerificationUrl(v.url) ? v.url : (a.verification?.url ?? null);
    const reason = v.message ? v.message.replace(/\s+/g, ' ').trim().slice(0, 300) : null;
    a.verification = {
      message: reason ? `Google: "${reason}" ${DEFAULT_VERIFICATION_MESSAGE}` : DEFAULT_VERIFICATION_MESSAGE,
      url,
      detectedAt: new Date().toISOString(),
    };
    await this.writeMeta(id, { verification: a.verification }).catch(() => undefined);
    return a.verification;
  }

  async clearVerification(id: string): Promise<void> {
    const a = this.accounts.get(id);
    if (!a?.verification) return;
    a.verification = null;
    await this.writeMeta(id, { verification: null }).catch(() => undefined);
  }

  markUsed(id: string): void {
    const a = this.accounts.get(id);
    if (a) a.lastUsedAt = new Date().toISOString();
  }

  markLoggedOut(id: string): void {
    const a = this.accounts.get(id);
    if (a) {
      a.loggedIn = false;
      a.checkedAt = new Date().toISOString();
    }
  }

  /**
   * Gives the redactor the exact contents of every account's credential files, so a token that
   * agy (or a tool it runs) prints is masked even when no pattern recognises it.
   */
  async syncSecrets(redactor: { setDynamicSecrets(values: Iterable<string>): void }): Promise<void> {
    const values: string[] = [];
    const seen = new Set<string>();
    const walk = async (dir: string, depth: number): Promise<void> => {
      if (depth > 6) return;
      let ents;
      try {
        ents = await readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const e of ents) {
        const p = path.join(dir, e.name);
        if (e.isDirectory()) {
          if (!SKIP_DIRS.has(e.name)) await walk(p, depth + 1);
        } else if (e.isFile() && TOKEN_FILE.test(e.name) && e.name !== ACCOUNT_META) {
          seen.add(p);
          const st = await stat(p).catch(() => null);
          if (!st || st.size > MAX_TOKEN_FILE) continue;
          const mark = `${st.size}:${st.mtimeMs}`;
          let hit = this.fileCache.get(p);
          if (hit?.mark !== mark) {
            const content = await readFile(p, 'utf8').catch(() => null);
            if (content === null) continue;
            hit = { mark, values: secretValues(content) };
            this.fileCache.set(p, hit);
          }
          values.push(...hit.values);
        }
      }
    };
    for (const a of this.list()) await walk(this.homeOf(a.id), 0);
    for (const p of this.fileCache.keys()) if (!seen.has(p)) this.fileCache.delete(p);
    redactor.setDynamicSecrets(values);
  }

  start(): void {
    void this.refresh();
    this.timer = setInterval(() => void this.refresh(), this.opts.refreshIntervalMs);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
  }

  /** Rescans the accounts directory and re-probes agy and every account's login state. */
  refresh(opts: { recheckVerification?: boolean } = {}): Promise<void> {
    this.inflight ??= this.probe(opts.recheckVerification === true).finally(() => (this.inflight = null));
    return this.inflight;
  }

  /** Rescans the directory only (no agy calls). */
  async scan(): Promise<void> {
    await mkdir(this.opts.accountsDir, { recursive: true });
    const next = new Map<string, Account>();
    for (const ent of await readdir(this.opts.accountsDir, { withFileTypes: true })) {
      if (!ent.isDirectory() || !ACCOUNT_ID_RE.test(ent.name)) continue;
      const prev = this.accounts.get(ent.name);
      const meta = await readMeta(path.join(this.homeOf(ent.name), ACCOUNT_META));
      next.set(ent.name, {
        id: ent.name,
        email: meta.email,
        label: meta.label,
        loggedIn: prev?.loggedIn ?? null,
        checkedAt: prev?.checkedAt ?? null,
        lastUsedAt: prev?.lastUsedAt ?? null,
        verification: prev ? prev.verification : meta.verification,
      });
      await this.ensureTrusted(ent.name).catch(() => undefined);
    }
    this.accounts = next;
  }

  /** Creates an account directory (its agy HOME) and records optional e-mail/label. */
  async create(id: string, meta: { email?: string; label?: string } = {}): Promise<Account> {
    if (!ACCOUNT_ID_RE.test(id)) throw new AccountError('account id: use a-z, 0-9, "-", "_" (max 32, starting with a letter or digit)', 400, 'invalid_account_id');
    const home = this.homeOf(id);
    await mkdir(home, { recursive: true, mode: 0o700 });
    await this.writeMeta(id, meta);
    await this.scan();
    return this.accounts.get(id)!;
  }

  /** Merges e-mail/label into account.json (id metadata only, never secrets). */
  async writeMeta(id: string, meta: { email?: string | null; label?: string | null; verification?: Verification | null }): Promise<void> {
    const file = path.join(this.homeOf(id), ACCOUNT_META);
    let cur: Record<string, unknown> = {};
    try {
      cur = JSON.parse(await readFile(file, 'utf8')) as Record<string, unknown>;
    } catch {
      // new account
    }
    for (const [k, v] of Object.entries(meta)) if (v !== undefined) cur[k] = v;
    cur.addedAt ??= new Date().toISOString();
    const tmp = `${file}.${process.pid}.tmp`;
    await writeFile(tmp, `${JSON.stringify(cur, null, 2)}\n`, { mode: 0o600 });
    await rename(tmp, file);
    const a = this.accounts.get(id);
    if (a) {
      if (meta.email !== undefined) a.email = meta.email;
      if (meta.label !== undefined) a.label = meta.label;
    }
  }

  /**
   * Where agy 1.5.20 keeps its login with AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true:
   * `<HOME>/.gemini/antigravity-cli/antigravity-oauth-token`, holding the same JSON agy otherwise
   * stores in the OS keyring (service "gemini", account "antigravity"). Found by disassembling
   * auth.NewCLITokenStorage and confirmed live with `agy models`.
   */
  credentialPath(id: string): string {
    return path.join(this.homeOf(id), '.gemini', 'antigravity-cli', CREDENTIAL_FILE);
  }

  /** Installs an agy credential for the account (mode 0600), then checks it with `agy models`. */
  async importCredential(id: string, cred: AgyCredential): Promise<{ loggedIn: boolean; email: string | null }> {
    if (!this.accounts.get(id)) await this.create(id);
    const file = this.credentialPath(id);
    await mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
    const tmp = `${file}.${process.pid}.tmp`;
    await writeFile(tmp, JSON.stringify(cred), { mode: 0o600 });
    await rename(tmp, file);
    const email = typeof cred.id_token_email === 'string' && cred.id_token_email.includes('@') ? cred.id_token_email.slice(0, 200) : null;
    const ok = await this.probeOne(id);
    if (!ok) {
      // A credential agy cannot use is not kept.
      await rm(file, { force: true });
      return { loggedIn: false, email };
    }
    if (email) await this.writeMeta(id, { email });
    return { loggedIn: true, email };
  }

  /** Takes the e-mail agy recorded in its credential (id_token_email) into account.json. */
  async recordEmailFromCredential(id: string): Promise<void> {
    const c = JSON.parse(await readFile(this.credentialPath(id), 'utf8')) as { id_token_email?: unknown };
    if (typeof c.id_token_email === 'string' && c.id_token_email.includes('@')) await this.writeMeta(id, { email: c.id_token_email.slice(0, 200) });
  }

  /** Signs the account out: removes agy's credential file. */
  async removeCredential(id: string): Promise<boolean> {
    const file = this.credentialPath(id);
    const had = await stat(file).then(() => true, () => false);
    await rm(file, { force: true });
    this.markLoggedOut(id);
    return had;
  }

  private modelCache: { at: number; models: AgyModel[] } | null = null;

  /**
   * Models agy offers (`agy models`: "<id> TAB <label>" per line), read with the first usable
   * account and cached for 10 minutes. Empty when no account can list them.
   */
  async models(): Promise<AgyModel[]> {
    if (this.modelCache && Date.now() - this.modelCache.at < 10 * 60_000) return this.modelCache.models;
    const a = this.usable()[0];
    if (!a) return [];
    const r = await this.opts.exec(['models'], this.envFor(a.id), 60_000);
    const models = r.code === 0 ? parseModels(r.stdout) : [];
    if (models.length > 0) this.modelCache = { at: Date.now(), models };
    return models;
  }

  /** Checks one account with `agy models`; true only when agy lists models for it. */
  async probeOne(id: string): Promise<boolean> {
    const a = this.accounts.get(id);
    if (!a) return false;
    const r = await this.opts.exec(['models'], this.envFor(id), 60_000);
    a.loggedIn = r.code === 0 && /^\S+\t\S/m.test(r.stdout);
    a.checkedAt = new Date().toISOString();
    return a.loggedIn;
  }

  /** One tiny print-mode prompt: does Google still answer "Verification Required" for this account? */
  private async promptCheck(id: string): Promise<'ok' | { message: string | null; url: string | null } | null> {
    const home = this.homeOf(id);
    const snap = await snapshotAgyLogs(home).catch(() => new Map<string, number>());
    const r = await this.opts.exec(['-p', 'Reply with the single word OK.', '--output-format', 'json', '--disable-slash-commands'], this.envFor(id), 90_000);
    let res: Record<string, unknown> | null = null;
    try {
      res = JSON.parse(r.stdout.slice(r.stdout.indexOf('{'))) as Record<string, unknown>;
    } catch {
      res = null;
    }
    const text = typeof res?.response === 'string' ? res.response : r.stdout;
    if (isVerificationReply(text)) {
      const logs = await scanAgyLogs(home, snap).catch(() => null);
      return { message: logs?.message ?? null, url: logs?.urls[0] ?? findVerificationUrls(r.stdout)[0] ?? null };
    }
    return r.code === 0 && res?.status === 'SUCCESS' ? 'ok' : null;
  }

  private async probe(recheck = false): Promise<void> {
    const v = await this.opts.exec(['--version'], baseChildEnv(), 15_000);
    const installed = v.code === 0;
    this.agy = {
      installed,
      version: installed ? (v.stdout.trim().split(/\s+/).pop() ?? null) : null,
      checkedAt: new Date().toISOString(),
    };
    await this.scan();
    await Promise.all(
      this.list().map(async (a) => {
        if (!installed) return;
        const snap = await snapshotAgyLogs(this.homeOf(a.id)).catch(() => new Map<string, number>());
        const r = await this.opts.exec(['models'], this.envFor(a.id), 30_000);
        a.loggedIn = r.code === 0 && /^\S+\t\S/m.test(r.stdout);
        a.checkedAt = new Date().toISOString();
        // `agy models` exits 0 even while Google blocks the account. If agy logged the block
        // (VALIDATION_REQUIRED with its link) during the probe, record it.
        const logged = await scanAgyLogs(this.homeOf(a.id), snap).catch(() => null);
        if (a.loggedIn && logged?.seen) {
          await this.markVerificationRequired(a.id, { message: logged.message, url: logged.urls[0] ?? null });
          return;
        }
        // Otherwise only an explicit refresh re-checks a blocked account, with one tiny prompt
        // (opts.verifyCheck).
        if (recheck && a.loggedIn && a.verification) {
          const v = await (this.opts.verifyCheck ?? ((id: string) => this.promptCheck(id)))(a.id).catch(() => null);
          // Still blocked: keep it (with the newest link). Fine or unknown: clear it; the next run
          // recognises the block again if Google still has it.
          if (v && v !== 'ok') await this.markVerificationRequired(a.id, v);
          else await this.clearVerification(a.id);
        }
      }),
    );
  }

  /** Adds the task workspace to the account's trustedWorkspaces (agy settings.json), if missing. */
  private async ensureTrusted(id: string): Promise<void> {
    const dir = path.join(this.homeOf(id), '.gemini', 'antigravity-cli');
    const file = path.join(dir, 'settings.json');
    let settings: Record<string, unknown> = {};
    try {
      settings = JSON.parse(await readFile(file, 'utf8')) as Record<string, unknown>;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') return; // unreadable: leave it alone
    }
    const trusted = Array.isArray(settings.trustedWorkspaces) ? (settings.trustedWorkspaces as unknown[]) : [];
    const want = [this.opts.trustedDir].flat().filter((d) => !trusted.includes(d));
    if (want.length === 0) return;
    settings.trustedWorkspaces = [...trusted, ...want];
    await mkdir(dir, { recursive: true });
    const tmp = `${file}.${process.pid}.tmp`;
    await writeFile(tmp, JSON.stringify(settings, null, 2));
    await rename(tmp, file);
  }
}

async function readMeta(file: string): Promise<{ email: string | null; label: string | null; verification: Verification | null }> {
  try {
    const m = JSON.parse(await readFile(file, 'utf8')) as Record<string, unknown>;
    const str = (v: unknown) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, 200) : null);
    const v = m.verification as Record<string, unknown> | null | undefined;
    const verification =
      v && typeof v === 'object' && typeof v.message === 'string'
        ? { message: v.message.slice(0, 500), url: typeof v.url === 'string' && isVerificationUrl(v.url) ? v.url : null, detectedAt: typeof v.detectedAt === 'string' ? v.detectedAt : '' }
        : null;
    return { email: str(m.email), label: str(m.label), verification };
  } catch {
    return { email: null, label: null, verification: null };
  }
}

export type AgyModel = { id: string; label: string };

/** Parses `agy models` output; ignores the "Fetching available models..." line and noise. */
export function parseModels(stdout: string): AgyModel[] {
  const out: AgyModel[] = [];
  for (const line of stdout.split(/\r?\n/)) {
    const m = /^([A-Za-z0-9._:-]{1,120})\t(.{1,200})$/.exec(line.trim());
    if (m) out.push({ id: m[1]!, label: m[2]!.trim() });
  }
  return out;
}
