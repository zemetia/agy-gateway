import { spawn, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { AccountError, type AccountRegistry } from './accounts.js';
import { killTree, reapTagged, RUN_ENV } from './proc.js';
import type { Redactor } from './redact.js';

/**
 * Sign-in over the API, without a browser on the server.
 *
 * `agy acp --login` (agy 1.5.20, checked live) prints a Google OAuth URL (PKCE, redirect to
 * https://antigravity.google/oauth-callback) and then waits on stdin for "the authorization code,
 * or the full URL of the page you land on". The PKCE verifier exists only inside that process, so
 * it must stay alive until the code arrives. This is the same pattern ArchaDev uses for the Claude
 * and Codex CLIs: spawn the CLI's own login, scrape the URL, write the code to stdin, time out, kill.
 */
export type LoginStatus = 'starting' | 'waiting_for_code' | 'verifying' | 'succeeded' | 'failed' | 'cancelled' | 'expired';
export type LoginView = {
  account: string;
  status: LoginStatus;
  url: string | null;
  /** Where to POST the authorization code. */
  codeUrl: string;
  instructions: string;
  startedAt: string;
  finishedAt: string | null;
  error: string | null;
};

/** The only URL shape we hand out unredacted: Google's OAuth consent page. */
export const SIGN_IN_URL = /^https:\/\/accounts\.google\.com\/o\/oauth2\/(?:v2\/)?auth\?[A-Za-z0-9._~%&=+\-]{1,4000}$/;
const URL_IN_OUTPUT = /https:\/\/accounts\.google\.com\/o\/oauth2\/(?:v2\/)?auth\?[A-Za-z0-9._~%&=+\-]{1,4000}/;
const CODE_RE = /^[\x21-\x7e]{4,4096}$/;
const ACTIVE: ReadonlySet<LoginStatus> = new Set(['starting', 'waiting_for_code', 'verifying']);

type Login = LoginView & { child: ChildProcess; runId: string; out: string; timer: NodeJS.Timeout; done: Promise<void> };

export type LoginOptions = { agyBin: string; timeoutMs: number; killGraceMs: number; /** Tests: run this instead of agy. */ prefixArgs?: string[] };

export class LoginManager {
  private readonly logins = new Map<string, Login>();

  constructor(
    private readonly accounts: AccountRegistry,
    private readonly redactor: Redactor,
    private readonly opts: LoginOptions,
  ) {}

  get(id: string): LoginView | null {
    const l = this.logins.get(id);
    return l ? view(l) : null;
  }

  active(id: string): boolean {
    const l = this.logins.get(id);
    return !!l && ACTIVE.has(l.status);
  }

  /** Starts `agy acp --login` for the account and waits (up to 20 s) for the sign-in URL. */
  async start(id: string): Promise<LoginView> {
    if (!this.accounts.get(id)) throw new AccountError(`unknown account "${id}"`, 404, 'unknown_account');
    if (this.active(id)) throw new AccountError('a sign-in is already in progress for this account', 409, 'login_in_progress');
    const bin = resolveBin(this.opts.agyBin);
    const env = this.accounts.envFor(id);
    // Only agy's own directory on PATH: agy then finds no browser launcher (as in a container) and
    // prints the URL instead of opening a browser on the gateway host.
    env.PATH = path.dirname(bin);
    const runId = randomUUID();
    env[RUN_ENV] = runId;
    const child = spawn(bin, [...(this.opts.prefixArgs ?? []), 'acp', '--login'], { cwd: this.accounts.homeOf(id), env, stdio: ['pipe', 'pipe', 'pipe'], detached: process.platform !== 'win32', windowsHide: true });
    let finish!: () => void;
    const l: Login = {
      account: id,
      status: 'starting',
      url: null,
      codeUrl: `/v1/accounts/${id}/login/code`,
      instructions: '',
      startedAt: new Date().toISOString(),
      finishedAt: null,
      error: null,
      child,
      runId,
      out: '',
      timer: setTimeout(() => this.end(l, 'expired', 'the sign-in was not finished in time; start it again'), this.opts.timeoutMs),
      done: new Promise<void>((r) => (finish = r)),
    };
    l.timer.unref();
    this.logins.set(id, l);
    const onData = (d: Buffer) => {
      if (l.out.length < 64 * 1024) l.out += d.toString('utf8');
      if (!l.url) {
        const m = URL_IN_OUTPUT.exec(l.out.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, ''));
        if (m && l.status === 'starting') {
          l.url = m[0];
          l.status = 'waiting_for_code';
          l.instructions =
            'Open url in a browser and sign in with the Google account for this gateway account. Google then shows a page on antigravity.google: ' +
            'send its authorization code, or the full address of that page, as {"code": "..."} with POST to codeUrl.';
        }
      }
    };
    child.stdout!.on('data', onData);
    child.stderr!.on('data', onData);
    child.stdin!.on('error', () => undefined);
    child.on('error', (err) => void this.end(l, 'failed', `could not start agy: ${err.message}`));
    child.on('exit', (code) => {
      void (async () => {
        if (!ACTIVE.has(l.status)) return finish();
        if (code === 0 && l.status === 'verifying') {
          // Logged in only when agy itself lists models with this account.
          const ok = await this.accounts.probeOne(id).catch(() => false);
          if (ok) await this.accounts.recordEmailFromCredential(id).catch(() => undefined);
          this.end(l, ok ? 'succeeded' : 'failed', ok ? null : 'agy finished the sign-in, but `agy models` still fails for this account');
        } else {
          this.end(l, 'failed', lastLine(l.out) || `agy exited with code ${code}`);
        }
        finish();
      })();
    });
    const until = Date.now() + 20_000;
    while (l.status === 'starting' && Date.now() < until) await new Promise((r) => setTimeout(r, 100));
    if (l.status === 'starting') this.end(l, 'failed', 'agy printed no sign-in URL');
    return view(l);
  }

  /** Sends the authorization code (or the full callback URL) to agy and waits for the result. */
  async submitCode(id: string, code: string): Promise<LoginView> {
    const l = this.logins.get(id);
    if (!l || l.status !== 'waiting_for_code') throw new AccountError('no sign-in is waiting for a code on this account; start one first', 409, 'no_login_waiting');
    const c = code.trim();
    if (!CODE_RE.test(c)) throw new AccountError('code: one line of printable characters', 400, 'invalid_code');
    l.status = 'verifying';
    l.child.stdin!.write(`${c}\n`);
    await Promise.race([l.done, new Promise((r) => setTimeout(r, 90_000).unref())]);
    if (l.status === 'verifying') this.end(l, 'failed', 'agy did not finish the sign-in in time');
    return view(l);
  }

  cancel(id: string): LoginView | null {
    const l = this.logins.get(id);
    if (!l) return null;
    if (ACTIVE.has(l.status)) this.end(l, 'cancelled', null);
    return view(l);
  }

  close(): void {
    for (const l of this.logins.values()) if (ACTIVE.has(l.status)) this.end(l, 'cancelled', null);
  }

  private end(l: Login, status: LoginStatus, error: string | null): void {
    if (!ACTIVE.has(l.status)) return;
    l.status = status;
    l.finishedAt = new Date().toISOString();
    l.error = error && this.redactor.redact(error).slice(0, 500);
    l.out = '';
    clearTimeout(l.timer);
    if (l.child.exitCode === null && l.child.signalCode === null) {
      killTree(l.child, 'SIGTERM', l.runId);
      setTimeout(() => killTree(l.child, 'SIGKILL', l.runId), this.opts.killGraceMs).unref();
    } else {
      reapTagged(l.runId);
    }
  }
}

function view(l: Login): LoginView {
  return { account: l.account, status: l.status, url: l.status === 'waiting_for_code' ? l.url : null, codeUrl: l.codeUrl, instructions: l.status === 'waiting_for_code' ? l.instructions : '', startedAt: l.startedAt, finishedAt: l.finishedAt, error: l.error };
}

function lastLine(s: string): string {
  return (
    s
      .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
      .split(/\r?\n/)
      .map((x) => x.trim())
      .filter((x) => x && !URL_IN_OUTPUT.test(x))
      .at(-1) ?? ''
  );
}

/** Absolute path of the agy binary (PATH lookup for a bare name). */
export function resolveBin(bin: string): string {
  if (path.isAbsolute(bin)) return bin;
  const exts = process.platform === 'win32' ? (process.env.PATHEXT ?? '.EXE;.CMD;.BAT').split(';').map((e) => e.toLowerCase()) : [''];
  for (const dir of (process.env.PATH ?? '').split(path.delimiter)) {
    if (!dir) continue;
    for (const ext of ['', ...exts]) {
      const p = path.join(dir, bin + ext);
      if (existsSync(p) && (process.platform !== 'win32' || /\.exe$/i.test(p))) return p;
    }
  }
  return bin;
}
