import { execFile } from 'node:child_process';

export type AgyStatus = {
  installed: boolean | null;
  version: string | null;
  loggedIn: boolean | null;
  checkedAt: string | null;
};

type Exec = (args: string[], timeoutMs: number) => Promise<{ code: number; stdout: string }>;

const defaultExec =
  (bin: string): Exec =>
  (args, timeoutMs) =>
    new Promise((resolve) => {
      const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('AGY_GATEWAY_')));
      execFile(bin, args, { timeout: timeoutMs, env, windowsHide: true, maxBuffer: 1024 * 1024 }, (err, stdout) => {
        const code = err ? (typeof (err as NodeJS.ErrnoException).code === 'number' ? Number((err as NodeJS.ErrnoException).code) : -1) : 0;
        resolve({ code, stdout: String(stdout) });
      });
    });

/**
 * Periodically probes agy without exposing anything secret:
 *  - `agy --version` → installed + version
 *  - `agy models`    → logged in (listing models needs a valid session; an unauthenticated
 *                      headless run fails instead of prompting).
 * Results are cached so /health stays cheap and never blocks on agy.
 */
export class AgyHealth {
  private status: AgyStatus = { installed: null, version: null, loggedIn: null, checkedAt: null };
  private timer: NodeJS.Timeout | undefined;
  private inflight: Promise<void> | null = null;

  constructor(
    private readonly exec: Exec,
    private readonly intervalMs: number,
  ) {}

  static forBinary(bin: string, intervalMs: number) {
    return new AgyHealth(defaultExec(bin), intervalMs);
  }

  get(): AgyStatus {
    return this.status;
  }

  start(): void {
    void this.refresh();
    this.timer = setInterval(() => void this.refresh(), this.intervalMs);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
  }

  refresh(): Promise<void> {
    this.inflight ??= this.probe().finally(() => (this.inflight = null));
    return this.inflight;
  }

  private async probe(): Promise<void> {
    const v = await this.exec(['--version'], 15_000);
    const installed = v.code === 0;
    let loggedIn: boolean | null = null;
    if (installed) {
      const m = await this.exec(['models'], 30_000);
      loggedIn = m.code === 0 && /^\S+\t\S/m.test(m.stdout);
    }
    this.status = {
      installed,
      version: installed ? (v.stdout.trim().split(/\s+/).pop() ?? null) : null,
      loggedIn,
      checkedAt: new Date().toISOString(),
    };
  }
}
