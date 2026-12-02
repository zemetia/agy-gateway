import { spawn, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import type { PermissionDecision } from './permissions.js';
import { createRunTmp, killTree, reapTagged, RUN_ENV } from './proc.js';

export class AcpError extends Error {
  constructor(
    message: string,
    readonly code?: number,
  ) {
    super(message);
  }
}

export type Json = Record<string, unknown>;
export type AcpHandlers = {
  onUpdate: (update: Json) => void;
  /** Called after each permission request was answered, with the decision that was sent. */
  onPermission: (params: Json, decision: PermissionDecision) => void;
  /** Decides a permission request; without it (or if it throws) every request is denied. */
  decide?: (params: Json) => Promise<PermissionDecision>;
};
export type AcpSpawn = { command: string; prefixArgs?: string[]; cwd: string; env: NodeJS.ProcessEnv; killGraceMs: number };

const MAX_LINE = 32 * 1024 * 1024;

/** Minimal Agent Client Protocol client: one `agy acp` process, newline-delimited JSON-RPC on stdio. */
export class AcpProcess {
  private readonly child: ChildProcess;
  private readonly runId = randomUUID();
  private readonly calls = new Map<number, { ok: (v: Json) => void; fail: (e: Error) => void; timer?: NodeJS.Timeout }>();
  private nextId = 0;
  private buf: string[] = [];
  private bufLen = 0;
  private exited = false;
  private readonly gone: Promise<void>;

  constructor(
    private readonly opts: AcpSpawn,
    private readonly h: AcpHandlers,
  ) {
    // agy writes into its temp dir without asking: give it a private one (see createRunTmp).
    const tmp = createRunTmp(this.runId);
    // Never --dangerously-skip-permissions here: permission requests are answered by the gateway.
    this.child = spawn(opts.command, [...(opts.prefixArgs ?? []), 'acp', '--disable-telemetry'], {
      cwd: opts.cwd,
      env: { ...opts.env, ...tmp.env, [RUN_ENV]: this.runId },
      stdio: ['pipe', 'pipe', 'ignore'],
      detached: process.platform !== 'win32',
      windowsHide: true,
    });
    this.child.stdin!.on('error', () => undefined);
    this.child.stdout!.setEncoding('utf8').on('data', (d: string) => this.feed(d));
    this.gone = new Promise((resolve) => {
      const end = () => {
        if (this.exited) return;
        this.exited = true;
        // Anything agy started and left behind goes with it.
        if (process.platform !== 'win32') killTree(this.child, 'SIGKILL', this.runId);
        tmp.remove();
        this.child.stdout!.destroy();
        for (const c of this.calls.values()) {
          clearTimeout(c.timer);
          c.fail(new AcpError('agy exited'));
        }
        this.calls.clear();
        resolve();
      };
      this.child.on('error', end);
      this.child.on('exit', end);
    });
  }

  get pid(): number | undefined {
    return this.child.pid;
  }
  get alive(): boolean {
    return !this.exited;
  }

  call(method: string, params: Json, timeoutMs = 0): Promise<Json> {
    return new Promise((ok, fail) => {
      if (this.exited) return fail(new AcpError('agy exited'));
      const id = ++this.nextId;
      const timer = timeoutMs
        ? setTimeout(() => {
            this.calls.delete(id);
            fail(new AcpError(`agy did not answer ${method} in time`));
          }, timeoutMs)
        : undefined;
      this.calls.set(id, { ok, fail, timer });
      this.send({ jsonrpc: '2.0', id, method, params });
    });
  }

  notify(method: string, params: Json): void {
    this.send({ jsonrpc: '2.0', method, params });
  }

  /** Kills the whole process tree and resolves once the process is gone. */
  async kill(): Promise<void> {
    if (!this.exited) {
      killTree(this.child, 'SIGTERM', this.runId);
      const t = setTimeout(() => killTree(this.child, 'SIGKILL', this.runId), this.opts.killGraceMs);
      await this.gone;
      clearTimeout(t);
    }
    reapTagged(this.runId);
  }

  private send(msg: Json): void {
    if (!this.exited && this.child.stdin!.writable) this.child.stdin!.write(`${JSON.stringify(msg)}\n`);
  }

  private feed(d: string): void {
    const parts = d.split('\n');
    for (let i = 0; i < parts.length; i++) {
      this.buf.push(parts[i]!);
      this.bufLen += parts[i]!.length;
      if (i < parts.length - 1) {
        const line = this.buf.join('');
        this.buf = [];
        this.bufLen = 0;
        if (line.trim()) this.line(line);
      }
    }
    if (this.bufLen > MAX_LINE) void this.kill();
  }

  /** Asks the run's policy (default: deny), answers agy, then reports the decision. */
  private async answerPermission(id: unknown, params: Json): Promise<void> {
    const options = Array.isArray(params.options) ? (params.options as Json[]) : [];
    let d: PermissionDecision = { allow: false, kind: 'unknown', reason: 'denied by default', paths: [] };
    if (this.h.decide) d = await this.h.decide(params).catch((err: Error) => ({ ...d, reason: `policy error: ${err.message}` }));
    const allow = d.allow ? (options.find((o) => o.kind === 'allow_once') ?? options.find((o) => o.kind === 'allow_always')) : undefined;
    if (d.allow && !allow) d = { ...d, allow: false, reason: 'agy offered no allow option' };
    const reject = options.find((o) => o.kind === 'reject_once') ?? options.find((o) => o.kind === 'reject_always');
    const pick = allow ?? reject;
    this.send({ jsonrpc: '2.0', id, result: { outcome: pick ? { outcome: 'selected', optionId: pick.optionId } : { outcome: 'cancelled' } } });
    this.h.onPermission(params, d);
  }

  private line(line: string): void {
    let m: Json;
    try {
      m = JSON.parse(line) as Json;
    } catch {
      return;
    }
    if (typeof m !== 'object' || m === null) return;
    const params = (m.params ?? {}) as Json;
    if (typeof m.method === 'string' && m.id !== undefined) {
      if (m.method === 'session/request_permission') {
        void this.answerPermission(m.id, params);
      } else {
        // No fs/terminal/form capability was offered; refuse so agy never waits for an answer.
        this.send({ jsonrpc: '2.0', id: m.id, error: { code: -32601, message: 'method not supported' } });
      }
    } else if (m.method === 'session/update') {
      if (typeof params.update === 'object' && params.update !== null) this.h.onUpdate(params.update as Json);
    } else if (m.method === undefined && typeof m.id === 'number') {
      const c = this.calls.get(m.id);
      if (!c) return;
      this.calls.delete(m.id);
      clearTimeout(c.timer);
      const err = m.error as { message?: unknown; code?: unknown; data?: unknown } | undefined;
      if (err) c.fail(new AcpError([err.message, typeof err.data === 'string' ? err.data : ''].filter(Boolean).join(': '), typeof err.code === 'number' ? err.code : undefined));
      else c.ok((m.result ?? {}) as Json);
    }
  }
}
