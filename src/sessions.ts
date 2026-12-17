import { randomUUID } from 'node:crypto';
import { mkdir, readdir, rm, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { AccountError, type AccountRegistry } from './accounts.js';
import { AcpError, AcpProcess, type Json } from './acp.js';
import { artifactUrl, listPublic, publicName } from './artifacts.js';
import { resolveAppCapabilities, type AcpMcpServer, type AppCapabilities } from './capabilities.js';
import type { Config } from './config.js';
import { EventLog, type SessionEvent } from './events.js';
import { listArtifacts, uniqueName } from './files.js';
import { GatewayMcpServer } from './gw-mcp.js';
import type { McpStore } from './mcp-store.js';
import type { Redactor, StreamRedactor } from './redact.js';
import { WorkspacePolicy, type PermissionDecision } from './permissions.js';
import type { Slots } from './slots.js';
import { FileStore } from './store.js';
import { findVerificationUrls, isVerificationReply, scanAgyLogs, snapshotAgyLogs, VERIFICATION_CODE } from './verification.js';
import { composePrompt, type InputFile } from './tasks.js';

export class SessionError extends Error {
  constructor(
    readonly code: string,
    readonly statusCode: number,
    message: string,
  ) {
    super(message);
  }
}

/**
 * What to do with a message that arrives while a turn runs. There is no "steer": agy 1.5.20 takes a
 * second session/prompt during a turn, but in a live test it finished the running answer unchanged
 * and only then handled the new text (see README), so a true mid-turn steer could not be shown.
 */
export type BusyMode = 'queue' | 'interrupt';
type State = 'starting' | 'idle' | 'queued' | 'running' | 'closed';
type Message = { id: string; text: string; files: { name: string }[]; timeoutSec: number };
type Turn = {
  msg: Message;
  text: StreamRedactor;
  prompts: Set<Promise<Json>>;
  prompted: boolean;
  stop: '' | 'cancelled' | 'timeout';
  killTimer?: NodeJS.Timeout;
  /** Raw answer text (first 4 KiB) and allowlisted links: to recognise Google's eligibility block. */
  raw: string;
  links: string[];
  /** First tool the gateway denied in this turn (kind, reason, title). */
  denied: { kind: string; reason: string; title: string } | null;
};

export type CreateSession = { ownerId: string; app?: string; account?: string; model?: string; effort?: string };
export type SessionDeps = {
  cfg: Config;
  accounts: AccountRegistry;
  redactor: Redactor;
  slots: Slots;
  /** The file store (default: built from cfg). */
  store?: FileStore;
  /** Runtime MCP server registry (optional). */
  mcpStore?: McpStore;
  /** Testing only: allow localhost MCP URLs in unit tests when explicitly false. */
  blockInternal?: boolean;
  /** Command to run instead of cfg.agyBin (tests). */
  agy?: { command: string; prefixArgs: string[] };
};

const RPC_TIMEOUT = 60_000;
/** Sent once, in the same turn, when agy ends a turn silently after the gateway denied a tool. */
export const DENIED_RETRY_PROMPT =
  'The gateway blocked that tool request. Do not retry the blocked action. ' +
  'Answer my previous message directly now, or use only allowed workspace/tool actions.';
const SIGN_IN_RE = /auth(?:entication)? required|sign in/i;

/** One conversation: one `agy acp` process, one event log, one workspace. */
export class Session {
  readonly id = randomUUID();
  readonly createdAt = new Date().toISOString();
  readonly events: EventLog;
  readonly dir: string;
  private state: State = 'starting';
  private proc: AcpProcess | null = null;
  private agyId: string | null = null;
  private readonly queue: Message[] = [];
  private turn: Turn | null = null;
  private turns = 0;
  private prompted = false;
  private incoming: Promise<unknown> = Promise.resolve();
  private lastActivity = Date.now();
  private detachedAt: number | null = null;
  private closing: Promise<void> | null = null;
  private readonly seen = new Map<string, string>();
  private readonly policy: WorkspacePolicy;
  private readonly caps: AppCapabilities;
  private externalMcpServers: AcpMcpServer[];
  private attachedMcpFingerprint: string;
  private mcpDirty = false;
  private readonly gwMcp: GatewayMcpServer;

  constructor(
    private readonly d: SessionDeps,
    readonly ownerId: string,
    readonly app: string,
    private readonly store: FileStore,
    readonly account: string,
    readonly model: string | null,
    readonly effort: string | null,
    private readonly onClosed: () => void,
  ) {
    this.dir = store.sessionDir(app, this.id);
    this.events = new EventLog(this.id, d.redactor, d.cfg.eventBufferMax, d.cfg.eventBufferBytes);
    const resolved = this.resolveMcp();
    this.caps = resolved.capabilities;
    this.externalMcpServers = resolved.mcpServers;
    this.attachedMcpFingerprint = resolved.fingerprint;
    this.gwMcp = new GatewayMcpServer({
      root: this.dir,
      app,
      capabilities: { files: this.caps.files, web: this.caps.web, mcp: this.caps.mcp, mcpManage: this.caps.mcpManage },
      mcpStore: d.mcpStore,
      mcpPolicy: {
        allowStdio: d.cfg.capabilities.mcpSelfAllowStdio,
        blockedHosts: d.cfg.capabilities.webBlockHosts,
        blockInternal: d.blockInternal,
        callTimeoutMs: d.cfg.capabilities.mcpCallTimeoutMs,
      },
      redactor: d.redactor,
      webTimeoutMs: d.cfg.capabilities.webTimeoutMs,
      webMaxBytes: d.cfg.capabilities.webMaxBytes,
      blockedHosts: d.cfg.capabilities.webBlockHosts,
      blockInternal: d.blockInternal,
      onMutate: () => this.store.forget(this.app),
      onMcpMutate: () => {
        this.mcpDirty = true;
      },
    });
    const allowedMcpServers = [
      ...this.externalMcpServers.map((s) => s.name),
      ...(this.gwMcp.enabled ? [this.gwMcp.acpConfig().name] : []),
    ];
    this.policy = new WorkspacePolicy(this.dir, ['in', 'out'], [path.join(this.dir, 'library')], {
      capabilities: this.caps,
      allowedMcpServers,
      blockedHosts: d.cfg.capabilities.webBlockHosts,
      shellAllowlist: d.cfg.capabilities.shellAllowlist,
    });
  }

  private resolveMcp(): { capabilities: AppCapabilities; mcpServers: AcpMcpServer[]; fingerprint: string } {
    const resolved = resolveAppCapabilities(this.d.cfg.capabilities, this.app, this.d.mcpStore?.configs());
    return { ...resolved, fingerprint: JSON.stringify(resolved.mcpServers) };
  }

  private async refreshMcpIfNeeded(): Promise<void> {
    const latest = this.resolveMcp();
    if (!this.mcpDirty && latest.fingerprint === this.attachedMcpFingerprint) return;
    this.externalMcpServers = latest.mcpServers;
    this.attachedMcpFingerprint = latest.fingerprint;
    this.mcpDirty = false;
    this.policy.setAllowedMcpServers([
      ...this.externalMcpServers.map((s) => s.name),
      ...(this.gwMcp.enabled ? [this.gwMcp.acpConfig().name] : []),
    ]);
    if (this.proc?.alive) {
      await this.proc.kill();
      this.proc = null;
    }
  }

  get outDir(): string {
    return path.join(this.dir, 'out');
  }
  get base(): string {
    return `/v1/sessions/${this.id}`;
  }
  get pid(): number | undefined {
    return this.proc?.alive ? this.proc.pid : undefined;
  }
  get waiting(): boolean {
    return !this.closing && !this.turn && this.queue.length > 0;
  }
  get closed(): boolean {
    return this.closing !== null;
  }

  view() {
    return {
      id: this.id,
      app: this.app,
      /** Run folder relative to the app folder (GET /v1/files?path=...). */
      folder: `sessions/${this.id}`,
      state: this.state,
      account: this.account,
      model: this.model,
      effort: this.effort,
      createdAt: this.createdAt,
      lastActivityAt: new Date(this.lastActivity).toISOString(),
      turns: this.turns,
      queued: this.queue.length,
      currentTurnId: this.turn?.msg.id ?? null,
      lastEventId: this.events.lastId,
      oldestEventId: this.events.oldestId,
    };
  }

  async start(): Promise<void> {
    await this.store.prepareRun(this.app, this.dir);
    if (this.gwMcp.enabled) await this.gwMcp.start();
    await this.connect();
    this.assertOpen();
    this.setState('idle');
  }

  /** Starts an agy process, or restarts it and resumes the same conversation. */
  private async connect(): Promise<AcpProcess> {
    this.assertOpen();
    if (this.proc?.alive) return this.proc;
    const { cfg, agy, accounts } = this.d;
    await accounts.syncSecrets(this.d.redactor);
    this.assertOpen();
    const proc: AcpProcess = new AcpProcess(
      { command: agy?.command ?? cfg.agyBin, prefixArgs: agy?.prefixArgs, cwd: this.dir, env: accounts.envFor(this.account), killGraceMs: cfg.killGraceMs },
      {
        onUpdate: (u) => void (this.proc === proc && this.onUpdate(u)),
        decide: (p) => this.policy.decide(p),
        onPermission: (p, d) => void (this.proc === proc && this.onPermission(p, d)),
      },
    );
    this.proc = proc;
    try {
      const clientCapabilities = { fs: { readTextFile: false, writeTextFile: false }, terminal: false };
      const mcpServers = [...this.externalMcpServers, ...(this.gwMcp.enabled ? [this.gwMcp.acpConfig()] : [])];
      await proc.call('initialize', { protocolVersion: 1, clientCapabilities, clientInfo: { name: 'agy-gateway', version: '1' } }, RPC_TIMEOUT);
      if (this.agyId) {
        await proc.call('session/resume', { sessionId: this.agyId, cwd: this.dir, mcpServers }, RPC_TIMEOUT);
      } else {
        const r = await proc.call('session/new', { cwd: this.dir, mcpServers }, RPC_TIMEOUT);
        if (typeof r.sessionId !== 'string') throw new AcpError('agy returned no session id');
        this.agyId = r.sessionId;
      }
      await this.option(proc, 'mode', cfg.sessionMode);
      if (this.model) await this.option(proc, 'model', this.model);
      if (this.effort) await this.option(proc, 'thought_level', this.effort);
      return proc;
    } catch (err) {
      await proc.kill();
      this.assertOpen();
      if (err instanceof SessionError) throw err;
      const msg = (err as Error).message;
      if (SIGN_IN_RE.test(msg)) {
        accounts.markLoggedOut(this.account);
        throw new AccountError(`account "${this.account}" is not signed in to agy`, 409, 'account_logged_out');
      }
      throw new SessionError('agy_unavailable', 502, `agy could not start the session: ${msg}`);
    }
  }

  private async option(proc: AcpProcess, configId: string, value: string): Promise<void> {
    const bad = new SessionError('option_rejected', 400, `agy does not offer ${configId} "${value}"`);
    let res: Json;
    try {
      res = await proc.call('session/set_config_option', { sessionId: this.agyId, configId, value }, RPC_TIMEOUT);
    } catch (err) {
      throw err instanceof AcpError && err.code !== undefined ? bad : err;
    }
    // agy splits "gemini-3.8-flash-low" into model + thought level; accept either form.
    const opts = Array.isArray(res.configOptions) ? (res.configOptions as Json[]) : [];
    const cur = opts.find((o) => o.id === configId)?.currentValue;
    if (typeof cur !== 'string' || !(cur === value || (configId === 'model' && value.startsWith(`${cur}-`)))) throw bad;
  }

  touch(): void {
    this.lastActivity = Date.now();
    if (this.detachedAt !== null) this.detachedAt = Date.now();
  }

  attach(fn: (ev: SessionEvent) => void): () => void {
    const off = this.events.subscribe(fn);
    this.detachedAt = null;
    this.touch();
    let done = false;
    return () => {
      if (done) return;
      done = true;
      off();
      if (this.events.subscribers === 0) this.detachedAt = Date.now();
    };
  }

  /** Accepts a message. Messages of one session are handled strictly in arrival order. */
  send(text: string, files: InputFile[], onBusy: BusyMode, timeoutSec?: number): Promise<{ turnId: string; handling: 'started' | 'queued' | 'interrupting' }> {
    const p = this.incoming.then(() => this.accept(text, files, onBusy, timeoutSec));
    this.incoming = p.catch(() => undefined);
    return p;
  }

  private async accept(text: string, files: InputFile[], onBusy: BusyMode, timeoutSec?: number) {
    this.assertOpen();
    this.touch();
    const { cfg } = this.d;
    if (this.queue.length >= cfg.maxSessionQueue) throw new SessionError('session_queue_full', 503, 'too many queued messages in this session');
    const msg: Message = { id: randomUUID(), text, files: [], timeoutSec: Math.min(timeoutSec ?? cfg.defaultTimeoutSec, cfg.maxTimeoutSec) };
    if (files.length > 0) {
      const bytes = files.reduce((n, f) => n + f.data.length, 0);
      await this.store.assertQuota(this.app, bytes);
      this.store.added(this.app, bytes);
      const taken = new Set((await readdir(path.join(this.dir, 'in'))).map((n) => n.toLowerCase()));
      for (const f of files) {
        const name = uniqueName(f.name, taken);
        taken.add(name.toLowerCase());
        await writeFile(path.join(this.dir, 'in', name), f.data, { flag: 'wx' });
        msg.files.push({ name });
      }
      this.assertOpen();
    }
    const t = this.turn;
    const busy = t !== null || this.queue.length > 0;
    if (onBusy === 'interrupt') this.queue.unshift(msg);
    else this.queue.push(msg);
    this.events.emit('message', { state: 'accepted' }, msg.id);
    if (onBusy === 'interrupt' && t) this.cancelTurn(t, 'cancelled');
    this.pump();
    const handling = !busy ? 'started' : onBusy === 'interrupt' ? 'interrupting' : 'queued';
    return { turnId: msg.id, handling: handling as 'started' | 'queued' | 'interrupting' };
  }

  /** Cancels the current turn only; the session and its context stay usable. */
  stop(clearQueue = false): { stopped: boolean; dropped: number } {
    this.assertOpen();
    this.touch();
    const t = this.turn;
    const drop: Message[] = [];
    // A message still waiting for a concurrency slot is the current one from the client's view.
    const waiting = !t && this.queue.length > 0;
    if (waiting) drop.push(this.queue.shift()!);
    if (clearQueue) drop.push(...this.queue.splice(0));
    for (const m of drop) {
      this.events.emit('message', { state: 'dropped' }, m.id);
      this.events.emit('done', { stopReason: 'cancelled', usage: null }, m.id);
    }
    if (t) this.cancelTurn(t, 'cancelled');
    else this.setState(this.queue.length ? 'queued' : 'idle');
    return { stopped: t !== null || waiting, dropped: drop.length };
  }

  private cancelTurn(t: Turn, why: 'cancelled' | 'timeout'): void {
    if (t.stop) return;
    t.stop = why;
    const proc = this.proc;
    if (!t.prompted || !proc?.alive) return;
    proc.notify('session/cancel', { sessionId: this.agyId });
    // agy normally answers at once. If it does not, kill the tree; the next message resumes the
    // conversation in a fresh process.
    t.killTimer = setTimeout(() => {
      this.events.emit('error', { code: 'cancel_forced', message: 'agy did not stop in time and was killed' }, t.msg.id);
      void proc.kill();
    }, this.d.cfg.stopGraceMs);
  }

  /** Runs the next queued message when a concurrency slot is free. */
  pump(): void {
    if (this.closing || this.turn || this.state === 'starting' || this.queue.length === 0) return;
    if (!this.d.slots.tryAcquire(this.account)) return this.setState('queued');
    const msg = this.queue.shift()!;
    this.turn = { msg, text: this.d.redactor.stream(), prompts: new Set(), prompted: false, stop: '', raw: '', links: [], denied: null };
    void this.run(this.turn);
  }

  private async run(t: Turn): Promise<void> {
    const { accounts, redactor, slots } = this.d;
    let stopReason = 'error';
    let usage: Record<string, number> | null = null;
    accounts.markUsed(this.account);
    this.setState('running');
    this.events.emit('message', { state: 'started' }, t.msg.id);
    const timer = setTimeout(() => this.cancelTurn(t, 'timeout'), t.msg.timeoutSec * 1000);
    const home = accounts.homeOf(this.account);
    const logSnap = await snapshotAgyLogs(home).catch(() => new Map<string, number>());
    let blocked = false;
    try {
      const known = accounts.get(this.account)?.verification;
      if (known) {
        // Google blocks this account: do not spend a prompt on it until it is verified.
        blocked = true;
        this.events.emit('error', { code: VERIFICATION_CODE, message: known.message }, t.msg.id, { verificationUrl: known.url });
      }
      if (!blocked && !t.stop) await this.refreshMcpIfNeeded();
      const proc = blocked ? null : await this.connect();
      if (proc && !t.stop) {
        this.addPrompt(t, proc, t.msg);
        for (let round = 0; ; round++) {
          // The turn lasts until every prompt sent in it has returned.
          for (let p = first(t.prompts); p; p = first(t.prompts)) {
            const res = await p.finally(() => t.prompts.delete(p!));
            if (typeof res.stopReason === 'string') stopReason = redactor.redact(res.stopReason);
            usage = numbers(res.usage) ?? usage;
          }
          // agy tried a tool the gateway refuses (usually a shell command to look around) and then
          // gave up without a word. Tell it once, in the same turn, to answer directly instead.
          if (round > 0 || t.stop || !t.denied || t.raw.trim() || !proc.alive) break;
          this.addPrompt(t, proc, { ...t.msg, text: DENIED_RETRY_PROMPT, files: [] });
        }
      }
    } catch (err) {
      stopReason = 'error';
      if (!t.stop && !this.closing) {
        const e = err as { code?: unknown; message: string };
        this.events.emit('error', { code: typeof e.code === 'string' ? e.code : 'agy_failed', message: e.message }, t.msg.id);
        if (err instanceof AcpError && SIGN_IN_RE.test(e.message)) accounts.markLoggedOut(this.account);
      }
      // Do not start another turn while a prompt of this one is still running.
      if (t.prompts.size > 0 && this.proc?.alive) this.cancelTurn(t, 'cancelled');
      await Promise.allSettled(t.prompts);
    }
    clearTimeout(timer);
    clearTimeout(t.killTimer);
    if (!blocked && !t.stop && isVerificationReply(t.raw)) {
      // agy answered with only "⚠ Verification Required" (and end_turn): that is a failure.
      blocked = true;
      const logs = await scanAgyLogs(home, logSnap).catch(() => ({ urls: [] as string[], message: null }));
      const v = await accounts.markVerificationRequired(this.account, { message: logs.message, url: [...logs.urls, ...t.links][0] ?? null });
      if (v) this.events.emit('error', { code: VERIFICATION_CODE, message: v.message }, t.msg.id, { verificationUrl: v.url });
    }
    if (blocked) stopReason = 'error';
    if (t.stop) stopReason = t.stop;
    await accounts.syncSecrets(redactor).catch(() => undefined);
    const tail = t.text.flush();
    if (tail) this.events.emit('text.delta', { text: tail }, t.msg.id);
    const newFiles = this.closing ? 0 : await this.emitArtifacts(t).catch(() => 0);
    if (!blocked && !t.stop && t.denied && !t.raw.trim() && newFiles === 0) {
      // agy wanted a tool the gateway refused and then ended the turn with no answer and no file.
      this.events.emit('error', { code: 'tool_denied', message: `agy ended the turn without an answer or a file after the gateway denied a tool (${t.denied.kind}: ${t.denied.reason}): ${t.denied.title}` }, t.msg.id);
      stopReason = 'error';
    }
    this.turns++;
    this.lastActivity = Date.now();
    this.turn = null;
    this.events.emit('done', { stopReason, usage }, t.msg.id);
    if (!this.closing) this.setState(this.queue.length ? 'queued' : 'idle');
    slots.release(this.account);
    this.pump();
  }

  private addPrompt(t: Turn, proc: AcpProcess, msg: Pick<Message, 'text' | 'files'>): void {
    const mcpNames = [...this.externalMcpServers.map((s) => s.name), ...(this.gwMcp.enabled ? [this.gwMcp.acpConfig().name] : [])];
    const text =
      !this.prompted || msg.files.length > 0
        ? composePrompt(msg.text, msg.files, { capabilities: this.caps, mcpServers: mcpNames, app: this.app })
        : msg.text;
    this.prompted = true;
    // A leading slash would run an agy slash command; tasks disable those too.
    const safe = /^\s*\//.test(text) ? `User message:\n${text}` : text;
    const p = proc.call('session/prompt', { sessionId: this.agyId, prompt: [{ type: 'text', text: safe }] });
    p.catch(() => undefined);
    t.prompts.add(p);
    t.prompted = true;
  }

  private onUpdate(u: Json): void {
    this.policy.observe(u);
    const t = this.turn;
    if (!t) return;
    if (t.links.length < 20 && t.raw.length < 4096 && u.sessionUpdate !== 'agent_thought_chunk') for (const l of findVerificationUrls(JSON.stringify(u))) if (!t.links.includes(l)) t.links.push(l);
    if (u.sessionUpdate === 'agent_message_chunk') {
      const c = u.content as Json | undefined;
      if (c?.type !== 'text' || typeof c.text !== 'string') return;
      if (t.raw.length < 4096) t.raw += c.text;
      const safe = t.text.push(c.text);
      if (safe) this.events.emit('text.delta', { text: safe }, t.msg.id);
    } else if (u.sessionUpdate === 'tool_call' || u.sessionUpdate === 'tool_call_update') {
      // Only a title and a status: raw arguments and outputs stay inside the gateway.
      this.events.emit('tool', { toolCallId: this.clean(u.toolCallId, 100), kind: this.clean(u.kind, 40), title: this.clean(u.title), status: this.clean(u.status, 40) }, t.msg.id);
    }
  }

  private onPermission(p: Json, d: PermissionDecision): void {
    const call = (p.toolCall ?? {}) as Json;
    const title = this.clean(call.title);
    const t = this.turn;
    if (t && !d.allow && !t.denied) t.denied = { kind: d.kind, reason: d.reason, title };
    this.events.emit('permission', { toolCallId: this.clean(call.toolCallId, 100), title, kind: this.clean(d.kind, 40), decision: d.allow ? 'allowed' : 'denied', reason: d.reason }, t?.msg.id ?? null);
  }

  /** Redact first, truncate after: cutting a secret in half could make it unrecognisable. */
  private clean(v: unknown, max = 500): string {
    if (typeof v !== 'string') return '';
    return v.length > 64 * 1024 ? '[too long]' : this.d.redactor.redact(v).slice(0, max);
  }

  private async emitArtifacts(t: Turn): Promise<number> {
    let n = 0;
    for (const a of await listArtifacts(this.outDir)) {
      const st = await stat(path.join(this.outDir, ...a.name.split('/'))).catch(() => null);
      if (!st) continue;
      const mark = `${st.size}:${st.mtimeMs}`;
      if (this.seen.get(a.name) === mark) continue;
      this.seen.set(a.name, mark);
      const p = publicName(this.d.redactor, a.name);
      this.events.emit('artifact', { name: p.name, mime: a.mime, size: a.size }, t.msg.id, { url: artifactUrl(this.base, p.ref) });
      n++;
    }
    return n;
  }

  artifacts() {
    return listPublic(this.d.redactor, this.outDir, this.base);
  }

  private setState(s: State, reason?: string): void {
    if (this.state === 'closed' || this.state === s) return;
    this.state = s;
    this.events.emit('status', { state: s, queued: this.queue.length, ...(reason ? { reason } : {}) }, this.turn?.msg.id ?? null);
  }

  private assertOpen(): void {
    if (this.closing) throw new SessionError('session_closed', 410, 'session is closed');
  }

  /** Why the session should be closed now, if it should. */
  expired(now = Date.now()): string | null {
    const { cfg } = this.d;
    if (this.closing || this.state === 'starting') return null;
    if (this.detachedAt !== null && now - this.detachedAt >= cfg.disconnectGraceMs) return 'disconnected';
    if (!this.turn && this.queue.length === 0 && now - this.lastActivity >= cfg.sessionIdleMs) return 'idle_timeout';
    return null;
  }

  /**
   * Kills the process tree and drops queued messages. The session's files stay in the file store
   * (until FILES_RETENTION_DAYS) unless `deleteFiles` is set.
   */
  close(reason: string, deleteFiles = false): Promise<void> {
    this.closing ??= this.shutdown(reason, deleteFiles);
    return this.closing;
  }

  private async shutdown(reason: string, deleteFiles: boolean): Promise<void> {
    await Promise.resolve(); // let `closing` be assigned first, so nothing new starts
    if (this.turn && !this.turn.stop) this.turn.stop = 'cancelled';
    this.queue.length = 0;
    await this.proc?.kill();
    for (let i = 0; i < 250 && this.turn; i++) await new Promise((r) => setTimeout(r, 20));
    await this.proc?.kill();
    await this.gwMcp.close();
    this.setState('closed', reason);
    this.onClosed();
    if (deleteFiles || reason === 'start_failed') {
      await rm(this.dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => undefined);
      this.store.forget(this.app);
    }
  }
}

const first = <T>(s: Set<T>): T | undefined => s.values().next().value;

const numbers = (v: unknown): Record<string, number> | null =>
  typeof v === 'object' && v !== null ? (Object.fromEntries(Object.entries(v).filter(([k, x]) => typeof x === 'number' && /^\w{1,40}$/.test(k))) as Record<string, number>) : null;

export class SessionManager {
  private readonly sessions = new Map<string, Session>();
  private timer: NodeJS.Timeout | undefined;
  private shut = false;
  readonly store: FileStore;

  constructor(private readonly d: SessionDeps) {
    const { cfg } = d;
    this.store = d.store ?? new FileStore({ dir: cfg.filesDir, retentionDays: cfg.filesRetentionDays, maxBytesPerApp: cfg.filesMaxBytesPerApp });
    d.slots.onFree(() => {
      for (const s of [...this.sessions.values()]) if (s.waiting) s.pump();
    });
  }

  dirs(): string[] {
    return [...this.sessions.values()].map((s) => s.dir);
  }
  /** True while an open session uses this folder (retention cleanup must leave it alone). */
  hasDir(dir: string): boolean {
    for (const s of this.sessions.values()) if (path.resolve(s.dir) === path.resolve(dir)) return true;
    return false;
  }

  /**
   * Sessions live in memory. Their files stay in the file store; only the old-layout scratch
   * folder under WORKSPACE_DIR is cleared.
   */
  async init(): Promise<void> {
    const dir = path.join(this.d.cfg.workspaceDir, 'sessions');
    await rm(dir, { recursive: true, force: true });
    await mkdir(dir, { recursive: true });
  }

  start(intervalMs = 1000): void {
    this.timer = setInterval(() => this.sweep(), intervalMs);
    this.timer.unref();
  }

  sweep(now = Date.now()): void {
    for (const s of this.sessions.values()) {
      const why = s.expired(now);
      if (why) void s.close(why);
    }
  }

  stats() {
    return { open: this.sessions.size, max: this.d.cfg.maxSessions, maxPerAccount: this.d.cfg.maxSessionsPerAccount };
  }

  countOn(account: string): number {
    return [...this.sessions.values()].filter((s) => s.account === account).length;
  }

  async create(input: CreateSession): Promise<Session> {
    const { cfg, accounts } = this.d;
    const full = (m: string, status = 503) => new SessionError('too_many_sessions', status, m);
    if (this.shut) throw new SessionError('shutting_down', 503, 'the gateway is shutting down');
    if (this.sessions.size >= cfg.maxSessions) throw full('MAX_SESSIONS reached');
    if (this.list(input.ownerId).length >= cfg.maxSessionsPerToken) throw full('MAX_SESSIONS_PER_TOKEN reached', 429);
    const ref = input.account ?? (cfg.accountSelection === 'default' ? cfg.defaultAccount : undefined);
    let account: string;
    if (ref) {
      account = accounts.require(ref).id;
      if (this.countOn(account) >= cfg.maxSessionsPerAccount) throw full('MAX_SESSIONS_PER_ACCOUNT reached for this account');
    } else {
      const usable = accounts.usable();
      if (usable.length === 0) throw accounts.noneUsable();
      const free = usable
        .filter((a) => this.countOn(a.id) < cfg.maxSessionsPerAccount)
        .sort((a, b) => this.countOn(a.id) - this.countOn(b.id) || (a.lastUsedAt ?? '').localeCompare(b.lastUsedAt ?? ''));
      if (!free[0]) throw full('MAX_SESSIONS_PER_ACCOUNT reached for every account');
      account = free[0].id;
    }
    const app = input.app ?? 'local';
    await this.store.assertQuota(app);
    const s: Session = new Session(this.d, input.ownerId, app, this.store, account, input.model ?? cfg.defaultModel ?? null, input.effort ?? null, () => void this.sessions.delete(s.id));
    this.sessions.set(s.id, s);
    try {
      await s.start();
      return s;
    } catch (err) {
      await s.close('start_failed');
      throw err;
    }
  }

  /** Only the owner's sessions exist from the owner's point of view. */
  get(id: string, ownerId: string): Session | undefined {
    const s = this.sessions.get(id);
    return s && s.ownerId === ownerId ? s : undefined;
  }

  list(ownerId: string): Session[] {
    return [...this.sessions.values()].filter((s) => s.ownerId === ownerId);
  }

  async close(): Promise<void> {
    this.shut = true;
    clearInterval(this.timer);
    await Promise.all([...this.sessions.values()].map((s) => s.close('shutdown')));
  }
}
