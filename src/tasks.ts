import { randomUUID } from 'node:crypto';
import { mkdir, readdir, readFile, rm, writeFile, rename } from 'node:fs/promises';
import path from 'node:path';
import { AccountError, type AccountRegistry } from './accounts.js';
import { resolveAppCapabilities, type AppCapabilities } from './capabilities.js';
import { createRedactor, type Config } from './config.js';
import { GATEWAY_MCP_NAME } from './gw-mcp.js';
import { McpStore } from './mcp-store.js';
import { listPublic, type PublicArtifact } from './artifacts.js';
import type { Redactor } from './redact.js';
import type { Runner, RunResult } from './runner.js';
import { listArtifacts } from './files.js';
import { Slots } from './slots.js';
import { FileStore } from './store.js';
import { DEFAULT_VERIFICATION_MESSAGE, findVerificationUrls, isVerificationReply, isVerificationUrl, mentionsVerification, scanAgyLogs, snapshotAgyLogs, VERIFICATION_CODE } from './verification.js';

export type TaskStatus = 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled';
const ACTIVE: ReadonlySet<TaskStatus> = new Set(['queued', 'running']);

export type InputFile = { name: string; mime: string; data: Buffer };

export type TaskRecord = {
  id: string;
  ownerId: string;
  /** App folder in the file store (token name, or token-<id>). */
  app?: string;
  /** Run folder relative to the app folder: tasks/<YYYY-MM-DD>/<id>. Absent: old /workspace layout. */
  folder?: string;
  status: TaskStatus;
  mode: 'sync' | 'async';
  /** agy account the task runs as; null while an unpinned (round-robin) task waits in the queue. */
  account: string | null;
  accountPinned: boolean;
  model: string | null;
  effort: string | null;
  timeoutSec: number;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  inputs: { name: string; mime: string; size: number }[];
  output: {
    text: string;
    agyStatus: string | null;
    conversationId: string | null;
    usage: Record<string, number> | null;
    durationSeconds: number | null;
  } | null;
  /** verificationUrl: Google's link to verify the account (code account_verification_required). */
  error: { code: string; message: string; detail?: string; verificationUrl?: string | null } | null;
};

export type CreateTaskInput = {
  ownerId: string;
  /** App folder of the caller (default "local"). */
  app?: string;
  prompt: string;
  files: InputFile[];
  model?: string;
  effort?: string;
  timeoutSec?: number;
  mode: 'sync' | 'async';
  /** Account id or email. Omitted: DEFAULT_ACCOUNT or round-robin, per ACCOUNT_SELECTION. */
  account?: string;
};

export class QueueFullError extends Error {}

type Live = { abort: AbortController; done: Promise<void>; resolveDone: () => void };

const ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const isTaskId = (id: string) => ID_RE.test(id);


export class TaskManager {
  private readonly tasks = new Map<string, TaskRecord>();
  private readonly prompts = new Map<string, string>();
  private readonly live = new Map<string, Live>();
  private readonly queue: string[] = [];
  private rrCursor = '';
  private cleanupTimer: NodeJS.Timeout | undefined;
  readonly slots: Slots;
  readonly redactor: Redactor;
  readonly store: FileStore;
  readonly mcpStore: McpStore;

  constructor(
    private readonly cfg: Config,
    private readonly runner: Runner,
    private readonly accounts: AccountRegistry,
    private readonly log: { warn: (o: object, msg: string) => void; info: (o: object, msg: string) => void } = console as never,
    shared: { slots?: Slots; redactor?: Redactor; store?: FileStore; mcpStore?: McpStore } = {},
  ) {
    this.slots = shared.slots ?? new Slots(cfg.maxConcurrency, cfg.maxConcurrencyPerAccount);
    this.store = shared.store ?? new FileStore({ dir: cfg.filesDir, retentionDays: cfg.filesRetentionDays, maxBytesPerApp: cfg.filesMaxBytesPerApp });
    this.redactor = shared.redactor ?? createRedactor(cfg);
    this.mcpStore = shared.mcpStore ?? new McpStore({ file: path.join(this.store.metaDir, 'mcp-servers.json'), envServers: cfg.capabilities.mcpServers, redactor: this.redactor });
    this.slots.onFree(() => this.pump());
  }

  private get running(): number {
    return this.slots.running;
  }

  /** Old layout (before the file store): run folders and records under WORKSPACE_DIR. */
  get tasksDir() {
    return path.join(this.cfg.workspaceDir, 'tasks');
  }
  private get legacyMetaDir() {
    return path.join(this.cfg.workspaceDir, 'meta');
  }
  /** Task records live with the files, so they survive a redeploy as well. */
  get metaDir() {
    return path.join(this.store.metaDir, 'tasks');
  }
  taskDir(id: string) {
    const rec = this.tasks.get(id);
    if (rec?.app && rec.folder) return path.join(this.store.appDir(rec.app), ...rec.folder.split('/'));
    return path.join(this.tasksDir, id);
  }
  /** Run folders of tasks that are queued or running. */
  activeDirs(): string[] {
    return [...this.live.keys()].map((id) => this.taskDir(id));
  }
  /** True while a task uses this run folder (retention cleanup must leave it alone). */
  isActiveDir(dir: string): boolean {
    for (const id of this.live.keys()) if (path.resolve(this.taskDir(id)) === path.resolve(dir)) return true;
    return false;
  }
  outDir(id: string) {
    return path.join(this.taskDir(id), 'out');
  }

  stats() {
    return { running: this.running, queued: this.queue.length, maxConcurrency: this.cfg.maxConcurrency, maxConcurrencyPerAccount: this.cfg.maxConcurrencyPerAccount };
  }

  /** Running work (tasks and session turns) and queued (pinned) task counts per account. */
  accountLoad(id: string): { running: number; queued: number } {
    let queued = 0;
    for (const t of this.queue) if (this.tasks.get(t)?.account === id) queued++;
    return { running: this.slots.runningOn(id), queued };
  }

  /** Resolves which account a new task is pinned to (null = any, chosen at dispatch). */
  private resolveAccount(ref: string | undefined): { account: string | null; pinned: boolean } {
    if (ref) return { account: this.accounts.require(ref).id, pinned: true };
    if (this.cfg.accountSelection === 'default') {
      return { account: this.accounts.require(this.cfg.defaultAccount!).id, pinned: true };
    }
    if (this.accounts.usable().length === 0) {
      throw this.accounts.noneUsable();
    }
    return { account: null, pinned: false };
  }

  async init(): Promise<void> {
    await mkdir(this.metaDir, { recursive: true });
    await this.mcpStore.init();
    // Restore finished tasks from disk; tasks that were active when the gateway died are failed.
    const files: string[] = [];
    for (const dir of [this.legacyMetaDir, this.metaDir]) {
      for (const f of await readdir(dir).catch(() => [] as string[])) if (f.endsWith('.json')) files.push(path.join(dir, f));
    }
    for (const file of files) {
      try {
        const rec = JSON.parse(await readFile(file, 'utf8')) as TaskRecord;
        if (!isTaskId(rec.id)) continue;
        if (ACTIVE.has(rec.status)) {
          rec.status = 'failed';
          rec.finishedAt = new Date().toISOString();
          rec.error = { code: 'gateway_restarted', message: 'the gateway restarted while this task was active' };
          await this.persist(rec);
        }
        this.tasks.set(rec.id, rec);
      } catch {
        // Ignore unreadable metadata; TTL cleanup removes it eventually.
      }
    }
  }

  startCleanup(): void {
    this.cleanupTimer = setInterval(() => void this.cleanup(), this.cfg.cleanupIntervalMs);
    this.cleanupTimer.unref();
  }

  async close(): Promise<void> {
    if (this.cleanupTimer) clearInterval(this.cleanupTimer);
    const queued = this.queue.splice(0);
    for (const id of queued) {
      const rec = this.tasks.get(id);
      if (rec) await this.finish(rec, 'cancelled', null, { code: 'shutdown', message: 'the gateway shut down before the task started' });
    }
    const pending = [...this.live.values()];
    for (const l of pending) l.abort.abort();
    await Promise.all(pending.map((l) => l.done));
  }

  async create(input: CreateTaskInput): Promise<TaskRecord> {
    if (this.queue.length >= this.cfg.maxQueue && this.running >= this.cfg.maxConcurrency) {
      throw new QueueFullError('task queue is full');
    }
    const { account, pinned } = this.resolveAccount(input.account);
    const app = input.app ?? 'local';
    const bytes = input.files.reduce((n, f) => n + f.data.length, 0);
    await this.store.assertQuota(app, bytes);
    const id = randomUUID();
    const dir = this.store.taskDir(app, id);
    await this.store.prepareRun(app, dir);
    for (const f of input.files) {
      await writeFile(path.join(dir, 'in', f.name), f.data, { flag: 'wx' });
    }
    this.store.added(app, bytes);
    const rec: TaskRecord = {
      id,
      ownerId: input.ownerId,
      app,
      folder: path.relative(this.store.appDir(app), dir).split(path.sep).join('/'),
      status: 'queued',
      mode: input.mode,
      account,
      accountPinned: pinned,
      model: input.model ?? this.cfg.defaultModel ?? null,
      effort: input.effort ?? null,
      timeoutSec: Math.min(input.timeoutSec ?? this.cfg.defaultTimeoutSec, this.cfg.maxTimeoutSec),
      createdAt: new Date().toISOString(),
      startedAt: null,
      finishedAt: null,
      inputs: input.files.map((f) => ({ name: f.name, mime: f.mime, size: f.data.length })),
      output: null,
      error: null,
    };
    this.tasks.set(id, rec);
    this.prompts.set(id, input.prompt);
    let resolveDone!: () => void;
    const done = new Promise<void>((r) => (resolveDone = r));
    this.live.set(id, { abort: new AbortController(), done, resolveDone });
    await this.persist(rec);
    this.queue.push(id);
    this.pump();
    return rec;
  }

  /** Returns the task only if it belongs to `ownerId` (other owners get "not found"). */
  get(id: string, ownerId: string): TaskRecord | undefined {
    const rec = this.tasks.get(id);
    return rec && rec.ownerId === ownerId ? rec : undefined;
  }

  async wait(id: string): Promise<void> {
    await this.live.get(id)?.done;
  }

  /** Artifact list with redacted names (names that needed redaction get an opaque alias). */
  artifacts(id: string): Promise<PublicArtifact[]> {
    return listPublic(this.redactor, this.outDir(id), `/v1/tasks/${id}`);
  }

  /** Cancels an active task and waits until its process tree is gone. Returns true if it was active. */
  async cancel(id: string): Promise<boolean> {
    const rec = this.tasks.get(id);
    const l = this.live.get(id);
    if (!rec || !l || !ACTIVE.has(rec.status)) return false;
    const qi = this.queue.indexOf(id);
    if (qi >= 0) {
      this.queue.splice(qi, 1);
      await this.finish(rec, 'cancelled', null, { code: 'cancelled', message: 'cancelled by client' });
      return true;
    }
    l.abort.abort();
    await l.done;
    return true;
  }

  async remove(id: string): Promise<void> {
    const rec = this.tasks.get(id);
    await this.cancel(id);
    await rm(this.taskDir(id), { recursive: true, force: true });
    if (rec?.app) this.store.forget(rec.app);
    this.tasks.delete(id);
    this.prompts.delete(id);
    await rm(path.join(this.metaDir, `${id}.json`), { force: true });
    await rm(path.join(this.legacyMetaDir, `${id}.json`), { force: true });
  }

  /**
   * Forgets finished tasks older than TASK_TTL_SEC (by finish time, or creation time as fallback).
   * Their files stay in the file store until FILES_RETENTION_DAYS; old-layout tasks (no app folder)
   * are removed with their files as before.
   */
  async cleanup(now = Date.now()): Promise<number> {
    let removed = 0;
    for (const rec of [...this.tasks.values()]) {
      if (ACTIVE.has(rec.status)) continue;
      const t = Date.parse(rec.finishedAt ?? rec.createdAt);
      if (now - t >= this.cfg.taskTtlMs) {
        if (rec.app && rec.folder) {
          this.tasks.delete(rec.id);
          this.prompts.delete(rec.id);
          await rm(path.join(this.metaDir, rec.id + '.json'), { force: true });
          await rm(path.join(this.legacyMetaDir, rec.id + '.json'), { force: true });
        } else await this.remove(rec.id);
        removed++;
      }
    }
    // Orphan workspaces without a record (e.g. a crash mid-create).
    try {
      for (const d of await readdir(this.tasksDir)) {
        if (!this.tasks.has(d) && isTaskId(d)) {
          await rm(this.taskDir(d), { recursive: true, force: true });
          removed++;
        }
      }
    } catch {
      // tasks dir missing: nothing to do
    }
    if (removed > 0) this.log.info({ removed }, 'ttl cleanup');
    return removed;
  }

  /**
   * Starts queued tasks while there is global capacity. A task only starts when its account has a
   * free slot; tasks behind a busy account are skipped (no head-of-line blocking). Unpinned tasks
   * take the next signed-in account with capacity, round-robin.
   */
  private pump(): void {
    for (let i = 0; i < this.queue.length && this.running < this.slots.max; ) {
      const id = this.queue[i]!;
      const rec = this.tasks.get(id)!;
      let account: string | null;
      if (rec.accountPinned) {
        const acc = rec.account ? this.accounts.get(rec.account) : undefined;
        if (!acc || acc.loggedIn === false) {
          this.queue.splice(i, 1);
          void this.finish(rec, 'failed', null, { code: 'account_logged_out', message: `account "${rec.account}" is no longer available` });
          continue;
        }
        if (acc.verification) {
          this.queue.splice(i, 1);
          void this.finish(rec, 'failed', null, { code: VERIFICATION_CODE, message: acc.verification.message, verificationUrl: acc.verification.url });
          continue;
        }
        account = this.hasCapacity(acc.id) ? acc.id : null;
      } else {
        if (this.accounts.usable().length === 0) {
          this.queue.splice(i, 1);
          const e = this.accounts.noneUsable();
          const verificationUrl = 'verification' in e ? e.verification.url : undefined;
          void this.finish(rec, 'failed', null, { code: e.code, message: e.message, ...(verificationUrl !== undefined ? { verificationUrl } : {}) });
          continue;
        }
        account = this.pickRoundRobin();
      }
      if (!account) {
        i++;
        continue;
      }
      if (!this.slots.tryAcquire(account)) {
        i++;
        continue;
      }
      this.queue.splice(i, 1);
      rec.account = account;
      this.accounts.markUsed(account);
      // release() wakes every waiter (this pump included) through Slots.onFree.
      void this.execute(id, account).finally(() => this.slots.release(account));
    }
  }

  private hasCapacity(account: string): boolean {
    return this.slots.free(account);
  }

  private pickRoundRobin(): string | null {
    const ids = this.accounts.usable().map((a) => a.id);
    if (ids.length === 0) return null;
    const start = Math.max(0, ids.findIndex((x) => x > this.rrCursor));
    for (let k = 0; k < ids.length; k++) {
      const id = ids[(start + k) % ids.length]!;
      if (this.hasCapacity(id)) {
        this.rrCursor = id;
        return id;
      }
    }
    return null;
  }

  private async execute(id: string, account: string): Promise<void> {
    const rec = this.tasks.get(id)!;
    const l = this.live.get(id)!;
    const prompt = this.prompts.get(id) ?? '';
    rec.status = 'running';
    rec.startedAt = new Date().toISOString();
    await this.persist(rec);

    const app = rec.app ?? 'local';
    const resolved = resolveAppCapabilities(this.cfg.capabilities, app, this.mcpStore.configs());
    const mcpNames = [
      ...(resolved.capabilities.files || resolved.capabilities.web || resolved.capabilities.mcp ? [GATEWAY_MCP_NAME] : []),
      ...resolved.mcpServers.map((s) => s.name),
    ];
    const promptRules: PromptRules = { capabilities: resolved.capabilities, mcpServers: mcpNames, app };

    const logSnap = await snapshotAgyLogs(this.accounts.homeOf(account)).catch(() => new Map<string, number>());
    let result: RunResult;
    try {
      result = await this.runner({
        args: this.buildArgs(rec, prompt, promptRules),
        app,
        mcpStore: this.mcpStore,
        task: {
          // A leading slash would run an agy slash command (the print engine disables those).
          prompt: composePrompt(/^\s*\//.test(prompt) ? `User message:\n${prompt}` : prompt, rec.inputs, promptRules),
          ...(rec.model ? { model: rec.model } : {}),
          ...(rec.effort ? { effort: rec.effort } : {}),
        },
        cwd: this.taskDir(id),
        env: this.accounts.envFor(account),
        timeoutMs: rec.timeoutSec * 1000,
        signal: l.abort.signal,
      });
    } catch (err) {
      await this.finish(rec, 'failed', null, { code: 'runner_error', message: (err as Error).message });
      return;
    }
    // agy may have refreshed its tokens during the run: learn the current values before redacting.
    await this.accounts.syncSecrets(this.redactor).catch(() => undefined);
    const parsed = parseAgyJson(result.stdout);
    const output = parsed
      ? {
          text: typeof parsed.response === 'string' ? parsed.response : '',
          agyStatus: typeof parsed.status === 'string' ? parsed.status : null,
          conversationId: typeof parsed.conversation_id === 'string' ? parsed.conversation_id : null,
          usage: isRecord(parsed.usage) ? (parsed.usage as Record<string, number>) : null,
          durationSeconds: typeof parsed.duration_seconds === 'number' ? parsed.duration_seconds : null,
        }
      : { text: result.stdout.trim(), agyStatus: null, conversationId: null, usage: null, durationSeconds: null };

    const detail = tail(result.stderr);
    const perms = Array.isArray(parsed?.permissions) ? (parsed.permissions as { kind?: unknown; title?: unknown; decision?: unknown; reason?: unknown }[]) : [];
    for (const p of perms) {
      // Redacted: titles carry paths and arguments.
      this.log.info({ taskId: rec.id, account, kind: String(p.kind), decision: String(p.decision), reason: String(p.reason), title: this.redactor.redact(String(p.title ?? '')).slice(0, 200) }, 'agy permission request');
    }
    const deniedTool = perms.find((p) => p.decision === 'denied');
    if (!result.cancelled && !result.timedOut && result.exitCode !== 0 && SIGN_IN_RE.test(`${result.stderr}
${output.text}`)) {
      this.accounts.markLoggedOut(account);
    }
    const blocked = !result.cancelled && !result.timedOut && (isVerificationReply(output.text) || (output.agyStatus !== null && output.agyStatus !== 'SUCCESS' && mentionsVerification(`${parsed?.error ?? ''}\n${result.stderr}`)));
    if (blocked) {
      // Google's eligibility block: agy answers with just "⚠ Verification Required" and SUCCESS.
      const fromRun = Array.isArray(parsed?.verification_urls) ? (parsed.verification_urls as unknown[]).filter((u): u is string => typeof u === 'string') : [];
      const logs = await scanAgyLogs(this.accounts.homeOf(account), logSnap).catch(() => ({ urls: [], message: null }));
      const url = [...logs.urls, ...fromRun, ...findVerificationUrls(`${result.stdout}\n${result.stderr}`)].find(isVerificationUrl) ?? null;
      const v = await this.accounts.markVerificationRequired(account, { message: logs.message, url });
      this.log.warn({ taskId: rec.id, account, link: url !== null }, 'account needs verification with Google');
      await this.finish(rec, 'failed', output, { code: VERIFICATION_CODE, message: v?.message ?? DEFAULT_VERIFICATION_MESSAGE, verificationUrl: url });
    } else if (result.cancelled) {
      await this.finish(rec, 'cancelled', output, { code: 'cancelled', message: 'cancelled by client' });
    } else if (result.timedOut) {
      await this.finish(rec, 'failed', output, { code: 'timeout', message: `agy exceeded the ${rec.timeoutSec}s timeout and was killed` });
    } else if (result.exitCode !== 0 || (output.agyStatus && output.agyStatus !== 'SUCCESS')) {
      const agyError = parsed && typeof parsed.error === 'string' ? parsed.error : undefined;
      await this.finish(rec, 'failed', output, {
        code: 'agy_failed',
        message: agyError || `agy exited with code ${result.exitCode ?? result.signal}`,
        ...(detail ? { detail } : {}),
      });
    } else if (deniedTool && !output.text.trim() && (await listArtifacts(path.join(this.taskDir(id), 'out')).catch(() => [])).length === 0) {
      // agy wanted a tool the gateway refused and then gave up: no answer, no file. Not a success.
      await this.finish(rec, 'failed', output, {
        code: 'tool_denied',
        message: `agy ended without an answer or a file after the gateway denied a tool (${String(deniedTool.kind)}: ${String(deniedTool.reason)})`,
        detail: String(deniedTool.title ?? ''),
      });
    } else {
      await this.finish(rec, 'succeeded', output, null);
    }
  }

  private buildArgs(rec: TaskRecord, prompt: string, rules: PromptRules = {}): string[] {
    const args = ['-p', composePrompt(prompt, rec.inputs, rules), '--output-format', 'json', '--disable-slash-commands'];
    if (rec.model) args.push('--model', rec.model);
    if (rec.effort) args.push('--effort', rec.effort);
    if (this.cfg.skipPermissions) args.push('--dangerously-skip-permissions');
    return args;
  }

  /** Everything agy produced is redacted here, before it is stored or returned. */
  private async finish(rec: TaskRecord, status: TaskStatus, output: TaskRecord['output'], error: TaskRecord['error']) {
    rec.status = status;
    rec.output = output && this.redactor.deep(output);
    rec.error = error && this.redactor.deep(error, { safe: isVerificationUrl });
    rec.finishedAt = new Date().toISOString();
    this.prompts.delete(rec.id);
    await this.persist(rec).catch((err) => this.log.warn({ taskId: rec.id, err: (err as Error).message }, 'persist failed'));
    const l = this.live.get(rec.id);
    this.live.delete(rec.id);
    l?.resolveDone();
  }

  private async persist(rec: TaskRecord): Promise<void> {
    const file = path.join(this.metaDir, `${rec.id}.json`);
    const tmp = `${file}.${process.pid}.tmp`;
    await writeFile(tmp, JSON.stringify(rec));
    await rename(tmp, file);
  }
}

export type PromptRules = {
  capabilities?: AppCapabilities;
  mcpServers?: string[];
  /** Calling app name; used to tell the user which env var enables MCP management when it is off. */
  app?: string;
};

/** Wraps the client's prompt with instructions about the task workspace layout and enabled tools. */
export function composePrompt(prompt: string, inputs: { name: string }[], rules: PromptRules = {}): string {
  const caps = rules.capabilities ?? { files: false, mcp: false, mcpManage: false, web: false, shell: false };
  const externalMcp = (rules.mcpServers ?? []).filter((n) => n !== GATEWAY_MCP_NAME);
  const mcpRules: string[] = [];
  if (externalMcp.length > 0) {
    mcpRules.push(`- Configured MCP servers available: ${externalMcp.join(', ')}.`);
  }
  if (caps.mcpManage) {
    mcpRules.push(
      '- MCP self-management: you can inspect, test, call, add, update, enable/disable, and remove your app\'s MCP servers using mcp_list, mcp_get, mcp_test, mcp_call, mcp_add (alias mcp_create), mcp_update, mcp_enable, mcp_disable, and mcp_remove (never edit ~/.gemini/config/mcp_config.json or run `agy mcp` in shell).',
    );
  } else if (caps.mcp) {
    mcpRules.push('- MCP tools: you can inspect, test, and call configured MCP servers for this app using mcp_list, mcp_get, mcp_test, and mcp_call. Adding/removing servers is not enabled for this app (operator: add it to AGY_TOOL_MCP_MANAGE_APPS).');
  } else {
    mcpRules.push(
      `- MCP tools (mcp_list, mcp_add, ...) are NOT enabled for this app${rules.app ? ` ("${rules.app}")` : ''}. If asked to set up an MCP server, tell the user the gateway operator must add the app name to AGY_TOOL_MCP_APPS and AGY_TOOL_MCP_MANAGE_APPS and redeploy; do not try shell or config files.`,
    );
  }
  const lines = [
    prompt.trim(),
    '',
    '---',
    'File rules (from the gateway):',
    inputs.length > 0
      ? `- Inputs (read-only): ${inputs.map((f) => `in/${f.name}`).join(', ')}. Reference files (read-only): ./library/.`
      : '- Inputs are in ./in/, reference files in ./library/ (both read-only).',
    caps.files
      ? '- File management: you may list, create folders, copy, rename/move, and delete files ONLY inside ./in/ and ./out/ (using file_list, file_mkdir, file_copy, file_move, file_delete). Never modify ./library/ (read-only) or anything outside this run folder.'
      : '- Deleting/moving files outside or in ./library/ is blocked; write only into ./out/ (or ./in/).',
    caps.web
      ? '- Web access: you may fetch public HTTP(S) URLs using web_fetch (prefer web_fetch over curl; internal/private/localhost/Docker-network targets are blocked) and search the web when available.'
      : '- Web access is blocked.',
    caps.shell
      ? '- Shell: only constrained commands (ls, cat, head, tail, grep, wc, and rm/mv/cp/mkdir limited to ./in/ and ./out/) are allowed inside the run folder. Sudo, package installs, piping/chaining, and outside paths are blocked.'
      : '- There is no shell: running commands (ls, cat, python, git, curl, …) and installs are blocked. Never run a command to look around. Answer the message directly; open a file with your file-read tool only when the message refers to it.',
    ...mcpRules,
    '- Write every result file only into ./out/, never anywhere else. Clear descriptive names: lowercase, hyphens, no spaces, correct extension (e.g. out/sales-summary-2026-11.pdf).',
    '- If you wrote files to ./out/, end your reply with their list.',
  ];
  return lines.join('\n');
}

export function parseAgyJson(stdout: string): Record<string, unknown> | null {
  const trimmed = stdout.trim();
  if (!trimmed) return null;
  const candidates = [trimmed, ...trimmed.split('\n').reverse()];
  for (const c of candidates) {
    try {
      const v = JSON.parse(c.trim());
      if (isRecord(v) && ('response' in v || 'status' in v)) return v;
    } catch {
      // try next
    }
  }
  return null;
}

/** agy's message when an account has no valid session (seen from `agy models` when signed out). */
const SIGN_IN_RE = /please sign in|not signed in|sign in to/i;

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function tail(s: string, n = 2000): string {
  const t = s.trim();
  return t.length > n ? `…${t.slice(-n)}` : t;
}

