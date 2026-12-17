import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import type { McpStore } from './mcp-store.js';
import { createRunTmp, killTree, reapTagged, RUN_ENV } from './proc.js';

export type RunRequest = {
  /** Command line for `agy -p` (print engine). */
  args: string[];
  /** The same request in structured form (ACP engine). */
  task?: { prompt: string; model?: string; effort?: string };
  /** Calling app name (determines capabilities and MCP servers). */
  app?: string;
  /** Runtime MCP store for this gateway instance (ACP engine). */
  mcpStore?: McpStore;
  cwd: string;
  env: NodeJS.ProcessEnv;
  timeoutMs: number;
  signal: AbortSignal;
};

export type RunResult = {
  exitCode: number | null;
  signal: string | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  cancelled: boolean;
};

/** Runs one agy invocation. Swappable so tests can mock agy. */
export type Runner = (req: RunRequest) => Promise<RunResult>;

const MAX_CAPTURE = 4 * 1024 * 1024;

/**
 * Spawns `command [...prefixArgs, ...args]` in its own process group and kills the whole tree on
 * timeout or abort: SIGTERM to the group, then SIGKILL after `killGraceMs`. On Windows (dev only)
 * it uses `taskkill /T /F`.
 */
export function spawnRunner(command: string, prefixArgs: string[] = [], killGraceMs = 5000): Runner {
  return (req) =>
    new Promise<RunResult>((resolve) => {
      const runId = randomUUID();
      // agy writes into its temp dir without asking: give it a private one (see createRunTmp).
      const tmp = createRunTmp(runId);
      const child = spawn(command, [...prefixArgs, ...req.args], {
        cwd: req.cwd,
        env: { ...req.env, ...tmp.env, [RUN_ENV]: runId },
        stdio: ['ignore', 'pipe', 'pipe'],
        detached: process.platform !== 'win32',
        windowsHide: true,
      });

      let stdout = '';
      let stderr = '';
      let timedOut = false;
      let cancelled = false;
      let settled = false;
      let killTimer: NodeJS.Timeout | undefined;

      child.stdout!.setEncoding('utf8').on('data', (d: string) => {
        if (stdout.length < MAX_CAPTURE) stdout += d;
      });
      child.stderr!.setEncoding('utf8').on('data', (d: string) => {
        if (stderr.length < MAX_CAPTURE) stderr = (stderr + d).slice(-64 * 1024);
      });

      const stop = () => {
        killTree(child, 'SIGTERM', runId);
        killTimer = setTimeout(() => killTree(child, 'SIGKILL', runId), killGraceMs);
        killTimer.unref();
      };

      const timer = setTimeout(() => {
        timedOut = true;
        stop();
      }, req.timeoutMs);

      const onAbort = () => {
        cancelled = true;
        stop();
      };
      if (req.signal.aborted) onAbort();
      else req.signal.addEventListener('abort', onAbort, { once: true });

      const finish = (exitCode: number | null, signal: string | null, err?: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        req.signal.removeEventListener('abort', onAbort);
        reapTagged(runId);
        tmp.remove();
        if (killTimer) clearTimeout(killTimer);
        if (err) stderr += `\n[gateway] failed to start agy: ${err.message}`;
        resolve({ exitCode, signal, stdout, stderr, timedOut, cancelled });
      };

      child.on('error', (err) => finish(null, null, err));
      // Once the leader exits, reap anything it left behind in its process group (orphans could
      // otherwise hold the stdio pipes open forever and keep running outside our limits).
      child.on('exit', () => {
        if (process.platform !== 'win32') killTree(child, 'SIGKILL', runId);
      });
      child.on('close', (code, sig) => finish(code, sig));
    });
}
