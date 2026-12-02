import { spawnSync, type ChildProcess } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

/** Every agy process tree carries this environment variable with a unique value. */
export const RUN_ENV = 'AGYGW_RUN_ID';

/**
 * PIDs of processes whose environment carries `runId`. Finds descendants that left the process
 * group (setsid/daemonised), which a group kill cannot reach. Linux only.
 */
export function taggedPids(runId: string, procRoot = '/proc'): number[] {
  const needle = Buffer.from(`${RUN_ENV}=${runId}\0`);
  const out: number[] = [];
  let entries: string[];
  try {
    entries = readdirSync(procRoot);
  } catch {
    return out;
  }
  for (const e of entries) {
    if (!/^\d+$/.test(e) || Number(e) === process.pid) continue;
    try {
      if (readFileSync(`${procRoot}/${e}/environ`).includes(needle)) out.push(Number(e));
    } catch {
      // gone, or not ours
    }
  }
  return out;
}

/** Signals the whole tree: process group, plus every tagged process on Linux. */
export function killTree(child: ChildProcess, sig: NodeJS.Signals, runId?: string): void {
  if (child.pid !== undefined) {
    if (process.platform === 'win32') {
      spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
    } else {
      try {
        process.kill(-child.pid, sig);
      } catch {
        // already gone
      }
    }
  }
  if (runId) reapTagged(runId, sig);
}

export function reapTagged(runId: string, sig: NodeJS.Signals = 'SIGKILL'): void {
  if (process.platform !== 'linux') return;
  // Repeat: a process may fork between listing and killing.
  for (let i = 0; i < 5; i++) {
    const pids = taggedPids(runId);
    if (pids.length === 0) return;
    for (const pid of pids) {
      try {
        process.kill(pid, sig);
      } catch {
        // already gone
      }
    }
    if (sig !== 'SIGKILL') return;
  }
}

/** Prefix of the private temp folder each agy process gets (under the gateway's own temp dir). */
const RUN_TMP_PREFIX = 'agygw-run-';

/**
 * A private temp folder for one agy process, and the env that points agy at it.
 *
 * agy writes into its temp dir (os.TempDir(): $TMPDIR, else /tmp) WITHOUT asking for permission,
 * so with the default env the AI could write to the container's shared /tmp past the gateway's
 * policy (seen live: a write to /tmp/x.txt completed with no permission request). With TMPDIR set
 * to a fresh 0700 folder per process, those unasked writes land in a scratch folder that no other
 * run sees and that is deleted when the process ends, while /tmp itself goes back to asking (and
 * is denied by the policy).
 */
export function createRunTmp(runId: string, base = tmpdir()): { dir: string; env: NodeJS.ProcessEnv; remove: () => void } {
  const dir = path.join(base, RUN_TMP_PREFIX + runId);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return {
    dir,
    env: { TMPDIR: dir, TMP: dir, TEMP: dir },
    remove: () => {
      try {
        rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
      } catch {
        // best effort; sweepRunTmp() catches leftovers on the next start
      }
    },
  };
}

/** Removes run temp folders left behind by a previous gateway process (crash, kill -9). */
export function sweepRunTmp(base = tmpdir()): number {
  let n = 0;
  let entries: string[];
  try {
    entries = readdirSync(base);
  } catch {
    return 0;
  }
  for (const e of entries) {
    if (!e.startsWith(RUN_TMP_PREFIX)) continue;
    try {
      rmSync(path.join(base, e), { recursive: true, force: true });
      n++;
    } catch {
      // in use or not ours
    }
  }
  return n;
}
