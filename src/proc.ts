import { spawnSync, type ChildProcess } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';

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
