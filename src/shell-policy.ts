import path from 'node:path';
import { resolveReadablePath, resolveWritablePath } from './path-guard.js';
import { validatePublicUrl, type LookupFn } from './ssrf.js';

export const DEFAULT_SHELL_ALLOWLIST = ['ls', 'cat', 'head', 'tail', 'grep', 'wc', 'rm', 'mv', 'cp', 'mkdir', 'curl', 'wget'] as const;

const FORBIDDEN_SHELL_META = /[;&|`$<>(){}\n\r\0!~]/;
const FORBIDDEN_COMMANDS = new Set([
  'sudo', 'su', 'doas', 'apt', 'apt-get', 'dpkg', 'npm', 'npx', 'yarn', 'pnpm',
  'pip', 'pip3', 'apk', 'yum', 'dnf', 'brew', 'gem', 'cargo', 'go',
  'sh', 'bash', 'dash', 'zsh', 'fish', 'ksh', 'csh', 'pwsh', 'powershell', 'cmd', 'cmd.exe',
  'python', 'python3', 'node', 'perl', 'ruby', 'php', 'env', 'xargs', 'find', 'chmod', 'chown', 'ln',
]);

export type ShellCheckOptions = {
  root: string;
  writable?: string[];
  readOnly?: string[];
  allowlist?: string[];
  allowFiles: boolean;
  allowWeb: boolean;
  blockedHosts?: string[];
  lookup?: LookupFn;
};

export type ShellCheckResult = { allow: boolean; reason: string; command?: string; paths?: string[] };

/**
 * Splits a shell command line into tokens without invoking a shell.
 * Rejects command chaining, pipes, redirections, subshells, and variable/command substitution.
 */
export function splitShellArgs(raw: string): string[] | null {
  const s = raw.trim();
  if (!s || /[\r\n\0]/.test(s)) return null;
  const out: string[] = [];
  let cur = '';
  let inToken = false;
  let quote: '' | "'" | '"' = '';

  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (quote === "'") {
      if (c === "'") quote = '';
      else cur += c;
      continue;
    }
    if (quote === '"') {
      if (c === '"') {
        quote = '';
      } else if (c === '\\') {
        const next = s[i + 1];
        if (next === undefined) return null;
        if (next === '"' || next === '\\') {
          cur += next;
          i++;
        } else {
          cur += c;
        }
      } else if (c === '$' || c === '`' || c === '!') {
        return null;
      } else {
        cur += c;
      }
      continue;
    }
    if (c === ' ' || c === '\t') {
      if (inToken) {
        out.push(cur);
        cur = '';
        inToken = false;
      }
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      inToken = true;
      continue;
    }
    if (FORBIDDEN_SHELL_META.test(c) || c === '\\') return null;
    cur += c;
    inToken = true;
  }
  if (quote !== '') return null;
  if (inToken) out.push(cur);
  return out.length > 0 ? out : null;
}

const READ_COMMANDS = new Set(['ls', 'cat', 'head', 'tail', 'grep', 'wc']);
const FILE_COMMANDS = new Set(['rm', 'mv', 'cp', 'mkdir']);
const NET_COMMANDS = new Set(['curl', 'wget']);

/** Validates a shell command against the gateway's constrained allowlist, workspace paths, and SSRF policy. */
export async function validateShellCommand(rawCommand: string, opts: ShellCheckOptions): Promise<ShellCheckResult> {
  const tokens = splitShellArgs(rawCommand);
  if (!tokens) return { allow: false, reason: 'shell metacharacters, chaining, redirections, or malformed quotes are not allowed' };

  const rawBin = tokens[0]!;
  let cmd = rawBin;
  if (rawBin.includes('/') || rawBin.includes('\\')) {
    if (!/^\/(?:usr\/)?bin\/[a-z0-9._-]+$/i.test(rawBin)) {
      return { allow: false, reason: `command path "${rawBin}" is not allowed` };
    }
    cmd = path.posix.basename(rawBin);
  }
  const lower = cmd.toLowerCase();
  if (FORBIDDEN_COMMANDS.has(lower)) {
    return { allow: false, reason: `command "${lower}" is not allowed` };
  }
  const allowlist = new Set((opts.allowlist ?? [...DEFAULT_SHELL_ALLOWLIST]).map((x) => x.toLowerCase()));
  if (!allowlist.has(lower)) {
    return { allow: false, reason: `command "${lower}" is not in the allowlist` };
  }

  const args = tokens.slice(1);
  const writable = opts.writable ?? ['in', 'out'];
  const readOnly = opts.readOnly ?? [path.join(opts.root, 'library')];

  if (READ_COMMANDS.has(lower)) {
    return checkReadCommand(lower, args, opts.root, readOnly);
  }
  if (FILE_COMMANDS.has(lower)) {
    if (!opts.allowFiles) return { allow: false, reason: 'capability "files" is disabled for this app' };
    return checkFileCommand(lower, args, opts.root, writable, readOnly);
  }
  if (NET_COMMANDS.has(lower)) {
    if (!opts.allowWeb) return { allow: false, reason: 'capability "web" is disabled for this app' };
    return checkNetCommand(lower, args, opts.root, writable, opts.blockedHosts, opts.lookup);
  }
  return { allow: false, reason: `command "${lower}" has no policy handler` };
}

const VALUE_FLAGS: Record<string, Set<string>> = {
  ls: new Set(['-w', '--width', '--time-style', '--sort', '--color']),
  cat: new Set([]),
  head: new Set(['-n', '-c', '--lines', '--bytes']),
  tail: new Set(['-n', '-c', '--lines', '--bytes']),
  wc: new Set(['--files0-from']),
  grep: new Set(['-e', '-f', '-m', '-A', '-B', '-C', '--regexp', '--file', '--max-count', '--after-context', '--before-context', '--context']),
};

async function checkReadCommand(cmd: string, args: string[], root: string, readOnly: string[]): Promise<ShellCheckResult> {
  const valueFlags = VALUE_FLAGS[cmd] ?? new Set<string>();
  const positional: string[] = [];
  const extraPaths: string[] = [];
  let hasPatternFlag = false;
  let endOfFlags = false;

  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (!endOfFlags && a === '--') {
      endOfFlags = true;
      continue;
    }
    if (!endOfFlags && a.startsWith('-') && a.length > 1) {
      if (a.startsWith('--files0-from') || a.startsWith('--exclude-from')) {
        return { allow: false, reason: `flag "${a}" is not allowed` };
      }
      const eq = a.indexOf('=');
      const flagName = eq >= 0 ? a.slice(0, eq) : a;
      if (cmd === 'grep') {
        if (flagName === '-e' || flagName === '--regexp' || flagName === '-f' || flagName === '--file') {
          hasPatternFlag = true;
        } else if (!a.startsWith('--') && a.length > 2) {
          if (a.includes('f')) {
            const idx = a.indexOf('f');
            const rest = a.slice(idx + 1);
            hasPatternFlag = true;
            if (rest) extraPaths.push(rest);
            else {
              const val = args[++i];
              if (val === undefined) return { allow: false, reason: 'missing value for -f' };
              extraPaths.push(val);
            }
            continue;
          }
          if (a.includes('e')) hasPatternFlag = true;
        }
      }
      if (eq < 0 && valueFlags.has(flagName)) {
        const val = args[++i];
        if (val === undefined) return { allow: false, reason: `missing value for ${flagName}` };
        if (cmd === 'grep' && (flagName === '-f' || flagName === '--file')) extraPaths.push(val);
      } else if (eq >= 0 && cmd === 'grep' && (flagName === '-f' || flagName === '--file')) {
        extraPaths.push(a.slice(eq + 1));
      }
      continue;
    }
    positional.push(a);
  }

  let targets = positional;
  if (cmd === 'grep') {
    if (!hasPatternFlag) {
      if (positional.length === 0) return { allow: false, reason: 'grep requires a pattern' };
      targets = positional.slice(1);
    }
    targets = [...targets, ...extraPaths];
  } else if (cmd === 'ls' && targets.length === 0) {
    targets = ['.'];
  }

  const resolved: string[] = [];
  for (const p of targets) {
    const r = await resolveReadablePath(root, p, readOnly);
    if (!r) return { allow: false, reason: 'a path is outside the run folder' };
    resolved.push(r.rel);
  }
  return { allow: true, reason: 'allowed read command inside run folder', command: cmd, paths: resolved };
}

async function checkFileCommand(
  cmd: string,
  args: string[],
  root: string,
  writable: string[],
  readOnly: string[],
): Promise<ShellCheckResult> {
  const positional: string[] = [];
  let targetDir: string | null = null;
  let endOfFlags = false;

  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (!endOfFlags && a === '--') {
      endOfFlags = true;
      continue;
    }
    if (!endOfFlags && a.startsWith('-') && a.length > 1) {
      if (a === '--no-preserve-root' || a.startsWith('--preserve-root')) {
        return { allow: false, reason: `flag "${a}" is not allowed` };
      }
      if (a === '-t' || a === '--target-directory') {
        const val = args[++i];
        if (!val) return { allow: false, reason: `missing value for ${a}` };
        targetDir = val;
        continue;
      }
      if (a.startsWith('--target-directory=')) {
        targetDir = a.slice('--target-directory='.length);
        continue;
      }
      if (!/^-[rfipvnaPT]+$|^--(?:recursive|force|interactive|parents|verbose|no-clobber|update)$/.test(a)) {
        return { allow: false, reason: `flag "${a}" is not allowed for ${cmd}` };
      }
      continue;
    }
    positional.push(a);
  }

  const resolved: string[] = [];
  if (cmd === 'rm' || cmd === 'mkdir') {
    if (positional.length === 0) return { allow: false, reason: `${cmd} requires at least one path` };
    for (const p of positional) {
      const w = await resolveWritablePath(root, p, writable);
      if (!w) return { allow: false, reason: `${cmd} is only allowed inside ${writable.map((d) => `${d}/`).join(', ')}` };
      resolved.push(w.rel);
    }
    return { allow: true, reason: `allowed ${cmd} inside writable run folders`, command: cmd, paths: resolved };
  }

  // mv or cp
  const sources = targetDir ? positional : positional.slice(0, -1);
  const dest = targetDir ?? positional[positional.length - 1];
  if (sources.length === 0 || !dest) return { allow: false, reason: `${cmd} requires source and destination` };

  for (const s of sources) {
    if (cmd === 'mv') {
      const w = await resolveWritablePath(root, s, writable);
      if (!w) return { allow: false, reason: `mv source must be inside ${writable.map((d) => `${d}/`).join(', ')}` };
      resolved.push(w.rel);
    } else {
      const r = await resolveReadablePath(root, s, readOnly);
      if (!r) return { allow: false, reason: 'cp source is outside the run folder' };
      resolved.push(r.rel);
    }
  }
  const destW = await resolveWritablePath(root, dest, writable);
  if (!destW) return { allow: false, reason: `${cmd} destination must be inside ${writable.map((d) => `${d}/`).join(', ')}` };
  resolved.push(destW.rel);
  return { allow: true, reason: `allowed ${cmd} inside run folder`, command: cmd, paths: resolved };
}

const CURL_FORBIDDEN_FLAGS = new Set([
  '-L', '--location', '--location-trusted',
  '-K', '--config',
  '-T', '--upload-file',
  '-D', '--dump-header',
  '-O', '--remote-name', '--remote-name-all',
  '-c', '--cookie-jar', '-b', '--cookie',
  '--netrc', '--netrc-file', '--netrc-optional',
  '-E', '--cert', '--key', '--cacert',
  '-x', '--proxy', '--socks4', '--socks5', '--resolve', '--connect-to',
  '--unix-socket', '--abstract-unix-socket',
]);
const WGET_FORBIDDEN_FLAGS = new Set([
  '-i', '--input-file',
  '-P', '--directory-prefix',
  '--post-file', '--body-file',
  '--load-cookies', '--save-cookies',
  '-e', '--execute',
  '--ca-certificate', '--certificate', '--private-key',
]);

async function checkNetCommand(
  cmd: string,
  args: string[],
  root: string,
  writable: string[],
  blockedHosts?: string[],
  lookup?: LookupFn,
): Promise<ShellCheckResult> {
  const urls: string[] = [];
  const outPaths: string[] = [];
  const forbidden = cmd === 'curl' ? CURL_FORBIDDEN_FLAGS : WGET_FORBIDDEN_FLAGS;
  const valueFlags =
    cmd === 'curl'
      ? new Set(['-X', '--request', '-H', '--header', '-d', '--data', '--data-raw', '--data-binary', '--data-urlencode', '-F', '--form', '-o', '--output', '-A', '--user-agent', '-m', '--max-time', '--connect-timeout', '--url'])
      : new Set(['-O', '--output-document', '--header', '--method', '--body-data', '-U', '--user-agent', '-T', '--timeout', '--tries', '--max-redirect']);

  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a.startsWith('-')) {
      // Expand combined single-dash short flags (e.g. -sL -> -s, -L; -ofile -> reject ambiguous short bundling).
      if (!a.startsWith('--') && a.length > 2) {
        const chars = a.slice(1).split('');
        for (const ch of chars) {
          const sf = `-${ch}`;
          if (forbidden.has(sf)) return { allow: false, reason: `flag "${sf}" is not allowed for ${cmd}` };
          if (valueFlags.has(sf)) return { allow: false, reason: `combined short flag "${a}" is not allowed; pass "${sf}" separately` };
        }
        continue;
      }
      const eq = a.indexOf('=');
      const flag = eq >= 0 ? a.slice(0, eq) : a;
      if (forbidden.has(flag)) return { allow: false, reason: `flag "${flag}" is not allowed for ${cmd}` };
      let val = eq >= 0 ? a.slice(eq + 1) : undefined;
      if (eq < 0 && valueFlags.has(flag)) {
        val = args[++i];
        if (val === undefined) return { allow: false, reason: `missing value for ${flag}` };
      }
      if (val !== undefined) {
        if ((flag === '-d' || flag === '--data' || flag === '--data-binary' || flag === '--data-urlencode' || flag === '-F' || flag === '--form') && val.includes('@')) {
          return { allow: false, reason: `file reference "@" is not allowed in ${cmd} data` };
        }
        if (flag === '-o' || flag === '--output' || (cmd === 'wget' && (flag === '-O' || flag === '--output-document'))) {
          outPaths.push(val);
        }
        if (flag === '--url') urls.push(val);
        if (cmd === 'wget' && flag === '--max-redirect' && val !== '0') {
          return { allow: false, reason: 'wget redirects are not allowed (use web_fetch instead)' };
        }
      }
      continue;
    }
    urls.push(a);
  }

  if (urls.length === 0) return { allow: false, reason: `${cmd} requires a URL` };
  for (const out of outPaths) {
    const w = await resolveWritablePath(root, out, writable);
    if (!w) return { allow: false, reason: `${cmd} output file must be inside ${writable.map((d) => `${d}/`).join(', ')}` };
  }
  for (const u of urls) {
    try {
      await validatePublicUrl(u, { extraBlockedHosts: blockedHosts, lookup });
    } catch (err) {
      return { allow: false, reason: (err as Error).message };
    }
  }
  return { allow: true, reason: `allowed ${cmd} to public URL`, command: cmd, paths: outPaths };
}
