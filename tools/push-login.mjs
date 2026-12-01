#!/usr/bin/env node
// Sends this computer's agy (Antigravity CLI) login to an agy-gateway account.
// Node 22, no dependencies. Works on Windows, macOS and Linux.
//
//   1) Sign in to agy on this computer as usual (run `agy`, sign in in the browser).
//   2a) Gateway reachable over HTTP (tunnel, VPN, a container on its network):
//         AGY_GATEWAY_URL=http://127.0.0.1:8080 AGY_GATEWAY_TOKEN=... node tools/push-login.mjs main
//   2b) Gateway only reachable through SSH + docker (no published port, e.g. Dokploy):
//         node tools/push-login.mjs main --stdout | ssh user@server docker exec -i <container> import-login main
//
// Like ArchaDev's "save current agy login", it copies agy's credential: the JSON agy keeps in the
// OS keyring (service "gemini", account "antigravity"), or in
// ~/.gemini/antigravity-cli/antigravity-oauth-token when agy uses file storage. The gateway
// stores it the same way agy's file storage does, then checks it with `agy models`.
// The credential never goes into argv, logs or the terminal (--stdout refuses a terminal).
// This computer's agy login is only read, never changed.
import { spawn } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const SERVICE = 'gemini';
const ACCOUNT = 'antigravity';
const FILE = path.join(os.homedir(), '.gemini', 'antigravity-cli', 'antigravity-oauth-token');

const WIN_SCRIPT = String.raw`
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class AgyCred {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct CREDENTIAL { public uint Flags; public uint Type; public string TargetName; public string Comment;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten; public uint CredentialBlobSize; public IntPtr CredentialBlob;
    public uint Persist; public uint AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName; }
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CredReadW(string t, uint type, uint f, out IntPtr c);
  [DllImport("advapi32.dll")] static extern void CredFree(IntPtr c);
  public static string Read(string t) {
    IntPtr p; if (!CredReadW(t, 1, 0, out p)) return "NONE";
    try { var c = (CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL)); var b = new byte[c.CredentialBlobSize]; Marshal.Copy(c.CredentialBlob, b, 0, b.Length); return Convert.ToBase64String(b); }
    finally { CredFree(p); }
  }
}
'@
[Console]::Out.Write([AgyCred]::Read($env:AGY_CRED_TARGET))
`;

function run(bin, args, env = {}) {
  return new Promise((resolve) => {
    const child = spawn(bin, args, { shell: false, windowsHide: true, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    child.stdout.setEncoding('utf8').on('data', (c) => (out += c));
    child.stderr.resume();
    child.on('error', () => resolve({ code: -1, out: '' }));
    child.on('close', (code) => resolve({ code: code ?? 1, out }));
  });
}

async function fromKeyring() {
  if (process.platform === 'win32') {
    const r = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(WIN_SCRIPT, 'utf16le').toString('base64')], { AGY_CRED_TARGET: `${SERVICE}:${ACCOUNT}` });
    const out = r.out.trim();
    return r.code === 0 && out && out !== 'NONE' ? Buffer.from(out, 'base64').toString('utf8') : null;
  }
  const r =
    process.platform === 'darwin'
      ? await run('security', ['find-generic-password', '-s', SERVICE, '-a', ACCOUNT, '-w'])
      : await run('secret-tool', ['lookup', 'service', SERVICE, 'account', ACCOUNT]);
  return r.code === 0 && r.out.trim() ? r.out.trim() : null;
}

function parseArgs(argv) {
  const o = { id: '', label: undefined, fromFile: undefined, stdout: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--stdout') o.stdout = true;
    else if (a === '--label') o.label = argv[++i];
    else if (a === '--from-file') o.fromFile = argv[++i];
    else if (a === '-h' || a === '--help') o.help = true;
    else if (!o.id) o.id = a;
    else throw new Error(`unexpected argument: ${a}`);
  }
  return o;
}

const fail = (msg) => {
  console.error(`push-login: ${msg}`);
  process.exit(1);
};

const opts = (() => {
  try {
    return parseArgs(process.argv.slice(2));
  } catch (e) {
    return fail(e.message);
  }
})();
if (opts.help || !/^[a-z0-9][a-z0-9_-]{0,31}$/.test(opts.id)) {
  console.error('usage: node tools/push-login.mjs <account-id> [--label "Main"] [--from-file <path>] [--stdout]');
  process.exit(opts.help ? 0 : 2);
}

const base = (process.env.AGY_GATEWAY_URL ?? '').replace(/\/+$/, '');
const token = process.env.AGY_GATEWAY_TOKEN;
if (!opts.stdout && (!base || !token)) fail('set AGY_GATEWAY_URL and AGY_GATEWAY_TOKEN (environment only, never as arguments), or use --stdout');

// 1) Read the login: an explicit file, agy's file storage, then the OS keyring.
let raw = null;
let source = '';
for (const [name, get] of [
  ['file', async () => (opts.fromFile ? readFile(opts.fromFile, 'utf8') : null)],
  ['agy file storage', async () => readFile(FILE, 'utf8').catch(() => null)],
  ['OS keyring', fromKeyring],
]) {
  raw = await get();
  if (raw) {
    source = name;
    break;
  }
}
if (!raw) fail('no agy login found on this computer: sign in with `agy` first');
let cred;
try {
  cred = JSON.parse(raw);
} catch {
  fail(`the agy login from the ${source} is not JSON (unknown agy version?)`);
}
if (typeof cred?.token?.refresh_token !== 'string' || !cred.token.refresh_token) fail(`the agy login from the ${source} has no refresh token: sign in with \`agy\` again`);
const email = typeof cred.id_token_email === 'string' ? cred.id_token_email : '(unknown)';

// 2a) Pipe it on (to `docker exec -i <container> import-login <id>`), never to a terminal.
if (opts.stdout) {
  if (process.stdout.isTTY) fail('--stdout writes the credential: pipe it into ssh/docker, not to the terminal');
  process.stdout.write(`${JSON.stringify(cred)}\n`);
  console.error(`push-login: sent the agy login of ${email} (from the ${source}) to stdout`);
  process.exit(0);
}

// 2b) Upload it over the API.
const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json' };
const put = await fetch(`${base}/v1/accounts/${opts.id}/credential`, { method: 'PUT', headers, body: JSON.stringify(cred) }).catch((e) => fail(`cannot reach ${base}: ${e.message}`));
const body = await put.json().catch(() => ({}));
if (!put.ok) fail(`gateway answered ${put.status}: ${body.error ?? ''} ${body.message ?? (body.fields ? `fields: ${body.fields.join(', ')}` : '')}`);
if (opts.label) await fetch(`${base}/v1/accounts/${opts.id}`, { method: 'PATCH', headers, body: JSON.stringify({ label: opts.label }) }).catch(() => undefined);
console.log(`OK: gateway account "${body.id}" is signed in as ${body.email ?? email} (loggedIn: ${body.loggedIn}). Source: ${source}.`);
