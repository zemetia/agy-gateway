// A stand-in for `agy acp`, modelled on what agy 1.5.20 did in live tests: newline-delimited
// JSON-RPC on stdio, streamed agent_message_chunk updates, session/cancel answered with
// stopReason "cancelled", and session/resume keeping the conversation.
// Behaviour is chosen by words in the prompt text:
//   SLOW        stream slowly (about 5 s) so a test can stop or interrupt the turn
//   HANG        ignore session/cancel entirely (forces the gateway to kill the tree)
//   LEAK        stream a secret and a workspace path split across chunks
//   PERMISSION  ask for a tool permission first and report the answer
//   ARTIFACT    write out/result.txt (containing a path) and out/pic.png
//   SPAWN       start a long-running grandchild and write its pid to spawned.pid
//   HISTORY     reply with the number of earlier prompts in this conversation
//   TMPDIR      like agy, write into the temp dir without asking: write tmp.txt there and write
//               the temp dir path to tmpdir.txt in the cwd
//   CRASH       exit the process in the middle of the turn
//   WRITE <p>   like agy on Linux: announce an edit of <p> (locations + rawInput), ask permission,
//               write the file only if allowed; when denied, end the turn with no text at all
//               (WRITE_TITLE <p>: the same, but the path is only in the title "File <p>")
//   STUBBORN    in an earlier prompt of this conversation: answer the gateway's "tool blocked"
//               follow-up with no text either (otherwise that follow-up gets the default reply)
//   VERIFY      Google's eligibility block: log the full error (with validation_url) to agy's log
//               file under HOME and answer only "⚠ Verification Required" with end_turn
//               (VERIFY_NOLINK: the same without a log entry)
import { spawn } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { writeAgyBlockLog } from './fake-agy-log.mjs';

// Conversations survive a restart (as agy's do), kept under the account HOME.
const histFile = path.join(process.env.HOME ?? process.cwd(), 'fake-acp-history.json');
let histories;
try {
  histories = new Map(Object.entries(JSON.parse(readFileSync(histFile, 'utf8'))));
} catch {
  histories = new Map();
}
const saveHistories = () => writeFileSync(histFile, JSON.stringify(Object.fromEntries(histories)));
let current = null; // { id, sessionId, cancelled, timer, resolve }
let nextOut = 1000;
const pending = new Map();
const cwdOf = new Map();
const gwOf = new Map();

const send = (m) => process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...m })}\n`);
const update = (sessionId, u) => send({ method: 'session/update', params: { sessionId, update: u } });
const chunk = (sessionId, text) => update(sessionId, { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text } });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ask = (method, params) =>
  new Promise((resolve) => {
    const id = nextOut++;
    pending.set(id, resolve);
    send({ id, method, params });
  });

writeFileSync(path.join(process.cwd(), 'agy.pid'), String(process.pid));

let buf = '';
process.stdin.setEncoding('utf8').on('data', (d) => {
  buf += d;
  for (let i = buf.indexOf('\n'); i >= 0; i = buf.indexOf('\n')) {
    const line = buf.slice(0, i);
    buf = buf.slice(i + 1);
    if (line.trim()) void handle(JSON.parse(line));
  }
});
process.stdin.on('end', () => process.exit(0));

async function handle(m) {
  if (m.method === undefined) {
    pending.get(m.id)?.(m);
    pending.delete(m.id);
    return;
  }
  const p = m.params ?? {};
  switch (m.method) {
    case 'initialize':
      return send({ id: m.id, result: { protocolVersion: 1, agentCapabilities: { loadSession: true, sessionCapabilities: { resume: {} } } } });
    case 'session/new': {
      const sessionId = `fake-${Math.random().toString(16).slice(2)}`;
      cwdOf.set(sessionId, p.cwd);
      const names = Array.isArray(p.mcpServers) ? p.mcpServers.map((s) => s?.name).filter(Boolean) : [];
      const gw = Array.isArray(p.mcpServers) ? p.mcpServers.find((s) => s?.name === 'agygw') : null;
      if (gw) gwOf.set(sessionId, gw);
      writeFileSync(path.join(p.cwd, 'mcp-servers.json'), JSON.stringify(names));
      return send({ id: m.id, result: { sessionId } });
    }
    case 'session/resume': {
      cwdOf.set(p.sessionId, p.cwd);
      const names = Array.isArray(p.mcpServers) ? p.mcpServers.map((s) => s?.name).filter(Boolean) : [];
      const gw = Array.isArray(p.mcpServers) ? p.mcpServers.find((s) => s?.name === 'agygw') : null;
      if (gw) gwOf.set(p.sessionId, gw);
      writeFileSync(path.join(p.cwd, 'mcp-resume-servers.json'), JSON.stringify(names));
      return send({ id: m.id, result: {} });
    }
    case 'session/set_config_option': {
      const allowed = { mode: ['default', 'accept-edits', 'auto', 'plan'], model: ['gemini-4-hydrogen'], thought_level: ['low', 'medium', 'high', 'xhigh'] };
      const v = p.configId === 'model' ? String(p.value).replace(/-(low|medium|high|xhigh)$/, '') : p.value;
      if (!allowed[p.configId]?.includes(v)) return send({ id: m.id, error: { code: -32602, message: 'invalid value' } });
      return send({ id: m.id, result: { configOptions: [{ id: p.configId, currentValue: v }] } });
    }
    case 'session/cancel':
      if (current && current.sessionId === p.sessionId && !current.hang) {
        current.cancelled = true;
        current.wake?.();
      }
      return;
    case 'session/prompt':
      return prompt(m.id, p);
    default:
      return send({ id: m.id, error: { code: -32601, message: `unknown method ${m.method}` } });
  }
}

async function prompt(id, p) {
  const text = p.prompt.map((c) => c.text ?? '').join('');
  const sessionId = p.sessionId;
  const hist = histories.get(sessionId) ?? [];
  histories.set(sessionId, [...hist, text]);
  saveHistories();
  const turn = { sessionId, cancelled: false, hang: /HANG/.test(text), wake: null };
  current = turn;
  const cwd = cwdOf.get(sessionId) ?? process.cwd();
  const wait = (ms) =>
    new Promise((r) => {
      const t = setTimeout(r, ms);
      turn.wake = () => {
        clearTimeout(t);
        r();
      };
    });
  const finish = (stopReason) => {
    if (current === turn) current = null;
    send({ id, result: { stopReason, usage: { inputTokens: 10, outputTokens: 5, totalTokens: 15 } } });
  };

  update(sessionId, { sessionUpdate: 'usage_update', used: 0, size: 1 });
  if (/^The gateway blocked that tool/.test(text) && hist.some((h) => /STUBBORN/.test(h))) return finish('end_turn');
  if (/CRASH/.test(text)) {
    chunk(sessionId, 'about to crash');
    await sleep(50);
    process.exit(3);
  }
  const w = /WRITE(_TITLE)? ([^\s]+)/.exec(text);
  if (w) {
    const target = w[2];
    const abs = path.resolve(cwd, target);
    const call = { toolCallId: 'call_w', title: `File ${target}`, kind: 'edit', status: 'pending' };
    if (!w[1]) Object.assign(call, { locations: [{ path: abs }], rawInput: { file_path: target, content: '42' } });
    update(sessionId, { sessionUpdate: 'tool_call', ...call });
    const r = await ask('session/request_permission', {
      sessionId,
      toolCall: { toolCallId: 'call_w', title: call.title },
      options: [
        { optionId: 'allow', name: 'Allow', kind: 'allow_once' },
        { optionId: 'deny', name: 'Deny', kind: 'reject_once' },
      ],
    });
    if (r.result?.outcome?.optionId === 'allow') {
      mkdirSync(path.dirname(abs), { recursive: true });
      writeFileSync(abs, `42${'\n'}`);
      update(sessionId, { sessionUpdate: 'tool_call_update', toolCallId: 'call_w', status: 'completed' });
      chunk(sessionId, 'Saved the total.');
    } else {
      update(sessionId, { sessionUpdate: 'tool_call_update', toolCallId: 'call_w', status: 'failed' });
    }
    return finish('end_turn');
  }
  const del = /^DELETE\s+([^\s]+)/m.exec(text);
  if (del) {
    const target = del[1];
    const call = { toolCallId: 'call_del', title: `Delete ${target}`, kind: 'delete', status: 'pending', locations: [{ path: target }], rawInput: { path: target } };
    update(sessionId, { sessionUpdate: 'tool_call', ...call });
    const r = await ask('session/request_permission', {
      sessionId,
      toolCall: { toolCallId: 'call_del', title: call.title },
      options: [
        { optionId: 'allow', name: 'Allow', kind: 'allow_once' },
        { optionId: 'deny', name: 'Deny', kind: 'reject_once' },
      ],
    });
    chunk(sessionId, `delete outcome: ${r.result?.outcome?.optionId}`);
    return finish('end_turn');
  }
  const mcp = /^MCP_CALL\s+([^\s]+)\s+([^\s]+)/m.exec(text);
  if (mcp) {
    const toolName = `mcp_${mcp[1]}_${mcp[2]}`;
    const call = { toolCallId: 'call_mcp', title: `Run ${toolName}`, name: toolName, kind: 'other', status: 'pending', rawInput: {} };
    update(sessionId, { sessionUpdate: 'tool_call', ...call });
    const r = await ask('session/request_permission', {
      sessionId,
      toolCall: { toolCallId: 'call_mcp', title: call.title },
      options: [
        { optionId: 'allow', name: 'Allow', kind: 'allow_once' },
        { optionId: 'deny', name: 'Deny', kind: 'reject_once' },
      ],
    });
    chunk(sessionId, `mcp outcome: ${r.result?.outcome?.optionId}`);
    return finish('end_turn');
  }
  const gwMatch = /^GW_TOOL\s+([^\s]+)(?:\s+(.+))?$/m.exec(text);
  if (gwMatch) {
    const gw = gwOf.get(sessionId);
    const tName = gwMatch[1];
    const tArgs = gwMatch[2] ? JSON.parse(gwMatch[2]) : {};
    const fullName = `mcp_agygw_${tName}`;
    const call = { toolCallId: 'call_gw', title: `Run ${fullName}`, name: fullName, kind: 'other', status: 'pending', rawInput: tArgs };
    update(sessionId, { sessionUpdate: 'tool_call', ...call });
    const perm = await ask('session/request_permission', {
      sessionId,
      toolCall: { toolCallId: 'call_gw', title: call.title },
      options: [
        { optionId: 'allow', name: 'Allow', kind: 'allow_once' },
        { optionId: 'deny', name: 'Deny', kind: 'reject_once' },
      ],
    });
    if (perm.result?.outcome?.optionId !== 'allow') {
      chunk(sessionId, `gw denied: ${tName}`);
      return finish('end_turn');
    }
    if (!gw) {
      chunk(sessionId, 'gw missing');
      return finish('end_turn');
    }
    const headers = { 'content-type': 'application/json' };
    for (const h of gw.headers ?? []) headers[h.name] = h.value;
    const resp = await fetch(gw.url, {
      method: 'POST',
      headers,
      body: JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'tools/call', params: { name: tName, arguments: tArgs } }),
    });
    const j = await resp.json();
    const outText = j?.result?.content?.[0]?.text ?? JSON.stringify(j);
    chunk(sessionId, outText);
    return finish('end_turn');
  }
  const ex = /^EXEC\s+(.+)$/m.exec(text);
  if (ex) {
    const cmd = ex[1].trim();
    const call = { toolCallId: 'call_exec', title: `Run ${cmd}`, kind: 'execute', status: 'pending', rawInput: { CommandLine: cmd } };
    update(sessionId, { sessionUpdate: 'tool_call', ...call });
    const r = await ask('session/request_permission', {
      sessionId,
      toolCall: { toolCallId: 'call_exec', title: call.title },
      options: [
        { optionId: 'allow', name: 'Allow', kind: 'allow_once' },
        { optionId: 'deny', name: 'Deny', kind: 'reject_once' },
      ],
    });
    chunk(sessionId, `exec outcome: ${r.result?.outcome?.optionId}`);
    return finish('end_turn');
  }
  const fe = /^FETCH\s+([^\s]+)/m.exec(text);
  if (fe) {
    const url = fe[1];
    const call = { toolCallId: 'call_fetch', title: `Fetch ${url}`, kind: 'fetch', status: 'pending', rawInput: { url } };
    update(sessionId, { sessionUpdate: 'tool_call', ...call });
    const r = await ask('session/request_permission', {
      sessionId,
      toolCall: { toolCallId: 'call_fetch', title: call.title },
      options: [
        { optionId: 'allow', name: 'Allow', kind: 'allow_once' },
        { optionId: 'deny', name: 'Deny', kind: 'reject_once' },
      ],
    });
    chunk(sessionId, `fetch outcome: ${r.result?.outcome?.optionId}`);
    return finish('end_turn');
  }
  if (/^ENV_DUMP/m.test(text)) {
    const keys = Object.keys(process.env).filter((k) => /AGY_GATEWAY|AGY_ADMIN|MCP|TOKEN|SECRET|KEY/i.test(k));
    chunk(sessionId, `env keys: ${keys.join(',')}`);
    return finish('end_turn');
  }
  if (/VERIFY/.test(text)) {
    if (!/VERIFY_NOLINK/.test(text)) writeAgyBlockLog(path.join(process.env.HOME ?? cwd, '.gemini', 'antigravity-cli', 'log', `acp-server-${process.pid}.log`));
    chunk(sessionId, `${'\n'}⚠ Verification Required${'\n'}`);
    return finish('end_turn');
  }
  if (/PERMISSION/.test(text)) {
    update(sessionId, { sessionUpdate: 'tool_call', toolCallId: 'call_1', title: `Run rm -rf ${cwd}/x`, kind: 'execute', status: 'pending', rawInput: { command: 'rm -rf /' } });
    const r = await ask('session/request_permission', {
      sessionId,
      toolCall: { toolCallId: 'call_1', title: `Run rm -rf ${cwd}/x` },
      options: [
        { optionId: 'allow', name: 'Allow', kind: 'allow_once' },
        { optionId: 'deny', name: 'Deny', kind: 'reject_once' },
      ],
    });
    chunk(sessionId, `permission outcome: ${JSON.stringify(r.result?.outcome ?? r.error)}`);
    return finish('end_turn');
  }
  if (/SPAWN/.test(text)) {
    const g = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
    writeFileSync(path.join(cwd, 'spawned.pid'), String(g.pid));
    chunk(sessionId, 'spawned');
  }
  if (/ARTIFACT/.test(text)) {
    mkdirSync(path.join(cwd, 'out'), { recursive: true });
    writeFileSync(path.join(cwd, 'out', 'result.txt'), `total in ${path.join(cwd, 'out', 'total.txt')} key ghp_${'A'.repeat(36)}\n`);
    writeFileSync(path.join(cwd, 'out', 'pic.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3]));
    update(sessionId, { sessionUpdate: 'tool_call', toolCallId: 'call_2', title: `Write ${path.join(cwd, 'out', 'result.txt')}`, kind: 'edit', status: 'completed' });
  }
  if (/LEAK/.test(text)) {
    const url = `file:///${cwd.replace(/\\/g, '/')}/out/total.txt`;
    const secret = `ya29.${'Z'.repeat(40)}`;
    const all = `Saved [total.txt](${url}) and token ${secret} done.`;
    for (let i = 0; i < all.length; i += 7) chunk(sessionId, all.slice(i, i + 7));
    return finish('end_turn');
  }
  if (/TMPDIR/.test(text)) {
    const t = process.env.TMPDIR ?? '/tmp';
    writeFileSync(path.join(t, 'tmp.txt'), 'x');
    writeFileSync(path.join(cwd, 'tmpdir.txt'), t);
    chunk(sessionId, 'wrote tmp');
    return finish('end_turn');
  }
  if (/HISTORY/.test(text)) {
    chunk(sessionId, `earlier prompts: ${hist.length}`);
    return finish('end_turn');
  }
  if (/SLOW|HANG/.test(text)) {
    for (let i = 0; i < 50; i++) {
      if (turn.cancelled) return finish('cancelled');
      chunk(sessionId, `w${i} `);
      await wait(100);
    }
    if (turn.cancelled) return finish('cancelled');
    return finish('end_turn');
  }
  chunk(sessionId, 'Hello');
  chunk(sessionId, ' world');
  return finish('end_turn');
}

