import path from 'node:path';
import { AcpError, AcpProcess, type Json } from './acp.js';
import { resolveAppCapabilities, type CapabilityConfig, type McpServerConfig } from './capabilities.js';
import { GatewayMcpServer } from './gw-mcp.js';
import type { McpStore } from './mcp-store.js';
import { WorkspacePolicy } from './permissions.js';
import type { Redactor } from './redact.js';
import type { Runner, RunResult } from './runner.js';
import { findVerificationUrls } from './verification.js';

export type AcpRunnerOptions = {
  command: string;
  prefixArgs?: string[];
  killGraceMs: number;
  /** How long agy gets to honour session/cancel before the tree is killed. */
  stopGraceMs: number;
  /** ACP session mode ("default": agy asks before anything risky, and the gateway checks policy). */
  mode: string;
  capabilities?: CapabilityConfig;
  getMcpServers?: () => McpServerConfig[];
  mcpStore?: McpStore;
  redactor?: Redactor;
  /** Testing only: allow localhost MCP URLs in unit tests when explicitly false. */
  blockInternal?: boolean;
  onMutate?: (app: string) => void;
};

const RPC_TIMEOUT = 60_000;

/**
 * Runs a one-shot task through `agy acp` instead of `agy -p`. In ACP every permission request
 * comes to the gateway, which enforces per-app capabilities, path confinement, and SSRF guards.
 */
export function acpRunner(o: AcpRunnerOptions): Runner {
  return async (req) => {
    const t = req.task;
    if (!t) throw new Error('acpRunner needs the structured task');
    const app = req.app ?? 'local';
    const mcpStore = req.mcpStore ?? o.mcpStore;
    const resolved = o.capabilities
      ? resolveAppCapabilities(o.capabilities, app, o.getMcpServers?.() ?? mcpStore?.configs())
      : { capabilities: { files: false, mcp: false, mcpManage: false, web: false, shell: false }, mcpServers: [] };

    const gwMcp = new GatewayMcpServer({
      root: req.cwd,
      app,
      capabilities: {
        files: resolved.capabilities.files,
        web: resolved.capabilities.web,
        mcp: resolved.capabilities.mcp,
        mcpManage: resolved.capabilities.mcpManage,
      },
      mcpStore,
      mcpPolicy: {
        allowStdio: o.capabilities?.mcpSelfAllowStdio,
        blockedHosts: o.capabilities?.webBlockHosts,
        blockInternal: o.blockInternal,
        callTimeoutMs: o.capabilities?.mcpCallTimeoutMs,
      },
      redactor: o.redactor,
      webTimeoutMs: o.capabilities?.webTimeoutMs,
      webMaxBytes: o.capabilities?.webMaxBytes,
      blockedHosts: o.capabilities?.webBlockHosts,
      blockInternal: o.blockInternal,
      onMutate: () => o.onMutate?.(app),
    });
    if (gwMcp.enabled) await gwMcp.start();

    const mcpServers = [...resolved.mcpServers, ...(gwMcp.enabled ? [gwMcp.acpConfig()] : [])];
    const allowedMcpServers = mcpServers.map((s) => s.name);

    let text = '';
    let denied = 0;
    const links: string[] = [];
    const policy = new WorkspacePolicy(req.cwd, ['in', 'out'], [path.join(req.cwd, 'library')], {
      capabilities: resolved.capabilities,
      allowedMcpServers,
      blockedHosts: o.capabilities?.webBlockHosts,
      shellAllowlist: o.capabilities?.shellAllowlist,
    });
    const permissions: { kind: string; title: string; decision: 'allowed' | 'denied'; reason: string; paths: string[] }[] = [];
    const proc = new AcpProcess(
      { command: o.command, prefixArgs: o.prefixArgs, cwd: req.cwd, env: req.env, killGraceMs: o.killGraceMs },
      {
        onUpdate: (u) => {
          policy.observe(u);
          const c = u.content as Json | undefined;
          if (u.sessionUpdate === 'agent_message_chunk' && c?.type === 'text' && typeof c.text === 'string' && text.length < 4 * 1024 * 1024) text += c.text;
          // Links can come outside the text (resource links, _meta): keep allowlisted ones in case
          // this turn turns out to be Google's "Verification Required" block.
          if (links.length < 20 && u.sessionUpdate !== 'agent_thought_chunk') for (const l of findVerificationUrls(JSON.stringify(u))) if (!links.includes(l)) links.push(l);
        },
        decide: (p) => policy.decide(p),
        onPermission: (p, d) => {
          if (!d.allow) denied++;
          const call = (p.toolCall ?? {}) as Json;
          if (permissions.length < 50) permissions.push({ kind: d.kind, title: typeof call.title === 'string' ? call.title.slice(0, 300) : '', decision: d.allow ? 'allowed' : 'denied', reason: d.reason, paths: d.paths.slice(0, 5) });
        },
      },
    );
    let timedOut = false;
    let cancelled = false;
    let sessionId: string | null = null;
    let killTimer: NodeJS.Timeout | undefined;
    const stop = (why: 'timeout' | 'cancel') => {
      if (timedOut || cancelled) return;
      if (why === 'timeout') timedOut = true;
      else cancelled = true;
      if (sessionId) proc.notify('session/cancel', { sessionId });
      killTimer = setTimeout(() => void proc.kill(), sessionId ? o.stopGraceMs : 0);
    };
    const onAbort = () => stop('cancel');
    req.signal.addEventListener('abort', onAbort);
    if (req.signal.aborted) stop('cancel');
    const timer = setTimeout(() => stop('timeout'), req.timeoutMs);
    const started = Date.now();
    let res: Json | null = null;
    let error: string | null = null;
    try {
      await proc.call('initialize', { protocolVersion: 1, clientCapabilities: { fs: { readTextFile: false, writeTextFile: false }, terminal: false }, clientInfo: { name: 'agy-gateway', version: '1' } }, RPC_TIMEOUT);
      const s = await proc.call('session/new', { cwd: req.cwd, mcpServers }, RPC_TIMEOUT);
      if (typeof s.sessionId !== 'string') throw new AcpError('agy returned no session id');
      sessionId = s.sessionId;
      await setOption(proc, sessionId, 'mode', o.mode);
      if (t.model) await setOption(proc, sessionId, 'model', t.model);
      if (t.effort) await setOption(proc, sessionId, 'thought_level', t.effort);
      if (cancelled || timedOut) throw new AcpError('stopped');
      res = await proc.call('session/prompt', { sessionId, prompt: [{ type: 'text', text: t.prompt }] });
    } catch (err) {
      error = (err as Error).message;
    } finally {
      clearTimeout(timer);
      clearTimeout(killTimer);
      req.signal.removeEventListener('abort', onAbort);
      await proc.kill();
      await gwMcp.close();
    }
    const stopReason = typeof res?.stopReason === 'string' ? res.stopReason : null;
    const ok = !error && !timedOut && !cancelled && stopReason !== null && stopReason !== 'refusal' && stopReason !== 'cancelled';
    const usage = res?.usage && typeof res.usage === 'object' ? res.usage : null;
    const out = {
      status: ok ? 'SUCCESS' : 'ERROR',
      response: text,
      conversation_id: sessionId,
      usage,
      duration_seconds: (Date.now() - started) / 1000,
      stop_reason: stopReason,
      permissions_denied: denied,
      permissions,
      verification_urls: links,
      ...(ok ? {} : { error: error ?? `agy stopped: ${stopReason ?? 'unknown'}` }),
    };
    const result: RunResult = { exitCode: ok ? 0 : 1, signal: null, stdout: JSON.stringify(out), stderr: error ?? '', timedOut, cancelled };
    return result;
  };
}

async function setOption(proc: AcpProcess, sessionId: string, configId: string, value: string): Promise<void> {
  const res = await proc.call('session/set_config_option', { sessionId, configId, value }, RPC_TIMEOUT).catch((err: Error) => {
    throw new AcpError(`agy does not offer ${configId} "${value}": ${err.message}`);
  });
  const opts = Array.isArray(res.configOptions) ? (res.configOptions as Json[]) : [];
  const cur = opts.find((x) => x.id === configId)?.currentValue;
  if (typeof cur !== 'string' || !(cur === value || (configId === 'model' && value.startsWith(`${cur}-`)))) throw new AcpError(`agy does not offer ${configId} "${value}"`);
}
