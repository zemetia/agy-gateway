import path from 'node:path';
import { AccountRegistry, defaultExec } from './accounts.js';
import { acpRunner } from './acp-runner.js';
import { buildApp } from './app.js';
import { createRedactor, loadConfig } from './config.js';
import { McpStore } from './mcp-store.js';
import { sweepRunTmp } from './proc.js';
import { spawnRunner } from './runner.js';
import { SessionManager } from './sessions.js';
import { Slots } from './slots.js';
import { FileStore } from './store.js';
import { TaskManager } from './tasks.js';

async function main() {
  const cfg = loadConfig();
  // Private agy temp folders left by a previous process (see createRunTmp).
  sweepRunTmp();
  const redactor = createRedactor(cfg);
  const accounts = new AccountRegistry({
    accountsDir: cfg.accountsDir,
    trustedDir: [cfg.filesDir, path.join(cfg.workspaceDir, 'tasks'), path.join(cfg.workspaceDir, 'sessions')],
    forceFileTokenStorage: cfg.forceFileTokenStorage,
    exec: defaultExec(cfg.agyBin),
    refreshIntervalMs: cfg.healthCheckIntervalMs,
  });
  await accounts.scan();
  await accounts.syncSecrets(redactor);
  let app: Awaited<ReturnType<typeof buildApp>> | undefined;
  const log = {
    info: (o: object, msg: string) => app?.log.info(o, msg),
    warn: (o: object, msg: string) => app?.log.warn(o, msg),
  };
  // One set of concurrency slots for tasks and session turns together.
  const slots = new Slots(cfg.maxConcurrency, cfg.maxConcurrencyPerAccount);
  const store = new FileStore({ dir: cfg.filesDir, retentionDays: cfg.filesRetentionDays, maxBytesPerApp: cfg.filesMaxBytesPerApp });
  const mcpStore = new McpStore({ file: path.join(store.metaDir, 'mcp-servers.json'), envServers: cfg.capabilities.mcpServers, redactor });
  // acp (default): permission requests are denied by the gateway. print: `agy -p` in headless auto
  // mode, which may read outside the task workspace without asking (see README).
  const runner =
    cfg.taskEngine === 'acp'
      ? acpRunner({
          command: cfg.agyBin,
          killGraceMs: cfg.killGraceMs,
          stopGraceMs: cfg.stopGraceMs,
          mode: cfg.taskMode,
          capabilities: cfg.capabilities,
          getMcpServers: () => mcpStore.configs(),
          mcpStore,
          redactor,
          onMutate: (a) => store.forget(a),
        })
      : spawnRunner(cfg.agyBin, [], cfg.killGraceMs);
  const tasks = new TaskManager(cfg, runner, accounts, log, { slots, redactor, store, mcpStore });
  await tasks.init();
  const sessions = new SessionManager({ cfg, accounts, redactor, slots, store, mcpStore });
  await sessions.init();
  sessions.start();
  app = await buildApp({ cfg, tasks, accounts, sessions, mcpStore });

  await tasks.cleanup();
  tasks.startCleanup();
  // File store retention (FILES_RETENTION_DAYS): expired run folders go, folders in use stay.
  const live = (dir: string) => tasks.isActiveDir(dir) || sessions.hasDir(dir);
  const sweepFiles = () =>
    void tasks.store
      .cleanup(live)
      .then((n) => n > 0 && app?.log.info({ removed: n }, 'file retention cleanup'))
      .catch((err: Error) => app?.log.warn({ err: err.message }, 'file retention cleanup failed'));
  sweepFiles();
  const filesTimer = setInterval(sweepFiles, cfg.cleanupIntervalMs);
  filesTimer.unref();
  if (cfg.healthCheck) accounts.start();
  const secretsTimer = setInterval(() => void accounts.syncSecrets(redactor).catch(() => undefined), 60_000);
  secretsTimer.unref();

  const shutdown = async (signal: string) => {
    app?.log.info({ signal }, 'shutting down');
    accounts.stop();
    clearInterval(secretsTimer);
    clearInterval(filesTimer);
    await app?.close();
    // Sessions first: every agy process tree is killed before the process exits.
    await sessions.close();
    await tasks.close();
    process.exit(0);
  };
  process.once('SIGTERM', () => void shutdown('SIGTERM'));
  process.once('SIGINT', () => void shutdown('SIGINT'));

  await app.listen({ host: cfg.host, port: cfg.port });
  app.log.info(
    { tokens: cfg.tokens.length, accounts: accounts.list().length, concurrency: cfg.maxConcurrency, maxSessions: cfg.maxSessions },
    'agy-gateway ready',
  );
}

main().catch((err: Error) => {
  // Print only the message: config errors must not dump env values.
  console.error(`agy-gateway failed to start: ${err.message}`);
  process.exit(1);
});
