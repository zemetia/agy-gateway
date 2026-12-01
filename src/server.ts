import path from 'node:path';
import { AccountRegistry, defaultExec } from './accounts.js';
import { acpRunner } from './acp-runner.js';
import { buildApp } from './app.js';
import { createRedactor, loadConfig } from './config.js';
import { spawnRunner } from './runner.js';
import { SessionManager } from './sessions.js';
import { Slots } from './slots.js';
import { TaskManager } from './tasks.js';

async function main() {
  const cfg = loadConfig();
  const redactor = createRedactor(cfg);
  const accounts = new AccountRegistry({
    accountsDir: cfg.accountsDir,
    trustedDir: [path.join(cfg.workspaceDir, 'tasks'), path.join(cfg.workspaceDir, 'sessions')],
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
  // acp (default): permission requests are denied by the gateway. print: `agy -p` in headless auto
  // mode, which may read outside the task workspace without asking (see README).
  const runner =
    cfg.taskEngine === 'acp'
      ? acpRunner({ command: cfg.agyBin, killGraceMs: cfg.killGraceMs, stopGraceMs: cfg.stopGraceMs, mode: cfg.taskMode })
      : spawnRunner(cfg.agyBin, [], cfg.killGraceMs);
  const tasks = new TaskManager(cfg, runner, accounts, log, { slots, redactor });
  await tasks.init();
  const sessions = new SessionManager({ cfg, accounts, redactor, slots });
  await sessions.init();
  sessions.start();
  app = await buildApp({ cfg, tasks, accounts, sessions });

  await tasks.cleanup();
  tasks.startCleanup();
  if (cfg.healthCheck) accounts.start();
  const secretsTimer = setInterval(() => void accounts.syncSecrets(redactor).catch(() => undefined), 60_000);
  secretsTimer.unref();

  const shutdown = async (signal: string) => {
    app?.log.info({ signal }, 'shutting down');
    accounts.stop();
    clearInterval(secretsTimer);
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
