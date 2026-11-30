import path from 'node:path';
import { AccountRegistry, defaultExec } from './accounts.js';
import { buildApp } from './app.js';
import { loadConfig } from './config.js';
import { spawnRunner } from './runner.js';
import { TaskManager } from './tasks.js';

async function main() {
  const cfg = loadConfig();
  const accounts = new AccountRegistry({
    accountsDir: cfg.accountsDir,
    trustedDir: path.join(cfg.workspaceDir, 'tasks'),
    forceFileTokenStorage: cfg.forceFileTokenStorage,
    exec: defaultExec(cfg.agyBin),
    refreshIntervalMs: cfg.healthCheckIntervalMs,
  });
  await accounts.scan();
  let app: Awaited<ReturnType<typeof buildApp>> | undefined;
  const log = {
    info: (o: object, msg: string) => app?.log.info(o, msg),
    warn: (o: object, msg: string) => app?.log.warn(o, msg),
  };
  const tasks = new TaskManager(cfg, spawnRunner(cfg.agyBin, [], cfg.killGraceMs), accounts, log);
  await tasks.init();
  app = await buildApp({ cfg, tasks, accounts });

  await tasks.cleanup();
  tasks.startCleanup();
  if (cfg.healthCheck) accounts.start();

  const shutdown = async (signal: string) => {
    app?.log.info({ signal }, 'shutting down');
    accounts.stop();
    await app?.close();
    await tasks.close();
    process.exit(0);
  };
  process.once('SIGTERM', () => void shutdown('SIGTERM'));
  process.once('SIGINT', () => void shutdown('SIGINT'));

  await app.listen({ host: cfg.host, port: cfg.port });
  app.log.info(
    { tokens: cfg.tokens.length, accounts: accounts.list().length, concurrency: cfg.maxConcurrency, workspace: cfg.workspaceDir },
    'agy-gateway ready',
  );
}

main().catch((err: Error) => {
  // Print only the message: config errors must not dump env values.
  console.error(`agy-gateway failed to start: ${err.message}`);
  process.exit(1);
});
