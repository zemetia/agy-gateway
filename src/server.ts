import { buildApp } from './app.js';
import { loadConfig } from './config.js';
import { AgyHealth } from './health.js';
import { spawnRunner } from './runner.js';
import { TaskManager } from './tasks.js';

async function main() {
  const cfg = loadConfig();
  const health = cfg.healthCheck ? AgyHealth.forBinary(cfg.agyBin, cfg.healthCheckIntervalMs) : undefined;
  let app: Awaited<ReturnType<typeof buildApp>> | undefined;
  const log = {
    info: (o: object, msg: string) => app?.log.info(o, msg),
    warn: (o: object, msg: string) => app?.log.warn(o, msg),
  };
  const tasks = new TaskManager(cfg, spawnRunner(cfg.agyBin, [], cfg.killGraceMs), log);
  await tasks.init();
  app = await buildApp({ cfg, tasks, health });

  await tasks.cleanup();
  tasks.startCleanup();
  health?.start();

  const shutdown = async (signal: string) => {
    app?.log.info({ signal }, 'shutting down');
    health?.stop();
    await app?.close();
    await tasks.close();
    process.exit(0);
  };
  process.once('SIGTERM', () => void shutdown('SIGTERM'));
  process.once('SIGINT', () => void shutdown('SIGINT'));

  await app.listen({ host: cfg.host, port: cfg.port });
  app.log.info(
    { tokens: cfg.tokens.length, concurrency: cfg.maxConcurrency, workspace: cfg.workspaceDir },
    'agy-gateway ready',
  );
}

main().catch((err: Error) => {
  // Print only the message: config errors must not dump env values.
  console.error(`agy-gateway failed to start: ${err.message}`);
  process.exit(1);
});
