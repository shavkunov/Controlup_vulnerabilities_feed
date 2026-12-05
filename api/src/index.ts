import { createApp } from './app.js';
import { rebadgeStories, startNewsRefresh } from './ingestion/refreshJob.js';
import { pool } from './libs/db.js';
import { env } from './libs/env.js';
import { createLogger } from './libs/logger.js';
import { runMigrations } from './repositories/migrationRepository.js';

const log = createLogger('[BOOTSTRAP]');
const SHUTDOWN_TIMEOUT_MS = 10_000;

await runMigrations();
await rebadgeStories();

const server = createApp().listen(env.PORT, () => {
  log.info('server.started', { port: env.PORT });
  startNewsRefresh();
});

const shutdown = (signal: string): void => {
  log.info('server.stopping', { signal });
  setTimeout(() => process.exit(1), SHUTDOWN_TIMEOUT_MS).unref();
  server.close(() => {
    pool.end().then(
      () => {
        log.info('server.stopped');
        process.exit(0);
      },
      (error: unknown) => {
        log.error('server.stop_failed', { error });
        process.exit(1);
      },
    );
  });
};

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
