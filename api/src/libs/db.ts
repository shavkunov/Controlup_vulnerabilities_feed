import pg from 'pg';
import { env } from './env.js';
import { createLogger } from './logger.js';

const log = createLogger('[DB]');

// date stays 'YYYY-MM-DD' (no local-midnight Date); numeric and COUNT(*) bigint come back as numbers.
pg.types.setTypeParser(pg.types.builtins.DATE, (value) => value);
pg.types.setTypeParser(pg.types.builtins.NUMERIC, (value) => Number(value));
pg.types.setTypeParser(pg.types.builtins.INT8, (value) => Number(value));

export const pool = new pg.Pool({
  connectionString: env.DATABASE_URL,
  max: 10,
  connectionTimeoutMillis: 2000,
});

pool.on('error', (error) => log.error('db.idle_client_error', { error }));
