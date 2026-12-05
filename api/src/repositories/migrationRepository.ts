import { readdir, readFile } from 'node:fs/promises';
import { pool } from '../libs/db.js';
import { createLogger } from '../libs/logger.js';

const log = createLogger('[MIGRATIONS]');
const MIGRATIONS_DIR = new URL('../../migrations/', import.meta.url);

export const runMigrations = async (): Promise<void> => {
  await pool.query(
    'CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())',
  );
  const applied = await pool.query<{ version: string }>('SELECT version FROM schema_migrations');
  const appliedVersions = new Set(applied.rows.map((row) => row.version));
  const files = await readdir(MIGRATIONS_DIR);
  const pending = files
    .filter((file) => file.endsWith('.sql') && !appliedVersions.has(file))
    .sort();
  for (const file of pending) {
    const sql = await readFile(new URL(file, MIGRATIONS_DIR), 'utf8');
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(sql);
      await client.query('INSERT INTO schema_migrations (version) VALUES ($1)', [file]);
      await client.query('COMMIT');
      log.info('migration.applied', { version: file });
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }
};
