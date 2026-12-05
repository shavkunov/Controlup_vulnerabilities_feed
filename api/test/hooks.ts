import { readFile } from 'node:fs/promises';
import pg from 'pg';
import { pool } from '../src/libs/db.js';
import { runMigrations } from '../src/repositories/migrationRepository.js';

export const mochaHooks = {
  async beforeAll() {
    const admin = new pg.Client({ connectionString: process.env.ADMIN_DATABASE_URL });
    await admin.connect();
    await admin.query('DROP DATABASE IF EXISTS exposure_test WITH (FORCE)');
    await admin.query('CREATE DATABASE exposure_test');
    await admin.end();
    const fixture = await readFile(new URL('./fixtures/exposure.sql', import.meta.url), 'utf8');
    await pool.query(fixture);
    await runMigrations();
  },
  async afterAll() {
    await pool.end();
  },
};
