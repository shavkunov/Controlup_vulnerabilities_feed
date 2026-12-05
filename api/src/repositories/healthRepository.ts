import { pool } from '../libs/db.js';

export const pingDatabase = async (): Promise<void> => {
  await pool.query('SELECT 1');
};
