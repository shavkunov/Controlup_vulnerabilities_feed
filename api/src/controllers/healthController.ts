import { Router } from 'express';
import { z } from 'zod';
import { parseInput } from '../libs/errors.js';
import { checkDatabase } from '../services/healthService.js';

export default (): Router => {
  const router = Router();
  router.get('/', async (req, res) => {
    parseInput(z.strictObject({}), req.query, 'INVALID_QUERY');
    await checkDatabase();
    res.json({ status: 'ok' });
  });
  return router;
};
