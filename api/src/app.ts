import cors from 'cors';
import express, { type Express } from 'express';
import { env } from './libs/env.js';
import { errorHandler, notFoundHandler } from './libs/errors.js';
import { requestLogging } from './libs/logger.js';
import routes from './routes.js';

export const createApp = (): Express => {
  const app = express();
  app.disable('x-powered-by');
  app.use(requestLogging);
  app.use(cors({ origin: env.CORS_ORIGIN }));
  app.use(express.json({ limit: '100kb' }));
  app.use(routes());
  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
};
