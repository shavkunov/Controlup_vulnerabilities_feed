import { Router } from 'express';
import healthController from './controllers/healthController.js';
import storiesController from './controllers/storiesController.js';

export default (): Router => {
  const router = Router();
  router.use('/health', healthController());
  router.use('/api/stories', storiesController());
  return router;
};
