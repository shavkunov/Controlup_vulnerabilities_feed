import { AppError } from '../libs/errors.js';
import { pingDatabase } from '../repositories/healthRepository.js';

export const checkDatabase = async (): Promise<void> => {
  try {
    await pingDatabase();
  } catch (error) {
    throw new AppError(503, 'DB_UNAVAILABLE', 'database unavailable', {}, { cause: error });
  }
};
