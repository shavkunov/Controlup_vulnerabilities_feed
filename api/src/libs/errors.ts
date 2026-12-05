import type { ErrorRequestHandler, RequestHandler } from 'express';
import type { z } from 'zod';
import { createLogger } from './logger.js';

type Details = Record<string, unknown>;

export class AppError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details: Details = {},
    readonly logContext: Details = {},
  ) {
    super(message);
    this.name = 'AppError';
  }
}

export const parseInput = <Schema extends z.ZodType>(
  schema: Schema,
  input: unknown,
  code: string,
): z.infer<Schema> => {
  const result = schema.safeParse(input);
  if (!result.success) {
    const issues = result.error.issues.map((issue) => ({
      path: issue.path.join('.'),
      message: issue.message,
    }));
    throw new AppError(400, code, issues[0]?.message ?? 'invalid input', {
      issues,
    });
  }
  return result.data;
};

const isBodyParseError = (error: unknown): boolean =>
  typeof error === 'object' &&
  error !== null &&
  'type' in error &&
  error.type === 'entity.parse.failed';

// Express and body-parser mark client errors (a malformed URL, a body over the limit) with a 4xx status.
const clientErrorStatus = (error: unknown): number | null => {
  const status =
    typeof error === 'object' && error !== null && 'status' in error ? Number(error.status) : NaN;
  return status >= 400 && status < 500 ? status : null;
};

const toAppError = (error: unknown): AppError => {
  if (error instanceof AppError) {
    return error;
  }
  if (isBodyParseError(error)) {
    return new AppError(400, 'INVALID_BODY', 'request body is not valid JSON');
  }
  const status = clientErrorStatus(error);
  if (status !== null) {
    return new AppError(status, 'INVALID_REQUEST', 'request could not be read');
  }
  return new AppError(500, 'INTERNAL', 'internal server error', {}, { cause: error });
};

const log = createLogger('[ERROR-HANDLER]');

export const notFoundHandler: RequestHandler = () => {
  throw new AppError(404, 'NOT_FOUND', 'resource not found');
};

export const errorHandler: ErrorRequestHandler = (error, _req, res, _next) => {
  const appError = toAppError(error);
  const fields = {
    status: appError.status,
    code: appError.code,
    ...appError.logContext,
  };
  if (appError.status >= 500) {
    log.error('request.failed', { ...fields, error });
  } else {
    log.warn('request.rejected', { ...fields, message: appError.message });
  }
  res.status(appError.status).json({
    code: appError.code,
    message: appError.message,
    details: appError.details,
  });
};
