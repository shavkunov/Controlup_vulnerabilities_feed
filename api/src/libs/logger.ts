import { AsyncLocalStorage } from 'node:async_hooks';
import { randomUUID } from 'node:crypto';
import type { RequestHandler } from 'express';

type Level = 'debug' | 'info' | 'warn' | 'error';
type Fields = Record<string, unknown>;

export const requestContext = new AsyncLocalStorage<{ requestId: string }>();

const SECRET_KEY = /pass(word)?|secret|token|api[-_]?key|authorization|cookie/i;
const MAX_DEPTH = 6;
const MAX_KEYS = 50;
const MAX_STRING_LENGTH = 2000;

// ponytail: any repeated reference is reported as [Circular], not only true cycles
export const sanitize = (value: unknown, depth = 0, seen = new WeakSet<object>()): unknown => {
  if (typeof value === 'string') {
    return value.length > MAX_STRING_LENGTH ? `${value.slice(0, MAX_STRING_LENGTH)}…` : value;
  }
  if (typeof value === 'bigint') {
    return value.toString();
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (seen.has(value)) {
    return '[Circular]';
  }
  if (depth >= MAX_DEPTH) {
    return '[Truncated]';
  }
  seen.add(value);
  if (value instanceof Error) {
    const errorFields = {
      ...value,
      name: value.name,
      message: value.message,
      stack: value.stack,
    };
    return sanitize(errorFields, depth, seen);
  }
  if (Array.isArray(value)) {
    const items = value.slice(0, MAX_KEYS).map((item) => sanitize(item, depth + 1, seen));
    return value.length > MAX_KEYS ? [...items, `[+${value.length - MAX_KEYS} more]`] : items;
  }
  const entries = Object.entries(value);
  const result: Fields = {};
  for (const [key, entryValue] of entries.slice(0, MAX_KEYS)) {
    result[key] = SECRET_KEY.test(key) ? '[REDACTED]' : sanitize(entryValue, depth + 1, seen);
  }
  if (entries.length > MAX_KEYS) {
    result['[more]'] = `+${entries.length - MAX_KEYS} keys`;
  }
  return result;
};

const write = (level: Level, context: string, event: string, fields: Fields): void => {
  const line = {
    ...(sanitize(fields) as Fields),
    time: new Date().toISOString(),
    level,
    context,
    event,
    requestId: requestContext.getStore()?.requestId,
  };
  process.stdout.write(`${JSON.stringify(line)}\n`);
};

export const createLogger = (context: string) => ({
  debug: (event: string, fields: Fields = {}) => write('debug', context, event, fields),
  info: (event: string, fields: Fields = {}) => write('info', context, event, fields),
  warn: (event: string, fields: Fields = {}) => write('warn', context, event, fields),
  error: (event: string, fields: Fields = {}) => write('error', context, event, fields),
});

export type Logger = ReturnType<typeof createLogger>;

const accessLog = createLogger('[HTTP]');

export const requestLogging: RequestHandler = (req, res, next) => {
  const requestId = randomUUID();
  const { method, path } = req;
  const startedAt = process.hrtime.bigint();
  res.setHeader('x-request-id', requestId);
  res.on('finish', () => {
    const elapsedMs = Number(process.hrtime.bigint() - startedAt) / 1e6;
    requestContext.run({ requestId }, () => {
      accessLog.info('request.completed', {
        method,
        path,
        status: res.statusCode,
        elapsedMs: Math.round(elapsedMs),
      });
    });
  });
  requestContext.run({ requestId }, next);
};
