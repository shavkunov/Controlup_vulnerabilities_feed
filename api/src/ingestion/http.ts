import type { z } from 'zod';
import { createLogger } from '../libs/logger.js';

const log = createLogger('[HTTP-CLIENT]');
const TIMEOUT_MS = 20_000;
const MAX_ATTEMPTS = 3;
const MAX_RETRY_AFTER_MS = 60_000;
const USER_AGENT = 'vulnerability-news/0.1 (home assignment)';

export class UpstreamError extends Error {
  constructor(
    readonly url: string,
    readonly status?: number,
  ) {
    super(`upstream request failed: ${status ?? 'network error'}`);
    this.name = 'UpstreamError';
  }
}

export const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms));

const isRetryable = (status: number): boolean => status === 429 || status >= 500;

export const retryDelayMs = (response: Response | undefined, attempt: number): number => {
  const retryAfter = response?.headers.get('retry-after') ?? '';
  // Retry-After is either delay seconds or an HTTP date.
  const retryAfterMs = /^\d+$/.test(retryAfter)
    ? Number(retryAfter) * 1000
    : Date.parse(retryAfter) - Date.now();
  if (retryAfterMs > 0) {
    return Math.min(retryAfterMs, MAX_RETRY_AFTER_MS);
  }
  return 1000 * 2 ** attempt;
};

export const fetchText = async (
  url: string,
  headers: Record<string, string> = {},
  redirect: RequestRedirect = 'follow',
): Promise<string> => {
  for (let attempt = 1; ; attempt += 1) {
    let response: Response | undefined;
    try {
      response = await fetch(url, {
        headers: { 'user-agent': USER_AGENT, ...headers },
        redirect,
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (response.ok) {
        return await response.text();
      }
    } catch {
      response = undefined;
    }
    const isLastAttempt = attempt === MAX_ATTEMPTS;
    if (isLastAttempt || (response && !isRetryable(response.status))) {
      log.warn('upstream.failed', { url, status: response?.status, attempt });
      throw new UpstreamError(url, response?.status);
    }
    await sleep(retryDelayMs(response, attempt));
  }
};

const parseJsonOrUndefined = (body: string): unknown => {
  try {
    return JSON.parse(body);
  } catch {
    return undefined;
  }
};

export const fetchJson = async <Schema extends z.ZodType>(
  url: string,
  schema: Schema,
  headers: Record<string, string> = {},
): Promise<z.infer<Schema>> => {
  const body = await fetchText(url, headers);
  const parsed = schema.safeParse(parseJsonOrUndefined(body));
  if (!parsed.success) {
    log.warn('upstream.unexpected_shape', { url, issue: parsed.error.issues[0] });
    throw new UpstreamError(url);
  }
  return parsed.data;
};
