import { expect } from 'chai';
import { z } from 'zod';
import { UpstreamError, fetchJson, fetchText, retryDelayMs } from '../src/ingestion/http.js';

describe('outbound HTTP client', () => {
  const realFetch = globalThis.fetch;
  let calls: string[] = [];
  const respondWith = (responses: Response[]) => {
    calls = [];
    globalThis.fetch = async (input: string | URL | Request) => {
      calls.push(String(input));
      return responses.shift() ?? new Response('exhausted', { status: 500 });
    };
  };
  after(() => {
    globalThis.fetch = realFetch;
  });

  // Without a usable Retry-After the first retry waits 2 s, so the 1 s wait below tells them apart.
  // performance.now() is monotonic: the Docker VM's wall clock can step during a run.
  it('honors 429 Retry-After in seconds and then succeeds', async () => {
    respondWith([
      new Response('', { status: 429, headers: { 'retry-after': '1' } }),
      new Response('ok'),
    ]);
    const startedAt = performance.now();
    expect(await fetchText('https://upstream.test/a')).to.equal('ok');
    expect(calls).to.have.length(2);
    expect(performance.now() - startedAt).to.be.within(950, 1_500);
  });

  it('waits as long as Retry-After asks, in seconds or as an HTTP date', () => {
    const retryAfter = (value: string) => new Response('', { headers: { 'retry-after': value } });
    expect(retryDelayMs(retryAfter('30'), 1)).to.equal(30_000);
    const inTenSeconds = new Date(Date.now() + 10_000).toUTCString();
    expect(retryDelayMs(retryAfter(inTenSeconds), 1)).to.be.within(8_900, 10_000);
    expect(retryDelayMs(retryAfter('600'), 1)).to.equal(60_000);
    expect(retryDelayMs(undefined, 1)).to.equal(2_000);
  });

  it('does not retry a 404 and reports the status', async () => {
    respondWith([new Response('missing', { status: 404 })]);
    const error = await fetchText('https://upstream.test/b').catch((caught: unknown) => caught);
    expect(error).to.be.instanceOf(UpstreamError).and.include({ status: 404 });
    expect(calls).to.have.length(1);
  });

  it('rejects a response whose shape does not match the schema', async () => {
    respondWith([new Response('<html>challenge</html>')]);
    const error = await fetchJson(
      'https://upstream.test/c',
      z.object({ data: z.array(z.string()) }),
    ).catch((caught: unknown) => caught);
    expect(error).to.be.instanceOf(UpstreamError);
  });
});
