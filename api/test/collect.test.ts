import { expect } from 'chai';
import { blueskySearchUrl, collectSignals, productTerms } from '../src/ingestion/signals.js';
import { env } from '../src/libs/env.js';
import { chromeKev, fixture } from './ingestion.test.js';

describe('Bluesky keyword search', () => {
  const since = new Date('2026-11-20T00:00:00Z');
  const queryOf = (url: string) => new URL(url).searchParams.get('q');

  it('searches each keyword as a phrase together with CVE', () => {
    expect(queryOf(blueskySearchUrl('CVE', since))).to.equal('CVE');
    expect(queryOf(blueskySearchUrl('actively exploited', since))).to.equal(
      '"actively exploited" CVE',
    );
  });

  it('turns inventory names into search terms', () => {
    const names = [
      'Google Chrome',
      'Windows 11 Version 25H2',
      'macOS Sequoia (15.7)',
      'macOS 26.5',
    ];
    expect(
      productTerms([...names, 'Windows 11 Version 24H2', '7-Zip', 'Python 3.14']),
    ).to.deep.equal(['Google Chrome', 'Windows', 'macOS Sequoia', 'macOS', '7-Zip', 'Python']);
    expect(
      productTerms(Array.from({ length: 60 }, (_item, index) => `Product${index}x`)),
    ).to.have.length(40);
  });

  it('asks for older pages by time, searches the products and stops at an empty page', async () => {
    const realFetch = globalThis.fetch;
    const allSources = env.NEWS_SOURCES;
    const untils: (string | null)[] = [];
    const post = (id: string, createdAt: string, indexedAt = createdAt) => ({
      uri: `at://x/app.bsky.feed.post/${id}`,
      indexedAt,
      author: { handle: 'x.test' },
      record: { text: `CVE-2026-100${id} in Chrome`, createdAt },
    });
    // The author dates post 3 before the window; the search still returns it.
    const pages = [
      [post('1', '2026-11-28T00:00:00.000Z'), post('2', '2026-11-27T00:00:00.000Z')],
      [
        post('3', '2020-01-01T00:00:00.000Z', '2026-11-26T00:00:00.000Z'),
        post('4', '2026-11-25T00:00:00.000Z'),
      ],
      [],
    ];
    globalThis.fetch = async (input) => {
      const url = String(input);
      if (queryOf(url) !== '"Google Chrome" CVE') {
        return Response.json({ posts: [] });
      }
      untils.push(new URL(url).searchParams.get('until'));
      return Response.json({ posts: pages[untils.length - 1] });
    };
    env.NEWS_SOURCES = ['bluesky'];
    try {
      const signals = await collectSignals(since, [], ['Google Chrome']);
      expect(untils).to.deep.equal([null, '2026-11-27T00:00:00.000Z', '2026-11-25T00:00:00.000Z']);
      expect(signals.map(({ url }) => url.slice(-1))).to.deep.equal(['1', '2', '4']);
    } finally {
      globalThis.fetch = realFetch;
      env.NEWS_SOURCES = allSources;
    }
  });

  it('keeps every post found, with or without an id or keyword: the model decides', async () => {
    const texts = [
      'MailAssure #ZeroDay in KEV',
      'MONAI: active exploitation',
      'My CVE grid layout',
    ];
    const posts = texts.map((text, index) => ({
      uri: `at://x/app.bsky.feed.post/${index}`,
      author: { handle: 'x.test' },
      record: { text, createdAt: '2026-11-29T19:24:02Z' },
    }));
    const realFetch = globalThis.fetch;
    const allSources = env.NEWS_SOURCES;
    globalThis.fetch = async () => Response.json({ posts });
    env.NEWS_SOURCES = ['bluesky'];
    try {
      const signals = await collectSignals(since, []);
      expect(signals.map(({ text }) => text.trim())).to.deep.equal(texts);
    } finally {
      globalThis.fetch = realFetch;
      env.NEWS_SOURCES = allSources;
    }
  });

  it('keeps a post found by several keywords once and survives a failed or odd answer', async () => {
    const realFetch = globalThis.fetch;
    const queries: (string | null)[] = [];
    // An embed that is not a link card (here an image) must not cost the whole answer.
    const body = JSON.parse(fixture('bluesky.json'));
    body.posts.push({
      uri: 'at://did:plc:x/app.bsky.feed.post/3noise',
      author: { handle: 'x.test' },
      record: { text: 'My CVE grid layout', createdAt: '2026-11-29T19:24:02Z' },
    });
    body.posts[0].record.embed = { images: [] };
    globalThis.fetch = async (input) => {
      const url = String(input);
      if (!url.includes('api.bsky.app')) {
        return new Response('', { status: 404 });
      }
      queries.push(queryOf(url));
      const isFailing = queryOf(url)?.includes('RCE');
      return isFailing ? new Response('', { status: 400 }) : Response.json(body);
    };
    try {
      const signals = await collectSignals(since, []);
      expect([...new Set(queries)]).to.have.members([
        'CVE',
        '"zero-day" CVE',
        '"actively exploited" CVE',
        '"RCE" CVE',
        '"critical vulnerability" CVE',
        '"PoC" CVE',
      ]);
      expect(signals).to.have.length(body.posts.length);
    } finally {
      globalThis.fetch = realFetch;
    }
  });
});

describe('NEWS_SOURCES', () => {
  it('requests only the listed sources and adds no CISA KEV signals', async () => {
    const realFetch = globalThis.fetch;
    const allSources = env.NEWS_SOURCES;
    const hosts = new Set<string>();
    globalThis.fetch = async (input) => {
      hosts.add(new URL(String(input)).host);
      return new Response(fixture('bluesky.json'));
    };
    env.NEWS_SOURCES = ['bluesky'];
    try {
      const signals = await collectSignals(new Date('2026-11-01T00:00:00Z'), [chromeKev()]);
      expect([...hosts]).to.deep.equal(['api.bsky.app']);
      expect(new Set(signals.map((item) => item.source))).to.deep.equal(new Set(['bluesky']));
    } finally {
      globalThis.fetch = realFetch;
      env.NEWS_SOURCES = allSources;
    }
  });
});
