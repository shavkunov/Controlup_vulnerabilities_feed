import { expect } from 'chai';
import { refreshNews } from '../src/ingestion/refreshJob.js';
import { pool } from '../src/libs/db.js';
import { env } from '../src/libs/env.js';
import { findStory } from '../src/repositories/storyReadRepository.js';
import { clearPublications, modelReading } from './extractor.test.js';
import { fixture } from './ingestion.test.js';

// The exposure fixture has CVE-2026-125350 as vulnerable on two devices.
describe('posts about a CVE the scans report', () => {
  const realFetch = globalThis.fetch;
  const allSources = env.NEWS_SOURCES;
  let authors: string[] = [];

  before(() => {
    env.NEWS_SOURCES = ['hackernews', 'bluesky'];
    globalThis.fetch = async (input) => {
      const url = String(input);
      if (url.includes('api.bsky.app')) {
        const posts = authors.map((handle) => ({
          uri: `at://x/app.bsky.feed.post/${handle}`,
          author: { handle },
          record: { text: 'CVE-2026-125350 in Chrome', createdAt: '2026-11-19T00:00:00Z' },
        }));
        return Response.json({ posts });
      }
      if (url.includes('hn.algolia.com')) {
        return Response.json({ hits: [] });
      }
      if (url.endsWith('known_exploited_vulnerabilities.json')) {
        return new Response(fixture('kev.json'));
      }
      return url.endsWith('cveId=CVE-2026-125350')
        ? new Response(fixture('nvd-CVE-2026-125350.json'))
        : new Response('', { status: 404 });
    };
  });
  beforeEach(async () => {
    await pool.query('TRUNCATE stories CASCADE');
    await clearPublications();
  });
  after(async () => {
    globalThis.fetch = realFetch;
    env.NEWS_SOURCES = allSources;
    await pool.query('TRUNCATE stories CASCADE');
    await clearPublications();
  });

  const storiesFrom = async (handles: string[]): Promise<number> => {
    authors = handles;
    const result = await refreshNews({
      now: new Date('2026-11-20T00:00:00Z'),
      delayMs: 0,
      extract: modelReading(true),
      resolve: null,
    });
    return result.saved;
  };

  it('start a story from one post: the primary sources decide, not the number of authors', async () => {
    expect(await storiesFrom(['a.test'])).to.equal(1);
  });

  it('lead a card only until another source reports it', async () => {
    await storiesFrom(['a.test', 'b.test']);
    const first = await findStory('CVE-2026-125350');
    expect(first?.leadSource).to.equal('bluesky');
    await pool.query(
      `INSERT INTO story_sources (cve_id, source, url, title, posted_at)
       VALUES ('CVE-2026-125350', 'securityweek', 'https://sw.test/1', 'Later article', '2026-11-19T12:00Z')`,
    );
    const later = await findStory('CVE-2026-125350');
    expect(later?.leadSource).to.equal('securityweek');
  });
});
