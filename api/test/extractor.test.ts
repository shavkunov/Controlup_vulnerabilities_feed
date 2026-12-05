import { expect } from 'chai';
import {
  type Extractor,
  type VulnerabilityClaim,
  createExtractor,
  extractNew,
  groundClaim,
} from '../src/ingestion/extractor.js';
import type { Signal } from '../src/ingestion/signals.js';
import { pool } from '../src/libs/db.js';
import { startOpenAiStub, userInput } from './openaiStub.js';

export const signal = (name: string, overrides: Partial<Signal> = {}): Signal => ({
  source: 'bluesky',
  url: `https://bsky.test/${name}`,
  title: `Post ${name}`,
  text: 'Exchange CVE-2026-1111 is exploited https://vendor.test/advisory',
  postedAt: new Date('2026-11-20T00:00:00Z'),
  cveIds: ['CVE-2026-1111'],
  ...overrides,
});

const MODEL_CLAIM = {
  is_relevant: true,
  cve_ids: ['CVE-2026-1111'],
  vendor: 'Microsoft',
  product: 'Exchange Server',
  vulnerability_type: 'RCE',
  affected_versions: ['2019'],
  description: 'Exchange is exploited',
  claimed_facts: ['active_exploitation' as const],
  claimed_severity: 'critical' as const,
  evidence_urls: ['https://vendor.test/advisory'],
  advisory_urls: ['https://vendor.test/advisory'],
  search_queries: ['Exchange Server'],
  requires_resolution: false,
};
export const claim = (overrides: Partial<VulnerabilityClaim> = {}): VulnerabilityClaim => ({
  ...MODEL_CLAIM,
  model: 'test-model',
  ...overrides,
});

// Stands in for the model in job tests: reads the ids from the text it is given.
export const modelReading =
  (isRelevant: boolean, asked: string[] = []): Extractor =>
  async ({ source, title, text }) => {
    asked.push(source);
    return claim({
      is_relevant: isRelevant,
      cve_ids: `${title} ${text}`.match(/CVE-\d{4}-\d+/gi) ?? [],
      advisory_urls: [],
      evidence_urls: [],
      search_queries: [],
    });
  };

export const clearPublications = async (): Promise<void> => {
  await pool.query('TRUNCATE publication_claims');
};

describe('vulnerability claim', () => {
  it('drops CVE ids, links and id searches that the publication does not contain', () => {
    const urls = ['https://vendor.test/advisory', 'https://invented.test', 'advisory'];
    const grounded = groundClaim(
      signal('a'),
      claim({
        cve_ids: ['cve-2026-1111', 'CVE-2026-9999', 'n/a'],
        evidence_urls: urls,
        advisory_urls: urls,
        search_queries: [
          'CVE-2026-9999',
          '2026-9999',
          ' ',
          'Exchange Server',
          'Exchange',
          'x',
          'y',
        ],
      }),
    );
    expect(grounded.cve_ids).to.deep.equal(['CVE-2026-1111']);
    expect(grounded.evidence_urls).to.deep.equal(['https://vendor.test/advisory']);
    expect(grounded.advisory_urls).to.deep.equal(['https://vendor.test/advisory']);
    expect(grounded.search_queries).to.deep.equal(['Exchange Server', 'Exchange', 'x']);
    expect(grounded.requires_resolution).to.equal(false);
  });

  it('keeps an id the model read from a link, in any case, without code finding it first', () => {
    const post = signal('a', { text: 'Patch https://x.test/cve-2026-2222/', cveIds: [] });
    const grounded = groundClaim(post, claim({ cve_ids: [' CVE-2026-2222', 'CVE-2026-2222'] }));
    expect(grounded.cve_ids).to.deep.equal(['CVE-2026-2222']);
  });

  it('requires resolution for a relevant publication without a CVE id, not for an irrelevant one', () => {
    const invented = claim({ cve_ids: ['CVE-2026-9999'] });
    expect(groundClaim(signal('a'), invented).requires_resolution).to.equal(true);
    const irrelevant = claim({ is_relevant: false, cve_ids: [], requires_resolution: true });
    expect(groundClaim(signal('a'), irrelevant).requires_resolution).to.equal(false);
  });
});

describe('extract_vulnerability', () => {
  beforeEach(clearPublications);
  after(clearPublications);

  const storedUrls = async (): Promise<string[]> => {
    const result = await pool.query<{ url: string }>(
      'SELECT url FROM publication_claims ORDER BY url',
    );
    return result.rows.map((row) => row.url);
  };

  it('stores the claim once and asks the model once per publication', async () => {
    let calls = 0;
    const extract: Extractor = async () => {
      calls += 1;
      return claim();
    };
    await extractNew([signal('a')], extract);
    await extractNew([signal('a')], extract);
    expect(calls).to.equal(1);
    const result = await pool.query(
      `SELECT is_relevant, cve_ids, vendor, product, vulnerability_type,
              affected_versions, description, claimed_severity, evidence_urls,
              advisory_urls, search_queries, requires_resolution, model, claimed_facts
         FROM publication_claims`,
    );
    expect(result.rows).to.deep.equal([claim()]);
  });

  it('never asks about a CISA KEV entry and does nothing without a key', async () => {
    await extractNew([signal('kev', { source: 'cisa-kev' })], async () => claim());
    await extractNew([signal('a')], null);
    expect(await storedUrls()).to.deep.equal([]);
    expect(createExtractor({ model: 'test-model' })).to.equal(null);
  });

  it('asks again on the next run after a failure', async () => {
    const failing: Extractor = async ({ url }) => {
      if (url.endsWith('bad')) {
        throw new Error('timeout');
      }
      return claim();
    };
    const signals = [signal('a'), signal('bad')];
    await extractNew(signals, failing);
    expect(await storedUrls()).to.deep.equal(['https://bsky.test/a']);
    await extractNew(signals, async () => claim());
    expect(await storedUrls()).to.have.length(2);
  });

  it('asks about the newest 100 per run and stops after a batch without an answer', async () => {
    const signals = Array.from({ length: 120 }, (_item, index) =>
      signal(String(index), { postedAt: new Date(Date.UTC(2026, 10, 1, 0, index)) }),
    );
    let calls = 0;
    await extractNew(signals, async () => {
      calls += 1;
      return null;
    });
    expect(calls).to.equal(5);
    await extractNew(signals, async () => claim());
    const urls = await storedUrls();
    expect(urls).to.have.length(100);
    expect(urls).to.include('https://bsky.test/119').and.not.include('https://bsky.test/0');
  });

  it('asks about news articles before any post', async () => {
    const asked: string[] = [];
    const extract: Extractor = async ({ title }) => {
      asked.push(title);
      return claim();
    };
    const article = signal('article', {
      source: 'securityweek',
      postedAt: new Date('2026-11-01T00:00:00Z'),
    });
    await extractNew([signal('post'), article], extract);
    expect(asked).to.deep.equal(['Post article', 'Post post']);
  });

  it('sends the publication with a JSON schema and returns the grounded claim', async () => {
    const answer = { ...MODEL_CLAIM, cve_ids: ['CVE-2026-1111', 'CVE-2026-9999'] };
    const stub = await startOpenAiStub(answer);
    try {
      const extract = createExtractor({
        apiKey: 'test-key',
        model: 'test-model',
        baseURL: stub.baseURL,
      });
      expect(await extract?.(signal('a'))).to.deep.equal(claim());
      expect(stub.requests[0]).to.have.nested.property('text.format.strict', true);
      expect(userInput(stub.requests[0])).to.include('Exchange CVE-2026-1111');
    } finally {
      stub.close();
    }
  });
});
