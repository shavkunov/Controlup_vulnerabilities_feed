import { expect } from 'chai';
import type { Candidate } from '../src/ingestion/candidates.js';
import { extractNew, type VulnerabilityClaim } from '../src/ingestion/extractor.js';
import type { KevEntry } from '../src/ingestion/primary.js';
import { type Signal } from '../src/ingestion/signals.js';
import {
  type Resolver,
  type ResolverAnswer,
  createResolver,
  groundAnswer,
  resolvePending,
} from '../src/ingestion/resolver.js';
import { pool } from '../src/libs/db.js';
import { type Publication, findPublications } from '../src/repositories/claimRepository.js';
import { claim, clearPublications, signal } from './extractor.test.js';
import { startOpenAiStub } from './openaiStub.js';

const NOW = new Date('2026-11-21T00:00:00Z');
const SINCE = new Date('2026-11-01T00:00:00Z');
const HOURS_7 = 7 * 3_600_000;
const ADVISORY = 'https://fortiguard.fortinet.com/psirt/FG-IR-26-001';
const POST = 'FortiOS authentication bypass is exploited in the wild';

const nvdRecord = (id: string, value: string) => ({
  cve: { id, published: '2026-11-19T00:00:00.000', descriptions: [{ lang: 'en', value }] },
});
const FORTI = nvdRecord('CVE-2026-1001', 'An authentication bypass in Fortinet FortiOS 7.4.');
const OTHER = nvdRecord('CVE-2026-1002', 'A cross-site scripting flaw in Fortinet FortiOS.');
const WITHDRAWN = nvdRecord('CVE-2026-1003', 'Rejected reason: duplicate of FortiOS.');

const noIdPost = signal('forti', { title: POST, text: POST, cveIds: [] });
const noIdClaim = (overrides: Partial<VulnerabilityClaim> = {}) =>
  claim({
    cve_ids: [],
    vendor: 'Fortinet',
    product: 'FortiOS',
    advisory_urls: [],
    search_queries: ['FortiOS'],
    requires_resolution: true,
    ...overrides,
  });

const answerFor = (cveId: string, recordQuote: string): ResolverAnswer => ({
  outcome: 'matched',
  matches: [
    {
      cve_id: cveId,
      publication_quote: 'FortiOS Authentication  Bypass',
      record_quote: recordQuote,
      reason: 'same product and flaw',
    },
  ],
});

describe('resolve_cves grounding', () => {
  const candidates: Candidate[] = [
    {
      cveId: 'CVE-2026-1001',
      records: [
        { text: FORTI.cve.descriptions[0]?.value ?? '', url: 'https://n' },
        { text: 'CISA lists it as exploited', url: 'https://kev' },
      ],
    },
  ];

  it('accepts a found record with quotes from both texts', () => {
    const answer = answerFor('CVE-2026-1001', 'authentication bypass in Fortinet FortiOS');
    const resolution = groundAnswer(noIdPost, candidates, answer);
    expect(resolution.status).to.equal('resolved');
    expect(resolution.matches[0]).to.include({ cve_id: 'CVE-2026-1001', source_url: 'https://n' });
  });

  it('links the record the quote comes from', () => {
    const answer = answerFor('CVE-2026-1001', 'lists it as exploited');
    const [match] = groundAnswer(noIdPost, candidates, answer).matches;
    expect(match?.source_url).to.equal('https://kev');
  });

  it('accepts quotation marks and passages joined with an ellipsis, not an invented passage', () => {
    const statusOf = (quote: string) =>
      groundAnswer(noIdPost, candidates, answerFor('CVE-2026-1001', quote)).status;
    expect(statusOf('“authentication bypass”')).to.equal('resolved');
    expect(statusOf('“An authentication bypass … FortiOS 7.4”')).to.equal('resolved');
    expect(statusOf('authentication bypass ... in the kernel')).to.equal('pending_verification');
    expect(statusOf('“ … ”')).to.equal('pending_verification');
  });

  it('takes the id in the publication as evidence when the quote is inexact', () => {
    const named = { ...noIdPost, text: 'FortiOS bug CVE-2026-1001', cveIds: ['CVE-2026-1001'] };
    const answer = answerFor('CVE-2026-1001', 'authentication bypass');
    answer.matches.forEach((match) => (match.publication_quote = 'a reworded quote'));
    expect(groundAnswer(named, candidates, answer).matches[0]?.publication_quote).to.equal(
      'CVE-2026-1001',
    );
    expect(groundAnswer(noIdPost, candidates, answer).status).to.equal('pending_verification');
  });

  it('stays pending for an id that was not found, an invented quote or an unclear answer', () => {
    const good = answerFor('CVE-2026-1001', 'authentication bypass');
    const answers: ResolverAnswer[] = [
      answerFor('CVE-2026-7777', 'authentication bypass'),
      answerFor('CVE-2026-1001', 'heap overflow in the kernel'),
      answerFor('CVE-2026-1001', ''),
      { ...good, outcome: 'ambiguous' },
      { ...good, outcome: 'none' },
      { outcome: 'matched', matches: [] },
    ];
    for (const answer of answers) {
      expect(groundAnswer(noIdPost, candidates, answer)).to.deep.equal({
        status: 'pending_verification',
        matches: [],
      });
    }
  });

  it('limits the model to the found ids in the JSON schema', async () => {
    const answer = answerFor('CVE-2026-1001', 'authentication bypass');
    const stub = await startOpenAiStub(answer);
    try {
      const resolve = createResolver({
        apiKey: 'test-key',
        model: 'test-model',
        baseURL: stub.baseURL,
      });
      const publication = { signal: noIdPost, claim: noIdClaim() } as unknown as Publication;
      expect(await resolve?.(publication, candidates)).to.deep.equal(answer);
      expect(stub.requests[0]).to.have.deep.nested.property(
        'text.format.schema.properties.matches.items.properties.cve_id.enum',
        ['CVE-2026-1001'],
      );
      expect(createResolver({ model: 'test-model' })).to.equal(null);
    } finally {
      stub.close();
    }
  });
});

describe('CVE resolution', () => {
  const realFetch = globalThis.fetch;
  let urls: string[] = [];
  let search: { totalResults?: number; vulnerabilities: object[] } = { vulnerabilities: [] };
  let byId: Record<string, object> = {};
  let advisoryPage = '';
  let offered: string[][] = [];
  let offeredRecords: Candidate[] = [];

  beforeEach(async () => {
    await clearPublications();
    urls = [];
    search = { vulnerabilities: [] };
    byId = {};
    advisoryPage = '';
    offered = [];
    globalThis.fetch = async (input, init) => {
      const url = new URL(String(input));
      urls.push(url.href);
      if (url.host !== 'services.nvd.nist.gov') {
        expect(init?.redirect).to.equal('manual');
        return new Response(advisoryPage);
      }
      const record = byId[url.searchParams.get('cveId') ?? ''];
      return Response.json(
        url.searchParams.has('keywordSearch')
          ? search
          : { vulnerabilities: record ? [record] : [] },
      );
    };
  });
  afterEach(() => {
    globalThis.fetch = realFetch;
  });
  after(clearPublications);

  const choose =
    (answer: ResolverAnswer): Resolver =>
    async (_publication, candidates) => {
      offered.push(candidates.map(({ cveId }) => cveId));
      offeredRecords = candidates;
      return answer;
    };
  const store = (post: Signal, stored: VulnerabilityClaim) =>
    extractNew([post], async () => stored);
  const run = (resolve: Resolver | null, now = NOW, kev: KevEntry[] = []) =>
    resolvePending({
      resolve,
      kev,
      since: SINCE,
      now,
      recheckBefore: new Date(now.getTime() - 6 * 3_600_000),
      delayMs: 0,
    });
  const onlyPublication = async (): Promise<Publication> => {
    const [publication] = await findPublications(SINCE);
    if (!publication) {
      throw new Error('no publication stored');
    }
    return publication;
  };
  const FORTI_ANSWER = answerFor('CVE-2026-1001', 'authentication bypass in Fortinet');

  it('finds candidates for a post without an id at NVD and stores the evidence', async () => {
    await store(noIdPost, noIdClaim());
    search = { totalResults: 3, vulnerabilities: [OTHER, FORTI, WITHDRAWN] };
    await run(choose(FORTI_ANSWER));
    expect(offered).to.deep.equal([['CVE-2026-1002', 'CVE-2026-1001']]);
    expect(offeredRecords[0]?.records).to.have.length(1);
    const { status, resolvedCveIds } = await onlyPublication();
    expect({ status, resolvedCveIds }).to.deep.equal({
      status: 'resolved',
      resolvedCveIds: ['CVE-2026-1001'],
    });
    const row = await pool.query('SELECT resolution_evidence FROM publication_claims');
    expect(row.rows[0].resolution_evidence[0]).to.deep.include({
      record_quote: 'authentication bypass in Fortinet',
      source_url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1001',
    });
  });

  it('adds candidates from CISA KEV and official advisories, and fetches no other link', async () => {
    const advisory_urls = [ADVISORY, 'http://127.0.0.1:8000/x', 'https://evil.test/psirt/'];
    await store(
      { ...noIdPost, text: `${POST} ${advisory_urls.join(' ')}` },
      noIdClaim({ advisory_urls }),
    );
    advisoryPage = '<p>CVE-2026-1001</p>';
    byId = { 'CVE-2026-1001': FORTI };
    const kevEntry = (cveID: string, product: string, dateAdded: string): KevEntry => ({
      cveID,
      vendorProject: 'Fortinet',
      product,
      vulnerabilityName: `Fortinet ${product} Vulnerability`,
      dateAdded,
      knownRansomwareCampaignUse: 'Unknown',
    });
    const kev = [
      kevEntry('CVE-2026-1004', 'FortiOS', '2026-11-20'),
      kevEntry('CVE-2026-1005', 'FortiWeb', '2026-11-20'),
      kevEntry('CVE-2020-1006', 'FortiOS', '2021-01-01'),
    ];
    await run(choose(FORTI_ANSWER), NOW, kev);
    expect(offered).to.deep.equal([['CVE-2026-1001', 'CVE-2026-1004']]);
    expect(offeredRecords[1]?.records[0]?.text).to.match(/exploited since 2026-11-20/);
    const hosts = new Set(urls.map((url) => new URL(url).host));
    expect([...hosts]).to.deep.equal(['fortiguard.fortinet.com', 'services.nvd.nist.gov']);
  });

  it('looks up a named id directly and does not search', async () => {
    await store(signal('named'), claim());
    byId = { 'CVE-2026-1111': nvdRecord('CVE-2026-1111', 'A flaw in Microsoft Exchange Server.') };
    await run(
      choose({
        outcome: 'matched',
        matches: [
          {
            cve_id: 'CVE-2026-1111',
            publication_quote: 'Exchange CVE-2026-1111',
            record_quote: 'Microsoft Exchange',
            reason: 'named',
          },
        ],
      }),
    );
    expect(urls).to.have.length(1);
    expect((await onlyPublication()).resolvedCveIds).to.deep.equal(['CVE-2026-1111']);
  });

  it('keeps it pending without asking the model when nothing is found, and retries after 6 hours', async () => {
    await store(noIdPost, noIdClaim());
    await run(choose(FORTI_ANSWER));
    expect((await onlyPublication()).status).to.equal('pending_verification');
    search = { totalResults: 1, vulnerabilities: [FORTI] };
    await run(choose(FORTI_ANSWER), new Date(NOW.getTime() + 3_600_000));
    expect(offered).to.deep.equal([]);
    await run(choose(FORTI_ANSWER), new Date(NOW.getTime() + HOURS_7));
    expect((await onlyPublication()).status).to.equal('resolved');
    await run(choose(FORTI_ANSWER), new Date(NOW.getTime() + 2 * HOURS_7));
    expect(offered).to.have.length(1);
  });

  it('asks once more when the choice is right but the quote is not', async () => {
    await store(noIdPost, noIdClaim());
    search = { totalResults: 1, vulnerabilities: [FORTI] };
    const answers = [answerFor('CVE-2026-1001', 'a reworded quote'), FORTI_ANSWER];
    let calls = 0;
    await run(async () => answers[calls++] ?? null);
    expect(calls).to.equal(2);
    expect((await onlyPublication()).status).to.equal('resolved');
  });

  it('treats a search with more hits than a page as no candidate', async () => {
    await store(noIdPost, noIdClaim());
    search = { totalResults: 6688, vulnerabilities: [FORTI] };
    await run(choose(FORTI_ANSWER));
    expect(offered).to.deep.equal([]);
  });

  it('leaves the status open after an error and goes on with the next publication', async () => {
    await store(noIdPost, noIdClaim());
    await store({ ...noIdPost, url: 'https://bsky.test/second' }, noIdClaim());
    search = { totalResults: 1, vulnerabilities: [FORTI] };
    let calls = 0;
    await run(async () => {
      calls += 1;
      throw new Error('timeout');
    });
    expect(calls).to.equal(2);
    const publications = await findPublications(SINCE);
    expect(publications.map(({ status }) => status)).to.deep.equal([null, null]);
    expect(publications.every(({ checkedAt }) => checkedAt !== null)).to.equal(true);
  });

  it('skips irrelevant publications and does nothing without a key', async () => {
    await store(noIdPost, noIdClaim({ is_relevant: false }));
    await run(choose(FORTI_ANSWER));
    await store(signal('named'), claim());
    await run(null);
    expect(urls).to.deep.equal([]);
  });
});
