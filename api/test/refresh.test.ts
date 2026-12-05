import { expect } from 'chai';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { toFacts } from '../src/ingestion/facts.js';
import { refreshNews } from '../src/ingestion/refreshJob.js';
import { type StoryWriter, createStoryWriter, ruleText } from '../src/ingestion/writer.js';
import { pool } from '../src/libs/db.js';
import { env } from '../src/libs/env.js';
import { modelReading } from './extractor.test.js';
import { fixture } from './ingestion.test.js';
import { userInput } from './openaiStub.js';

const NOW = new Date('2026-11-20T00:00:00Z');

const ROUTES: [RegExp, () => string][] = [
  [/known_exploited_vulnerabilities\.json$/, () => fixture('kev.json')],
  [/hn\.algolia\.com/, () => fixture('hackernews.json')],
  [/api\.bsky\.app/, () => fixture('bluesky.json')],
  [/TheHackersNews$/, () => fixture('thehackernews.xml')],
  [/securityweek\.com/, () => '<rss><channel></channel></rss>'],
  [/cveId=CVE-2026-125350$/, () => fixture('nvd-CVE-2026-125350.json')],
  [/cveId=/, () => '{"vulnerabilities":[]}'],
  [
    /api\.first\.org/,
    () => '{"data":[{"cve":"CVE-2026-125350","epss":"0.068","percentile":"0.94776"}]}',
  ],
  [/nuclei-templates/, () => nucleiIndex],
  [/metasploit-framework/, () => '{}'],
];
let nucleiIndex = '';

const fakeFetch = async (input: string | URL | Request): Promise<Response> => {
  const url = String(input);
  const route = ROUTES.find(([pattern]) => pattern.test(url));
  return route ? new Response(route[1]()) : new Response('unexpected', { status: 404 });
};

const countRows = async () => {
  const result = await pool.query<{ stories: number; sources: number; events: number }>(
    `SELECT (SELECT count(*) FROM stories) AS stories, (SELECT count(*) FROM story_sources) AS sources,
            (SELECT count(*) FROM story_events) AS events`,
  );
  return result.rows[0];
};

describe('news refresh job', () => {
  const realFetch = globalThis.fetch;
  before(() => {
    globalThis.fetch = fakeFetch;
  });
  after(async () => {
    globalThis.fetch = realFetch;
    await pool.query('TRUNCATE stories CASCADE');
  });
  beforeEach(async () => {
    nucleiIndex = '';
    await pool.query('TRUNCATE stories CASCADE');
  });

  const SOURCE_HEADLINE = 'Google Chromium Use-After-Free Vulnerability';
  const aiWriter =
    (headline: string, summary: string): StoryWriter =>
    async () => ({ headline, summary, writtenBy: 'ai' });
  const storedText = async () => {
    const result = await pool.query('SELECT headline, written_by FROM stories WHERE cve_id = $1', [
      'CVE-2026-125350',
    ]);
    return result.rows[0];
  };

  it('keeps AI text that the verified facts support', async () => {
    const headline = 'Chrome flaw lets a web page run code; attackers are exploiting it';
    const writer = aiWriter(headline, 'Update Chrome to 157.0.8103.50.');
    await refreshNews({ now: NOW, delayMs: 0, writer });
    expect(await storedText()).to.deep.equal({ headline, written_by: 'ai' });
  });

  it('shows the source wording instead of AI text with an unsupported number or exploitation', async () => {
    const writers = [
      aiWriter('Chrome flaw fixed in 158.0.1 lets pages run code', 'Attackers are exploiting it.'),
      aiWriter('Chrome flaw lets web pages run code', 'It is not known to be exploited.'),
    ];
    for (const writer of writers) {
      await pool.query('TRUNCATE stories CASCADE');
      await refreshNews({ now: NOW, delayMs: 0, writer });
      expect(await storedText()).to.deep.equal({ headline: SOURCE_HEADLINE, written_by: 'rule' });
    }
  });

  it('drops kept AI text once a re-check contradicts it', async () => {
    const writer = aiWriter('Chrome flaw lets web pages run code', 'Attackers are exploiting it.');
    await refreshNews({ now: NOW, delayMs: 0, writer });
    // As if the text had been written before CISA listed the flaw as exploited.
    await pool.query('UPDATE stories SET summary = $1 WHERE cve_id = $2', [
      'It is not known to be exploited.',
      'CVE-2026-125350',
    ]);
    await refreshNews({ now: new Date(NOW.getTime() + 7 * 3_600_000), delayMs: 0 });
    expect(await storedText()).to.deep.equal({ headline: SOURCE_HEADLINE, written_by: 'rule' });
  });

  it('re-checks a story older than the follow window once posts mention it again', async () => {
    await refreshNews({ now: NOW, delayMs: 0 });
    const longAgo = new Date('2026-09-01T00:00:00Z');
    await pool.query('UPDATE stories SET bumped_at = $1, verified_at = $1 WHERE cve_id = $2', [
      longAgo,
      'CVE-2026-125350',
    ]);
    const later = new Date(NOW.getTime() + 7 * 3_600_000);
    const result = await refreshNews({ now: later, delayMs: 0 });
    expect(result.saved).to.equal(1);
    const story = await pool.query('SELECT verified_at FROM stories WHERE cve_id = $1', [
      'CVE-2026-125350',
    ]);
    expect(story.rows[0].verified_at.toISOString()).to.equal(later.toISOString());
  });

  it('re-checks an old story at once when a Nuclei template appears for it', async () => {
    await refreshNews({ now: NOW, delayMs: 0 });
    // 40 days on, no post or KEV listing of the fixtures is recent: only the Nuclei index names it.
    const later = new Date(NOW.getTime() + 40 * 86_400_000);
    await pool.query('UPDATE stories SET verified_at = $1 WHERE cve_id = $2', [
      new Date(later.getTime() - 3_600_000),
      'CVE-2026-125350',
    ]);
    nucleiIndex =
      '{"ID":"CVE-2026-125350","Info":{"Name":"x"},"file_path":"http/cves/2026/CVE-2026-125350.yaml"}\n';
    const result = await refreshNews({ now: later, delayMs: 0 });
    expect(result.saved).to.equal(1);
    const story = await pool.query('SELECT exploit_url FROM stories WHERE cve_id = $1', [
      'CVE-2026-125350',
    ]);
    expect(story.rows[0].exploit_url).to.match(/nuclei-templates/);
  });

  it('asks the AI writer again only on the 6-hour re-check, not on every run', async () => {
    // With a key set, a story the writer refused (source wording) used to be due on every run.
    const savedKey = env.OPENAI_API_KEY;
    env.OPENAI_API_KEY = 'test-key';
    let calls = 0;
    const writer: StoryWriter = async (facts) => {
      calls += 1;
      return ruleText(facts);
    };
    try {
      const options = { delayMs: 0, writer, extract: null, resolve: null };
      await refreshNews({ ...options, now: NOW });
      await refreshNews({ ...options, now: new Date(NOW.getTime() + 3_600_000) });
      expect(calls).to.equal(1);
      await refreshNews({ ...options, now: new Date(NOW.getTime() + 7 * 3_600_000) });
      expect(calls).to.equal(2);
    } finally {
      env.OPENAI_API_KEY = savedKey;
    }
  });

  for (const isRelevant of [false, true]) {
    it(`does not start a story from ${isRelevant ? 'unresolved' : 'irrelevant'} publications`, async () => {
      const asked: string[] = [];
      const extract = modelReading(isRelevant, asked);
      // Past the KEV window of the fixture, only the two news articles name a CVE.
      const later = new Date(isRelevant ? '2026-12-21T00:00:00Z' : '2026-12-20T00:00:00Z');
      try {
        // Filtered first: the job remembers candidates that NVD rejected.
        const resolve = async () => null;
        const filtered = await refreshNews({ now: later, delayMs: 0, extract, resolve });
        await pool.query('TRUNCATE publication_claims');
        const read = modelReading(true);
        const unfiltered = await refreshNews({ now: later, delayMs: 0, extract: read });
        expect(unfiltered.checked).to.be.greaterThan(0);
        expect(filtered.checked).to.equal(0);
        expect(asked).to.include('thehackernews').and.not.include('cisa-kev');
      } finally {
        await pool.query('TRUNCATE publication_claims');
      }
    });
  }

  it('starts no story from publications the model has not read', async () => {
    // Past the KEV window of the fixture; after the tests above, since the job remembers rejected candidates.
    const later = new Date('2026-12-22T00:00:00Z');
    try {
      expect((await refreshNews({ now: later, delayMs: 0 })).checked).to.equal(0);
      const read = await refreshNews({ now: later, delayMs: 0, extract: modelReading(true) });
      expect(read.checked).to.be.greaterThan(0);
    } finally {
      await pool.query('TRUNCATE publication_claims');
    }
  });

  it('stores one verified story and leaves the same rows when run again', async () => {
    const first = await refreshNews({ now: NOW, delayMs: 0 });
    const rowsAfterFirst = await countRows();
    const second = await refreshNews({ now: new Date(NOW.getTime() + 7 * 3_600_000), delayMs: 0 });
    expect(first.saved).to.equal(1);
    expect(second.saved).to.equal(1);
    expect(await countRows()).to.deep.equal(rowsAfterFirst);
    expect(rowsAfterFirst).to.deep.equal({ stories: 1, sources: 1, events: 3 });
    const story = await pool.query(
      'SELECT is_kev, is_zero_day, written_by, bumped_at FROM stories WHERE cve_id = $1',
      ['CVE-2026-125350'],
    );
    expect(story.rows[0]).to.deep.include({ is_kev: true, is_zero_day: true, written_by: 'rule' });
    expect(story.rows[0].bumped_at.toISOString()).to.equal('2026-11-10T18:17:35.237Z');
  });
});

describe('story writer', () => {
  const facts = () => {
    const nvd = JSON.parse(fixture('nvd-CVE-2026-125350.json')).vulnerabilities[0].cve;
    return toFacts(nvd, undefined, undefined, undefined);
  };
  let server: Server;
  let requestBody: Record<string, unknown> = {};
  let reply: Record<string, unknown> = {};

  before(async () => {
    server = createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => (body += chunk));
      req.on('end', () => {
        requestBody = JSON.parse(body);
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify(reply));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  });
  after(() => server.close());

  const message = (content: Record<string, unknown>) => ({
    id: 'resp_test',
    object: 'response',
    status: 'completed',
    model: 'gpt-6-luna',
    output: [{ id: 'msg_test', type: 'message', role: 'assistant', content: [content] }],
  });

  const writer = () =>
    createStoryWriter({
      apiKey: 'test-key',
      model: 'gpt-6-luna',
      baseURL: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    });

  it('falls back to the rule text without an API key', async () => {
    const text = await createStoryWriter({ model: 'gpt-6-luna' })(facts());
    expect(text).to.deep.equal(ruleText(facts()));
    expect(text.headline).to.equal('Google Chromium Use-After-Free Vulnerability');
  });

  it('decodes HTML entities in the source wording and cuts it at a word', () => {
    const description = `Prior to &quot;gs-ows&quot; &#39;x&#39;&nbsp;&#x27;y&#x27; &ndash; &#9999999; ${'versions '.repeat(80)}end`;
    const { summary } = ruleText({ ...facts(), description });
    expect(summary).to.match(/^Prior to "gs-ows" 'x' 'y' – &#9999999; versions/);
    expect(summary).to.match(/ versions…$/);
    expect(summary.length).to.be.at.most(500);
  });

  it('sends the facts with a JSON schema and uses the parsed headline', async () => {
    reply = message({
      type: 'output_text',
      text: '{"headline":"Chrome flaw lets web pages run code","summary":"Update Chrome."}',
      annotations: [],
    });
    const text = await writer()(facts());
    expect(text).to.deep.equal({
      headline: 'Chrome flaw lets web pages run code',
      summary: 'Update Chrome.',
      writtenBy: 'ai',
    });
    expect(requestBody).to.deep.include({ model: 'gpt-6-luna' });
    expect(requestBody.reasoning).to.deep.equal({ effort: 'none' });
    expect(requestBody.text).to.have.nested.property('format.type', 'json_schema');
    expect(userInput(requestBody)).to.include('CVE-2026-125350');
    expect(requestBody.store).to.equal(false);
  });

  it('sends the reasoning effort it is given', async () => {
    const port = (server.address() as AddressInfo).port;
    await createStoryWriter({
      apiKey: 'test-key',
      model: 'gpt-6-luna',
      baseURL: `http://127.0.0.1:${port}`,
      effort: 'low',
    })(facts());
    expect(requestBody.reasoning).to.deep.equal({ effort: 'low' });
  });

  it('falls back to the rule text on a refusal', async () => {
    reply = message({ type: 'refusal', refusal: 'no' });
    const text = await writer()(facts());
    expect(text.writtenBy).to.equal('rule');
  });
});
