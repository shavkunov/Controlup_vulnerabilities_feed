import { expect } from 'chai';
import { refreshNews } from '../src/ingestion/refreshJob.js';
import type { StoryWriter } from '../src/ingestion/writer.js';
import { pool } from '../src/libs/db.js';
import { chromeNvd, fixture } from './ingestion.test.js';

const CVE = 'CVE-2026-125350';
const START = new Date('2026-11-20T00:00:00Z');
const hoursLater = (hours: number): Date => new Date(START.getTime() + hours * 3_600_000);

type Upstream = {
  cvss: number;
  ransomware: string;
  history: { id: string; created: string; type: string }[] | null;
  metasploit: Record<string, unknown>;
  epss: string;
  nuclei: string;
  isKevListed: boolean;
};
const initial = (): Upstream => ({
  cvss: 8.8,
  ransomware: 'Unknown',
  history: [],
  metasploit: { other: { name: 'other', path: '/o.rb', references: ['CVE-2020-1111'] } },
  epss: '0.068',
  nuclei: '{"ID":"CVE-2020-1111","file_path":"x.yaml"}',
  isKevListed: true,
});
let upstream = initial();
let requested: string[] = [];

const nvdBody = (): string => {
  const cve = chromeNvd();
  for (const metric of cve.metrics?.cvssMetricV31 ?? []) {
    metric.cvssData.baseScore = upstream.cvss;
  }
  return JSON.stringify({ vulnerabilities: [{ cve }] });
};
const historyBody = (): string | null =>
  upstream.history &&
  JSON.stringify({
    cveChanges: upstream.history.map(({ id, created, type }) => ({
      change: { cveChangeId: id, created, details: [{ type }] },
    })),
  });
const kevBody = (): string => {
  const body = JSON.parse(fixture('kev.json'));
  if (!upstream.isKevListed) {
    body.vulnerabilities[0].cveID = 'CVE-2020-1111';
  }
  body.vulnerabilities[0].knownRansomwareCampaignUse = upstream.ransomware;
  return JSON.stringify(body);
};

const ROUTES: [RegExp, () => string | null][] = [
  [/known_exploited_vulnerabilities\.json$/, kevBody],
  [/hn\.algolia\.com/, () => '{"hits":[]}'],
  [/api\.bsky\.app/, () => '{"posts":[]}'],
  [/TheHackersNews$|securityweek\.com/, () => '<rss></rss>'],
  [/cvehistory.*cveId=CVE-2026-125350$/, historyBody],
  [/cveId=CVE-2026-125350$/, nvdBody],
  [/cveId=/, () => '{"vulnerabilities":[]}'],
  [
    /api\.first\.org/,
    () => `{"data":[{"cve":"${CVE}","epss":"${upstream.epss}","percentile":"0.9"}]}`,
  ],
  [/nuclei-templates/, () => upstream.nuclei],
  [/metasploit-framework/, () => JSON.stringify(upstream.metasploit)],
];

const fakeFetch = async (input: string | URL | Request): Promise<Response> => {
  const url = String(input);
  requested.push(url);
  const body = ROUTES.find(([pattern]) => pattern.test(url))?.[1]();
  return typeof body === 'string' ? new Response(body) : new Response('', { status: 404 });
};

const refresh = (hours: number, writer?: StoryWriter) =>
  refreshNews({ now: hoursLater(hours), delayMs: 0, writer });

const changes = async () => {
  const result = await pool.query(
    `SELECT kind, detail, old_value, new_value, occurred_at, detected_at FROM story_events
      WHERE cve_id = $1 AND kind NOT IN ('published', 'reported', 'kev_added') ORDER BY id`,
    [CVE],
  );
  return result.rows;
};

describe('story history', () => {
  const realFetch = globalThis.fetch;
  before(() => {
    globalThis.fetch = fakeFetch;
  });
  after(async () => {
    globalThis.fetch = realFetch;
    await pool.query('TRUNCATE stories CASCADE');
  });
  beforeEach(async () => {
    upstream = initial();
    requested = [];
    await pool.query('TRUNCATE stories CASCADE');
    await refresh(0);
  });

  it('updates the one story when NVD changes the rating, dated by NVD, without any new post', async () => {
    upstream.cvss = 9.8;
    upstream.history = [{ id: 'r1', created: '2026-11-20T01:10:00', type: 'CVSS V3.1' }];
    await refresh(2);
    await refresh(4);
    expect(await changes()).to.deep.equal([
      {
        kind: 'cvss_changed',
        detail: 'CVSS increased: 8.8 → 9.8',
        old_value: '8.8 (CVSS 3.1)',
        new_value: '9.8 (CVSS 3.1)',
        occurred_at: new Date('2026-11-20T01:10:00Z'),
        detected_at: hoursLater(2),
      },
    ]);
    const stories = await pool.query('SELECT cvss_score, is_critical, bumped_at FROM stories');
    expect(stories.rows).to.deep.equal([
      { cvss_score: 9.8, is_critical: true, bumped_at: new Date('2026-11-20T01:10:00Z') },
    ]);
  });

  it('records a rating that goes up, down and up again as three events', async () => {
    for (const [index, cvss] of [9.8, 8.8, 9.8].entries()) {
      upstream.cvss = cvss;
      const created = hoursLater(index * 2 + 1).toISOString();
      upstream.history?.push({ id: `r${index}`, created, type: 'CVSS V3.1' });
      await refresh(index * 2 + 2);
    }
    const rows = await changes();
    expect(rows.map((row) => row.detail)).to.deep.equal([
      'CVSS increased: 8.8 → 9.8',
      'CVSS decreased: 9.8 → 8.8',
      'CVSS increased: 8.8 → 9.8',
    ]);
  });

  it('keeps the new fact but writes no event for a difference NVD did not record', async () => {
    upstream.cvss = 9.8;
    await refresh(2);
    expect(await changes()).to.deep.equal([]);
    const story = await pool.query('SELECT cvss_score FROM stories');
    expect(story.rows[0].cvss_score).to.equal(9.8);
  });

  it('uses the detection time when the NVD history cannot be read', async () => {
    upstream.cvss = 9.8;
    upstream.history = null;
    await refresh(2);
    const [event] = await changes();
    expect(event.occurred_at).to.deep.equal(hoursLater(2));
  });

  it('adds Metasploit modules as artifacts and reports only those that appear later', async () => {
    const module = (name: string) => ({
      name,
      path: `/modules/exploits/${name}.rb`,
      references: [CVE],
    });
    await pool.query('TRUNCATE stories CASCADE');
    upstream.metasploit = { first: module('first') };
    await refresh(2);
    expect(await changes()).to.deep.equal([]);
    upstream.metasploit = { first: module('first'), second: module('second') };
    // Half an hour later the hourly check is not due: the new module alone triggers it.
    await refresh(2.5);
    await refresh(3);
    const rows = await changes();
    expect(rows.map((row) => row.detail)).to.deep.equal(['Metasploit module available: second']);
    const artifacts = await pool.query('SELECT kind, title FROM story_artifacts ORDER BY title');
    expect(artifacts.rows).to.deep.equal([
      { kind: 'metasploit', title: 'first' },
      { kind: 'metasploit', title: 'second' },
    ]);
  });

  it('records a ransomware link found in the KEV feed at once', async () => {
    upstream.ransomware = 'Known';
    await refresh(0.5);
    const rows = await changes();
    expect(rows.map((row) => row.detail)).to.deep.equal(['CISA links it to ransomware campaigns']);
  });

  it('sees a removal from KEV on an old story nobody mentions, and the listing back after it', async () => {
    await pool.query("UPDATE stories SET bumped_at = '2026-01-01'");
    upstream.isKevListed = false;
    await refresh(24 * 40);
    upstream.isKevListed = true;
    await refresh(24 * 41);
    const result = await pool.query(
      `SELECT kind, is_kev FROM story_events JOIN stories USING (cve_id)
        WHERE kind LIKE 'kev%' ORDER BY occurred_at`,
    );
    expect(result.rows.map((row) => row.kind)).to.deep.equal([
      'kev_added',
      'kev_removed',
      'kev_added',
    ]);
    expect(result.rows[0].is_kev).to.equal(true);
  });

  it('does not take an empty exploit index for the baseline', async () => {
    await pool.query('TRUNCATE stories CASCADE');
    upstream.metasploit = {};
    await refresh(2);
    upstream.metasploit = { first: { name: 'first', path: '/first.rb', references: [CVE] } };
    await refresh(4);
    expect(await changes()).to.deep.equal([]);
    const artifacts = await pool.query('SELECT title FROM story_artifacts');
    expect(artifacts.rows).to.deep.equal([{ title: 'first' }]);
  });

  it('reads EPSS once a day and NVD every hour', async () => {
    const count = (pattern: RegExp) => requested.filter((url) => pattern.test(url)).length;
    upstream.epss = '0.5';
    await refresh(2);
    expect([count(/api\.first\.org/), count(/cves\/2\.0\?cveId=CVE-2026-125350/)]).to.deep.equal([
      1, 2,
    ]);
    await refresh(25);
    expect(count(/api\.first\.org/)).to.equal(2);
    const story = await pool.query('SELECT epss_score FROM stories');
    expect(story.rows[0].epss_score).to.equal(0.5);
  });

  it('asks the AI writer again when a fact changed and keeps its last text when that fails', async () => {
    let calls = 0;
    const ai =
      (headline: string): StoryWriter =>
      async () => {
        calls += 1;
        return { headline, summary: 'Attackers are exploiting it.', writtenBy: 'ai' };
      };
    const headline = async () => {
      const story = await pool.query('SELECT headline FROM stories');
      return story.rows[0].headline;
    };
    await pool.query('TRUNCATE stories CASCADE');
    await refresh(2, ai('Chrome flaw lets pages run code'));
    await refresh(4, ai('not asked: nothing changed'));
    expect(calls).to.equal(1);
    upstream.ransomware = 'Known';
    await refresh(6, ai('Chrome flaw used by ransomware'));
    expect(await headline()).to.equal('Chrome flaw used by ransomware');
    upstream.ransomware = 'Unknown';
    await refresh(8, async () => ({ headline: 'source', summary: 'source', writtenBy: 'rule' }));
    expect(await headline()).to.equal('Chrome flaw used by ransomware');
  });
});
