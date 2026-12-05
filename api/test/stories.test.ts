import { expect } from 'chai';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { eventsFor } from '../src/ingestion/changes.js';
import { type StoryFacts, toFacts } from '../src/ingestion/facts.js';
import { rebadgeStories } from '../src/ingestion/refreshJob.js';
import { badgesFor } from '../src/ingestion/rules.js';
import { ruleText } from '../src/ingestion/writer.js';
import { pool } from '../src/libs/db.js';
import { saveStory } from '../src/repositories/storyWriteRepository.js';
import { fixture } from './ingestion.test.js';

const HOUR_MS = 3_600_000;
const hoursAgo = (hours: number): Date => new Date(Date.now() - hours * HOUR_MS);
const nvdFixture = (cveId: string) =>
  JSON.parse(fixture(`nvd-${cveId}.json`)).vulnerabilities[0].cve;

const seed = async (facts: StoryFacts): Promise<void> => {
  const signals = [
    {
      source: 'hackernews' as const,
      url: `https://news.ycombinator.com/item?id=${facts.cveId}`,
      text: 'post',
      title: 'HN',
      postedAt: facts.publishedAt,
      cveIds: [facts.cveId],
    },
    {
      source: 'hackernews' as const,
      url: `https://news.ycombinator.com/item?id=${facts.cveId}-repost`,
      title: 'HN repost',
      text: 'post',
      postedAt: facts.publishedAt,
      cveIds: [facts.cveId],
    },
  ];
  await saveStory(
    {
      ...facts,
      ...badgesFor(facts),
      ...ruleText(facts),
      hasArtifactBaseline: true,
      textAttemptedAt: null,
    },
    signals,
    eventsFor(null, facts, signals, new Date()),
    new Date(),
  );
};

describe('stories API', () => {
  const app = createApp();

  before(async () => {
    const chrome = toFacts(
      nvdFixture('CVE-2026-125350'),
      JSON.parse(fixture('kev.json')).vulnerabilities[0],
      undefined,
      undefined,
    );
    const nfs = toFacts(nvdFixture('CVE-2026-99362'), undefined, undefined, undefined);
    await seed({ ...chrome, publishedAt: hoursAgo(50), kevAdded: null, exploitation: 'active' });
    await seed({ ...nfs, publishedAt: hoursAgo(2) });
    // Another fixing release, so it stays its own card and does not group with nfs.
    await seed({
      ...nfs,
      cveId: 'CVE-2026-0001',
      publishedAt: hoursAgo(24 * 20),
      fixedVersions: ['0.0.1'],
    });
  });
  after(() => pool.query('TRUNCATE stories CASCADE'));

  it('lists the feed newest first with exposure per story', async () => {
    const response = await request(app).get('/api/stories');
    expect(response.status).to.equal(200);
    expect(response.body.pagination).to.deep.equal({
      currentPage: 1,
      pageSize: 50,
      totalRecords: 2,
      numPages: 1,
    });
    expect(response.body.data.map((story: { cveId: string }) => story.cveId)).to.deep.equal([
      'CVE-2026-99362',
      'CVE-2026-125350',
    ]);
    expect(response.body.data[1].exposure).to.deep.equal({
      level: 'affected',
      totalDevices: 5,
      exposedDevices: 2,
      exposedApplications: 2,
      unknownDevices: 1,
      fixedDevices: 2,
      remediableDevices: 2,
      isInCatalog: true,
      possibleDevices: 0,
      possibleApplications: [],
      topApplication: 'Google Chrome',
      firstAction:
        'Update Google Chrome on 2 devices to 157.0.8103.50 or later (and 1 more application)',
    });
  });

  it('does not count remediated or resolved findings as exposed', async () => {
    const response = await request(app).get('/api/stories?window=24h');
    expect(response.body.data).to.have.length(1);
    expect(response.body.data[0].exposure).to.include({
      exposedDevices: 0,
      fixedDevices: 1,
      unknownDevices: 2,
    });
  });

  it('filters by badge and time window', async () => {
    const critical = await request(app).get('/api/stories?filter=critical&window=30d');
    expect(critical.body.data.map((story: { cveId: string }) => story.cveId)).to.deep.equal([
      'CVE-2026-99362',
      'CVE-2026-0001',
    ]);
    const exploited = await request(app).get('/api/stories?filter=exploited');
    expect(exploited.body.data.map((story: { cveId: string }) => story.cveId)).to.deep.equal([
      'CVE-2026-125350',
    ]);
  });

  it('combines filters: every one narrows the list', async () => {
    const ids = async (query: string) => {
      const response = await request(app).get(`/api/stories?window=30d&${query}`);
      expect(response.status, query).to.equal(200);
      expect(response.body.pagination.totalRecords, query).to.equal(response.body.data.length);
      return response.body.data.map((story: { cveId: string }) => story.cveId);
    };
    const [nfs, chrome, old] = ['CVE-2026-99362', 'CVE-2026-125350', 'CVE-2026-0001'];
    expect(await ids('filter=')).to.deep.equal([nfs, chrome, old]);
    expect(await ids('filter=exploited,critical')).to.deep.equal([]);
    expect(await ids('severity=high')).to.deep.equal([chrome]);
    expect(await ids('severity=unrated')).to.deep.equal([]);
    expect(await ids('exposure=affected')).to.deep.equal([chrome]);
    expect(await ids('exposure=not-found')).to.deep.equal([nfs]);
    expect(await ids('exposure=possible&severity=critical')).to.deep.equal([old]);
    expect(await ids('exposure=not-checked')).to.deep.equal([]);
    expect(await ids('sort=exposure')).to.deep.equal([chrome, old, nfs]);
    expect(await ids('sort=exposure&filter=critical')).to.deep.equal([old, nfs]);
    expect(await ids('source=hackernews')).to.have.length(3);
    expect(await ids('source=bluesky')).to.deep.equal([]);
    const fixed = await ids('fix=available');
    const unfixed = await ids('fix=none');
    expect(fixed).to.include(chrome);
    expect([...fixed, ...unfixed]).to.have.members([nfs, chrome, old]);
    expect(await ids('search=cve-2026-125')).to.deep.equal([chrome]);
    expect(await ids('search=%25')).to.deep.equal([]);
    const second = await request(app).get(
      '/api/stories?window=30d&exposure=affected&pageSize=1&page=2',
    );
    expect(second.body.data).to.deep.equal([]);
    expect(second.body.pagination).to.include({ totalRecords: 1, numPages: 1 });
    for (const bad of [
      'filter=nope',
      'severity=9',
      'exposure=no',
      'sort=oldest',
      'source=x',
      'search=',
      'search=a%00',
    ]) {
      const rejected = await request(app).get(`/api/stories?${bad}`);
      expect(rejected.status, bad).to.equal(400);
    }
  });

  it('caps pageSize at 100 and rejects unknown query fields', async () => {
    const capped = await request(app).get('/api/stories?pageSize=500');
    expect(capped.body.pagination.pageSize).to.equal(100);
    const rejected = await request(app).get('/api/stories?sort=asc');
    expect(rejected.status).to.equal(400);
    expect(rejected.body.code).to.equal('INVALID_QUERY');
  });

  it('summarises the week and how much of it hits the environment', async () => {
    const response = await request(app).get('/api/stories/summary');
    expect(response.status).to.equal(200);
    expect(response.body).to.deep.equal({
      window: '7d',
      all: { total: 2, inEnvironment: 1 },
      exploited: { total: 1, inEnvironment: 1 },
      critical: { total: 1, inEnvironment: 0 },
      zeroDay: { total: 0, inEnvironment: 0 },
    });
  });

  it('returns one story with applications, versions, sources and events', async () => {
    const response = await request(app).get('/api/stories/cve-2026-125350');
    expect(response.status).to.equal(200);
    expect(response.body.applications).to.deep.equal([
      {
        name: 'Google Chrome',
        exposedDevices: 2,
        fixedDevices: 2,
        versions: [
          { version: '149.0.7000.10', exposedDevices: 1, fixedDevices: 0 },
          { version: '155.0.8059.85', exposedDevices: 1, fixedDevices: 0 },
          // d2's resolved row says 156.0.8078.74; a row of the same scan says it runs 157.0.8103.52.
          { version: '157.0.8103.50', exposedDevices: 0, fixedDevices: 1 },
          { version: '157.0.8103.52', exposedDevices: 0, fixedDevices: 1 },
        ],
      },
      {
        name: 'Node.js LTS',
        exposedDevices: 1,
        fixedDevices: 0,
        versions: [{ version: '22.11.0', exposedDevices: 1, fixedDevices: 0 }],
      },
    ]);
    expect(response.body.sources).to.have.length(2);
    // Two posts on one site are two publications, not two sources.
    expect(response.body).to.include({ sourceCount: 1, publicationCount: 2 });
    expect(response.body.events[0]).to.have.keys(
      'kind',
      'detail',
      'oldValue',
      'newValue',
      'sourceUrl',
      'occurredAt',
      'detectedAt',
    );
    expect(response.body.artifacts).to.deep.equal([]);
    expect(response.body.events.map((event: { kind: string }) => event.kind)).to.deep.equal([
      'reported',
      'published',
    ]);
    expect(response.body.scan).to.deep.equal({
      asOf: '2026-11-16T06:00:00.000Z',
      staleAfterDays: 7,
    });
  });

  it('answers 404 for an unknown story and 400 for a malformed id', async () => {
    const missing = await request(app).get('/api/stories/CVE-2026-0002');
    expect(missing.status).to.equal(404);
    expect(missing.body).to.deep.equal({
      code: 'STORY_NOT_FOUND',
      message: 'no story for CVE-2026-0002',
      details: {},
    });
    const malformed = await request(app).get('/api/stories/not-a-cve');
    expect(malformed.status).to.equal(400);
  });

  it('drills down to devices per exposure state, consistent with the summary', async () => {
    const names = async (exposure: string) => {
      const response = await request(app).get(
        `/api/stories/CVE-2026-125350/devices?exposure=${exposure}`,
      );
      expect(response.status).to.equal(200);
      expect(response.body.pagination.totalRecords).to.equal(response.body.data.length);
      return response.body.data.map((device: { deviceName: string }) => device.deviceName);
    };
    expect(await names('exposed')).to.deep.equal(['DEVICE-0001', 'DEVICE-0004']);
    const exposed = await request(app).get('/api/stories/CVE-2026-125350/devices');
    expect(exposed.body.data.map((device: { isStale: boolean }) => device.isStale)).to.deep.equal([
      false,
      true,
    ]);
    expect(await names('fixed')).to.deep.equal(['DEVICE-0002', 'DEVICE-0003']);
    const fixed = await request(app).get('/api/stories/CVE-2026-125350/devices?exposure=fixed');
    expect(fixed.body.data[0].applications).to.deep.equal(['Google Chrome 157.0.8103.52']);
    expect(await names('unknown')).to.deep.equal(['DEVICE-0005']);
  });

  it('shows devices that run the product of a CVE no scan has reported as possibly exposed', async () => {
    const response = await request(app).get('/api/stories?window=30d&filter=critical');
    const story = response.body.data.find(
      (item: { cveId: string }) => item.cveId === 'CVE-2026-0001',
    );
    expect(story.exposure).to.include({
      isInCatalog: false,
      exposedDevices: 0,
      possibleDevices: 1,
    });
    expect(story.exposure.possibleApplications).to.deep.equal(['Linux Kernel']);
    expect(story.exposure.firstAction).to.equal(
      'Check Linux Kernel on 1 device: they run it and no scan has assessed this CVE yet',
    );
    const devices = await request(app).get('/api/stories/CVE-2026-0001/devices?exposure=possible');
    expect(devices.body.pagination.totalRecords).to.equal(1);
    expect(devices.body.data[0]).to.include({ deviceName: 'DEVICE-0001' });
    expect(devices.body.data[0].applications).to.deep.equal(['Linux Kernel 6.8.0']);
  });

  it('answers 400, not 500, for a malformed URL and unknown health query fields', async () => {
    const malformed = await request(app).get('/api/stories/%E0%A4%A');
    expect(malformed.status).to.equal(400);
    expect(malformed.body.code).to.equal('INVALID_REQUEST');
    const health = await request(app).get('/health?verbose=1');
    expect(health.status).to.equal(400);
  });

  it('re-applies the badge rules to stored stories', async () => {
    await pool.query("UPDATE stories SET is_critical = false WHERE cve_id = 'CVE-2026-99362'");
    await rebadgeStories();
    const result = await pool.query(
      "SELECT is_critical FROM stories WHERE cve_id = 'CVE-2026-99362'",
    );
    expect(result.rows[0].is_critical).to.equal(true);
  });
});
