import { expect } from 'chai';
import { parseMetasploit } from '../src/ingestion/artifacts.js';
import {
  type KnownFacts,
  carryForward,
  dateByNvdHistory,
  eventsFor,
  fingerprintOf,
} from '../src/ingestion/changes.js';
import { type StoryFacts, toFacts } from '../src/ingestion/facts.js';
import { type Signal, isHttpUrl } from '../src/ingestion/signals.js';
import { normalizeUrl } from '../src/libs/url.js';
import { chromeKev, chromeNvd, recordFacts } from './ingestion.test.js';

const NOW = new Date('2026-11-20T00:00:00Z');
const chromeFacts = (): StoryFacts =>
  toFacts(chromeNvd(), chromeKev(), { score: 0.068, percentile: 0.94776 });
const signal = (source: Signal['source'], postedAt: string): Signal => ({
  source,
  url: `https://example.test/${source}/${postedAt}`,
  title: 'post',
  text: 'post',
  postedAt: new Date(postedAt),
  cveIds: ['CVE-2026-125350'],
});
const known = (facts: StoryFacts, overrides: Partial<KnownFacts> = {}): KnownFacts => ({
  ...facts,
  artifactUrls: facts.artifacts.map(({ url }) => url),
  hasArtifactBaseline: true,
  verifiedAt: new Date('2026-11-12T00:00:00Z'),
  ...overrides,
});
const details = (before: KnownFacts | null, after: StoryFacts): string[] =>
  eventsFor(before, after, [], NOW).map((event) => event.detail);

describe('story events', () => {
  it('starts a story with publication, first report and KEV listing', () => {
    const signals = [
      signal('hackernews', '2026-11-12T10:00:00Z'),
      signal('cisa-kev', '2026-11-11T00:00:00Z'),
    ];
    const events = eventsFor(null, chromeFacts(), signals, NOW);
    expect(events.map((event) => [event.kind, event.detail])).to.deep.equal([
      ['published', 'Published to NVD'],
      ['reported', 'First reported by CISA KEV'],
      ['kev_added', 'Added to CISA KEV'],
    ]);
  });

  it('records old and new value of every change and nothing when nothing changed', () => {
    const facts = chromeFacts();
    const before = known(facts, {
      cvssScore: 7.5,
      kevAdded: null,
      exploitation: 'poc',
      fixedVersions: [],
      patchUrl: null,
    });
    const events = eventsFor(before, facts, [], NOW);
    expect(
      events.map(({ kind, detail, oldValue, newValue }) => [kind, detail, oldValue, newValue]),
    ).to.deep.equal([
      ['kev_added', 'Added to CISA KEV', null, '2026-11-10'],
      ['cvss_changed', 'CVSS increased: 7.5 → 8.8', '7.5 (CVSS 3.1)', '8.8 (CVSS 3.1)'],
      ['fix_released', 'Fixed in 157.0.8103.50', null, '157.0.8103.50'],
    ]);
    expect(details(known(facts), facts)).to.deep.equal([]);
  });

  it('lists six fixed versions of a fix and counts the rest', () => {
    const wordpress = recordFacts('CVE-2026-119977');
    const before = known(wordpress, { fixedVersions: [], patchUrl: null });
    expect(details(before, wordpress)).to.deep.equal([
      'Fixed in 7.1.4, 7.0.8, 6.9.11, 6.8.12, 6.7.11, 6.6.11 and 19 more',
    ]);
  });

  it('names CVSS versions on a new rating and does not repeat exploitation after a KEV listing', () => {
    const facts = chromeFacts();
    const rated40 = known(facts, { cvssScore: 9.1, cvssVersion: '4.0', exploitation: 'none' });
    expect(details(rated40, facts)).to.deep.equal(['CVSS 4.0 9.1 → CVSS 3.1 8.8']);
    expect(details(known(facts, { cvssScore: null, cvssVersion: null }), facts)).to.deep.equal([
      'CVSS rated 8.8',
    ]);
    // Without a KEV listing, CISA's SSVC turning active is the news.
    const unlisted = { ...facts, kevAdded: null };
    expect(details(known(unlisted, { exploitation: 'none' }), unlisted)).to.deep.equal([
      'CISA reports active exploitation',
    ]);
  });

  it('records changes in the other direction too', () => {
    const facts = { ...chromeFacts(), isRansomware: true };
    const unlisted = { ...facts, kevAdded: null, isRansomware: false };
    expect(details(known(facts), unlisted)).to.deep.equal(['Removed from CISA KEV']);
    expect(details(known(facts), { ...facts, isRansomware: false })).to.deep.equal([
      'CISA no longer links it to ransomware campaigns',
    ]);
    expect(details(known(facts, { isRansomware: false }), facts)).to.deep.equal([
      'CISA links it to ransomware campaigns',
    ]);
    expect(details(known(unlisted), { ...unlisted, exploitation: 'none' })).to.deep.equal([
      'CISA no longer reports active exploitation',
    ]);
    // KEV still lists it as exploited: an SSVC value moving on does not contradict that.
    expect(details(known(facts), { ...facts, exploitation: 'none' })).to.deep.equal([]);
    expect(details(known(facts, { cvssScore: 9.8 }), facts)).to.deep.equal([
      'CVSS decreased: 9.8 → 8.8',
    ]);
  });

  it('records a changed list of fixed versions but not a reordered one', () => {
    const facts = { ...chromeFacts(), fixedVersions: ['2.0', '1.5'] };
    expect(details(known(facts, { fixedVersions: ['1.5', '2.0'] }), facts)).to.deep.equal([]);
    expect(details(known(facts, { fixedVersions: ['1.5'] }), facts)).to.deep.equal([
      'Fixed versions changed to 2.0, 1.5',
    ]);
    expect(details(known(facts), { ...facts, fixedVersions: [] })).to.deep.equal([
      'Fixed versions no longer listed',
    ]);
  });

  it('keeps the last verified value when the source states none', () => {
    const facts = chromeFacts();
    const silent = { ...facts, cvssScore: null, cvssVersion: null, exploitation: null };
    const merged = carryForward(silent, known(facts));
    expect(merged).to.include({ cvssScore: 8.8, cvssVersion: '3.1', exploitation: 'active' });
    expect(details(known(facts), merged)).to.deep.equal([]);
  });

  it('records every new exploit artifact once, but not the ones found on the first look', () => {
    const facts: StoryFacts = {
      ...chromeFacts(),
      artifacts: [
        { kind: 'nuclei', url: 'https://example.test/nuclei', title: 'n' },
        { kind: 'metasploit', url: 'https://example.test/msf-1', title: 'Chrome RCE' },
        { kind: 'metasploit', url: 'https://example.test/msf-2', title: 'Chrome escape' },
        { kind: 'poc', url: 'https://example.test/poc', title: 'p' },
      ],
    };
    const before = known(facts, { artifactUrls: ['https://example.test/nuclei'] });
    expect(details(before, facts)).to.deep.equal([
      'Metasploit module available: Chrome RCE',
      'Metasploit module available: Chrome escape',
      'Public exploit listed by NVD',
    ]);
    expect(details({ ...before, hasArtifactBaseline: false }, facts)).to.deep.equal([]);
  });
});

describe('event dates and identity', () => {
  const facts = chromeFacts();
  const [cvss] = eventsFor(known(facts, { cvssScore: 7.5 }), facts, [], NOW);
  const change = (id: string, createdAt: string, types: string[]) => ({
    id,
    createdAt: new Date(createdAt),
    types,
  });
  const lastVerifiedAt = new Date('2026-11-18T00:00:00Z');

  it('takes the date and id of a change from the NVD history', () => {
    const history = [
      change('old', '2026-11-10T20:19:09Z', ['CVSS V3.1']),
      change('other', '2026-11-19T11:00:00Z', ['Reference']),
      change('rating', '2026-11-19T10:00:00Z', ['CVSS V3.1', 'CWE']),
    ];
    const { events } = dateByNvdHistory(cvss ? [cvss] : [], history, lastVerifiedAt);
    expect(events[0]?.occurredAt.toISOString()).to.equal('2026-11-19T10:00:00.000Z');
    expect(events[0]?.changeId).to.equal('rating');
  });

  it('does not report a difference the NVD history does not show', () => {
    const history = [change('old', '2026-11-10T20:19:09Z', ['CVSS V3.1'])];
    const dated = dateByNvdHistory(cvss ? [cvss] : [], history, lastVerifiedAt);
    expect(dated.events).to.deep.equal([]);
    expect(dated.unconfirmed).to.deep.equal([cvss]);
  });

  it('gives the same change one fingerprint and a later identical change another', () => {
    const event = { ...cvss!, changeId: 'rating' };
    const seenLater = { ...event, occurredAt: new Date('2026-12-01T00:00:00Z') };
    expect(fingerprintOf(seenLater)).to.equal(fingerprintOf(event));
    expect(fingerprintOf({ ...event, changeId: 'rating-2' })).to.not.equal(fingerprintOf(event));
  });
});

describe('publication and artifact identity', () => {
  it('gives one page one URL, whatever tracking a post added', () => {
    const page = 'https://example.test/a?id=7';
    expect(normalizeUrl('https://Example.test/a?utm_source=x&id=7&fbclid=y#top')).to.equal(page);
    expect(normalizeUrl('https://example.test/a/')).to.equal('https://example.test/a');
    expect(normalizeUrl('http://example.test/#/adv/1')).to.equal('http://example.test/#/adv/1');
    expect(isHttpUrl('https://[x')).to.equal(false);
  });

  it('maps Metasploit modules to every CVE they reference', () => {
    const pairs = parseMetasploit({
      'exploit/x': {
        name: 'X RCE',
        path: '/modules/exploits/x.rb',
        references: ['CVE-2026-1111', 'URL-https://x.test', 'CVE-2026-2222'],
      },
    });
    const artifact = {
      kind: 'metasploit',
      url: 'https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/x.rb',
      title: 'X RCE',
    };
    expect(pairs).to.deep.equal([
      ['CVE-2026-1111', artifact],
      ['CVE-2026-2222', artifact],
    ]);
  });
});
