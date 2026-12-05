import { expect } from 'chai';
import { readFileSync } from 'node:fs';
import { toFacts } from '../src/ingestion/facts.js';
import { parseNucleiIndex, type NvdCve, type KevEntry } from '../src/ingestion/primary.js';
import { badgesFor, isNewsworthy } from '../src/ingestion/rules.js';
import { parseBluesky, parseHackerNews, parseRss } from '../src/ingestion/signals.js';

export const fixture = (name: string): string =>
  readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');

export const chromeNvd = (): NvdCve =>
  JSON.parse(fixture('nvd-CVE-2026-125350.json')).vulnerabilities[0].cve;
export const chromeKev = (): KevEntry => JSON.parse(fixture('kev.json')).vulnerabilities[0];
const chromeFacts = () =>
  toFacts(chromeNvd(), chromeKev(), { score: 0.068, percentile: 0.94776 }, undefined);
export const recordFacts = (cveId: string) =>
  toFacts(
    JSON.parse(fixture(`nvd-${cveId}.json`)).vulnerabilities[0].cve,
    undefined,
    undefined,
    undefined,
  );

describe('signal parsers (real payloads)', () => {
  it('reads Hacker News stories and links to the HN item, leaving the CVE ids to the model', () => {
    const [first] = parseHackerNews(JSON.parse(fixture('hackernews.json')));
    expect(first?.text).to.include('CVE-2026-99362');
    expect(first?.cveIds).to.deep.equal([]);
    expect(first?.url).to.match(/^https:\/\/news\.ycombinator\.com\/item\?id=\d+$/);
  });

  it('reads Bluesky posts and builds the post URL', () => {
    const posts = parseBluesky(JSON.parse(fixture('bluesky.json')));
    expect(posts[0]?.text).to.include('CVE-2026-138102');
    expect(posts[0]?.url).to.match(/^https:\/\/bsky\.app\/profile\/[^/]+\/post\/\w+$/);
    expect(posts.every(({ cveIds }) => cveIds.length === 0)).to.equal(true);
  });

  it('gives the model the links and link card of a Bluesky post', () => {
    const post = (record: object) => ({
      uri: 'at://did:plc:x/app.bsky.feed.post/3abc',
      author: { handle: 'x.test' },
      record: { text: 'Patch now', createdAt: '2026-11-29T19:24:02Z', ...record },
    });
    const external = { uri: 'https://x.test', title: 'CVE-2026-2222', description: '' };
    const body = {
      posts: [
        post({ facets: [{ features: [{ uri: 'https://x.test/cve-2026-1111/' }] }] }),
        post({ embed: { external } }),
        post({ embed: undefined }),
      ],
    };
    const texts = parseBluesky(body).map((item) => item.text);
    expect(texts[0]).to.include('https://x.test/cve-2026-1111/');
    expect(texts[1]).to.include('CVE-2026-2222');
    expect(texts[2]?.trim()).to.equal('Patch now');
  });

  it('reads RSS items with CDATA descriptions and dates', () => {
    const items = parseRss(fixture('thehackernews.xml'), 'thehackernews');
    expect(items).to.have.length(2);
    expect(items[0]?.title).to.match(/^Drupal Warns/);
    expect(items[0]?.text).to.include('CVE-2026-136716');
    expect(items[0]?.postedAt.toISOString()).to.equal('2026-11-26T07:02:34.000Z');
  });

  it('decodes numeric entities in RSS titles, but no NUL byte', () => {
    const xml =
      '<item><title>&#8216;4HTTP2SHELL&#8217; &amp;lt; Cacti&#0;</title><link>https://a.test/1</link></item>';
    expect(parseRss(xml, 'securityweek')[0]?.title).to.equal('‘4HTTP2SHELL’ &lt; Cacti&#0;');
  });

  it('maps a Nuclei index line to the template URL', () => {
    const templates = parseNucleiIndex(
      '{"ID":"CVE-2026-1","Info":{"Name":"x"},"file_path":"http/cves/2026/CVE-2026-1.yaml"}\n',
    );
    expect(templates.get('CVE-2026-1')).to.equal(
      'https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/CVE-2026-1.yaml',
    );
  });
});

describe('facts from primary sources', () => {
  it('takes CVSS, SSVC exploitation, KEV, fixed version and advisory from NVD and KEV', () => {
    const facts = chromeFacts();
    expect(facts).to.include({
      cvssScore: 8.8,
      cvssVersion: '3.1',
      exploitation: 'active',
      kevAdded: '2026-11-10',
      isRansomware: false,
      epssScore: 0.068,
      vendor: 'Google',
    });
    expect(facts.fixedVersions).to.deep.equal(['157.0.8103.50']);
    expect(facts.advisoryUrl).to.match(/chromereleases\.googleblog\.com/);
    expect(facts.publishedAt.toISOString()).to.equal('2026-11-10T18:17:35.237Z');
  });

  it('calls it a zero-day only when CISA listed it by the day after publication', () => {
    const facts = chromeFacts();
    expect(badgesFor({ ...facts, kevAdded: '2026-11-14' }).isZeroDay).to.equal(false);
  });

  it('marks a KEV entry listed on the day of disclosure as a zero-day', () => {
    expect(badgesFor(chromeFacts())).to.deep.equal({
      isExploited: true,
      isCritical: false,
      isKev: true,
      isRansomware: false,
      isZeroDay: true,
      hasPublicExploit: false,
    });
  });
});

describe('newsworthiness rule', () => {
  it('needs fresh, verified impact', () => {
    expect(isNewsworthy(chromeFacts(), new Date('2026-11-20T00:00:00Z'))).to.equal(true);
    expect(isNewsworthy(chromeFacts(), new Date('2027-01-30T00:00:00Z'))).to.equal(false);
    const quiet = { ...chromeFacts(), kevAdded: null, exploitation: 'none' as const };
    expect(isNewsworthy(quiet, new Date('2026-11-20T00:00:00Z'))).to.equal(false);
  });

  it('admits a CVE likely to be exploited soon (EPSS 0.1+), whatever its CVSS', () => {
    const quiet = { ...chromeFacts(), kevAdded: null, exploitation: 'none' as const };
    expect(isNewsworthy({ ...quiet, epssScore: 0.1 }, new Date('2026-11-20T00:00:00Z'))).to.equal(
      true,
    );
  });
});
