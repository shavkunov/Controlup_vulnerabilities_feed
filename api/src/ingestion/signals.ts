import { z } from 'zod';
import { decodeEntities } from '../libs/entities.js';
import { env } from '../libs/env.js';
import { createLogger } from '../libs/logger.js';
import { normalizeUrl } from '../libs/url.js';
import { fetchJson, fetchText } from './http.js';
import { type KevEntry, kevCatalogUrl } from './primary.js';

const log = createLogger('[SIGNALS]');

export const SOURCE_LABELS = {
  'cisa-kev': 'CISA KEV',
  thehackernews: 'The Hacker News',
  securityweek: 'SecurityWeek',
  hackernews: 'Hacker News',
  bluesky: 'Bluesky',
} as const;
export type SourceName = keyof typeof SOURCE_LABELS;

// Curated outlets: the model reads their articles before posts, as they are fewer and name the CVE.
export const EDITORIAL_SOURCES: ReadonlySet<SourceName> = new Set([
  'cisa-kev',
  'thehackernews',
  'securityweek',
]);

const RSS_FEEDS = {
  thehackernews: 'https://feeds.feedburner.com/TheHackersNews',
  securityweek: 'https://www.securityweek.com/feed/',
} as const;

const BLUESKY_SEARCH = 'https://api.bsky.app/xrpc/app.bsky.feed.searchPosts';
const BLUESKY_KEYWORDS = [
  'CVE',
  'zero-day',
  'actively exploited',
  'RCE',
  'critical vulnerability',
  'PoC',
];
const MAX_PRODUCTS = 40;
const BLUESKY_PAGE = 100;
const BLUESKY_MAX_PAGES = 20;
const BLUESKY_PARALLEL = 8;

export const isEditorial = ({ source }: { source: SourceName }): boolean =>
  EDITORIAL_SOURCES.has(source);

export type Signal = {
  source: SourceName;
  url: string;
  title: string;
  text: string;
  postedAt: Date;
  // Set by CISA KEV, the model (extractor) or the resolver; a collected publication has none.
  cveIds: string[];
};

export const isHttpUrl = (url: string): boolean => /^https?:\/\//i.test(url) && URL.canParse(url);

const CVE_PATTERN = /\bCVE-\d{4}-\d{4,7}\b/gi;
const MAX_TITLE_LENGTH = 300;
const MAX_TEXT_LENGTH = 4_000;

// Ids of primary-source pages (vendor advisories) only; publications are read by the model.
export const extractCveIds = (text: string): string[] => [
  ...new Set((text.match(CVE_PATTERN) ?? []).map((id) => id.toUpperCase())),
];

const toTitle = (text: string): string =>
  text.replace(/\s+/g, ' ').trim().slice(0, MAX_TITLE_LENGTH);

// The model reads the CVE ids, so the text it gets is all there is.
const publicationText = (text: string): Pick<Signal, 'text' | 'cveIds'> => ({
  text: text.slice(0, MAX_TEXT_LENGTH),
  cveIds: [],
});

const hackerNewsSchema = z.object({
  hits: z.array(
    z.object({
      objectID: z.string(),
      title: z.string(),
      url: z.string().nullish(),
      story_text: z.string().nullish(),
      created_at: z.string(),
    }),
  ),
});

export const parseHackerNews = (body: z.infer<typeof hackerNewsSchema>): Signal[] =>
  body.hits.map((hit) => ({
    source: 'hackernews',
    url: `https://news.ycombinator.com/item?id=${hit.objectID}`,
    title: toTitle(hit.title),
    postedAt: new Date(hit.created_at),
    ...publicationText([hit.title, hit.url, hit.story_text].join(' ')),
  }));

const blueskySchema = z.object({
  posts: z.array(
    z.object({
      uri: z.string(),
      indexedAt: z.string().optional(),
      author: z.object({ handle: z.string() }),
      record: z.object({
        text: z.string(),
        createdAt: z.string(),
        // Links and the link card: posts often name the CVE only there. Odd shapes are ignored.
        facets: z
          .array(z.object({ features: z.array(z.object({ uri: z.string().optional() })) }))
          .optional()
          .catch(undefined),
        embed: z
          .object({
            external: z.object({ uri: z.string(), title: z.string(), description: z.string() }),
          })
          .optional()
          .catch(undefined),
      }),
    }),
  ),
});

type BlueskyRecord = z.infer<typeof blueskySchema>['posts'][number]['record'];

const blueskyText = ({ text, facets = [], embed }: BlueskyRecord): string => {
  const links = facets.flatMap((facet) => facet.features.map((feature) => feature.uri));
  const card = embed?.external;
  return [text, ...links, card?.uri, card?.title, card?.description].join(' ');
};

export const parseBluesky = (body: z.infer<typeof blueskySchema>): Signal[] =>
  body.posts.map((post) => ({
    source: 'bluesky',
    url: `https://bsky.app/profile/${post.author.handle}/post/${post.uri.split('/').pop()}`,
    title: toTitle(post.record.text),
    postedAt: new Date(post.record.createdAt),
    ...publicationText(blueskyText(post.record)),
  }));

const decodeXml = (text: string): string =>
  decodeEntities(text.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').replace(/<[^>]+>/g, ' '));

const xmlTag = (item: string, name: string): string =>
  decodeXml(item.match(new RegExp(`<${name}[^>]*>([\\s\\S]*?)</${name}>`))?.[1] ?? '');

// ponytail: regex over <item> blocks, enough for the two RSS 2.0 feeds used; an XML parser if feeds vary.
export const parseRss = (xml: string, source: SourceName): Signal[] =>
  xml
    .split('<item>')
    .slice(1)
    .map((item) => {
      const title = xmlTag(item, 'title');
      return {
        source,
        url: xmlTag(item, 'link').trim(),
        title: toTitle(title),
        postedAt: new Date(xmlTag(item, 'pubDate')),
        ...publicationText(`${title} ${xmlTag(item, 'description')}`),
      };
    });

export const kevSignals = (kev: KevEntry[]): Signal[] =>
  kev.map((entry) => ({
    source: 'cisa-kev',
    url: kevCatalogUrl(entry.cveID),
    title: entry.vulnerabilityName,
    text: entry.vulnerabilityName,
    postedAt: new Date(`${entry.dateAdded}T00:00:00Z`),
    cveIds: [entry.cveID],
  }));

const fetchHackerNews = async (since: Date): Promise<Signal[]> => {
  const sinceSeconds = Math.floor(since.getTime() / 1000);
  const body = await fetchJson(
    `https://hn.algolia.com/api/v1/search_by_date?query=CVE&tags=story&typoTolerance=false&hitsPerPage=100&numericFilters=created_at_i>${sinceSeconds}`,
    hackerNewsSchema,
  );
  return parseHackerNews(body);
};

// Only posts that name a CVE id can be verified, so every keyword is searched together with "CVE".
export const blueskySearchUrl = (keyword: string, since: Date, until?: Date): string => {
  const query = keyword === 'CVE' ? keyword : `"${keyword}" CVE`;
  const params = {
    q: query,
    sort: 'latest',
    limit: String(BLUESKY_PAGE),
    since: since.toISOString(),
    ...(until ? { until: until.toISOString() } : {}),
  };
  return `${BLUESKY_SEARCH}?${new URLSearchParams(params)}`;
};

// Bluesky sorts by the earlier of the two times; the first is written by the author and can be false.
const oldestPost = (body: z.infer<typeof blueskySchema>, since: Date): Date | undefined => {
  const times = body.posts
    .map(({ record, indexedAt }) =>
      Math.min(Date.parse(record.createdAt), Date.parse(indexedAt ?? record.createdAt)),
    )
    .filter((time) => time > since.getTime());
  return times.length > 0 ? new Date(Math.min(...times)) : undefined;
};

const fetchBluesky = async (keyword: string, since: Date): Promise<Signal[]> => {
  const signals: Signal[] = [];
  let until: Date | undefined;
  // The search cursor is refused without a login, so older pages are asked for by time.
  for (let page = 0; page < BLUESKY_MAX_PAGES; page += 1) {
    let body: z.infer<typeof blueskySchema>;
    try {
      body = await fetchJson(blueskySearchUrl(keyword, since, until), blueskySchema);
    } catch (error) {
      if (page === 0) {
        throw error;
      }
      log.warn('signals.page_failed', { keyword, page, error });
      break;
    }
    signals.push(...parseBluesky(body));
    const oldest = oldestPost(body, since);
    if (!oldest || (until && oldest >= until)) {
      break;
    }
    until = oldest;
  }
  return signals;
};

// A product of the inventory as posts write it: "Windows 11 Version 25H2" is searched as "Windows".
export const productTerms = (productNames: string[]): string[] => {
  const terms = productNames.map((name) =>
    name
      .replace(/\s*\(.*?\)/g, '')
      .replace(/\s+(?:version\s.*|v?\d[\w.]*.*)$/i, '')
      .replace(/"/g, '')
      .trim(),
  );
  return [...new Set(terms.filter((term) => term !== ''))].slice(0, MAX_PRODUCTS);
};

const fetchRss = async (source: keyof typeof RSS_FEEDS): Promise<Signal[]> => {
  const xml = await fetchText(RSS_FEEDS[source]);
  return parseRss(xml, source);
};

// productNames: what the customer runs, most common first. Posts about Chrome or Windows rarely use
// the general keywords, so their names are searched too.
export const collectSignals = async (
  since: Date,
  kev: KevEntry[],
  productNames: string[] = [],
): Promise<Signal[]> => {
  const collectors: { source: SourceName; load: () => Promise<Signal[]> }[] = [
    { source: 'hackernews', load: () => fetchHackerNews(since) },
    ...[...BLUESKY_KEYWORDS, ...productTerms(productNames)].map((keyword) => ({
      source: 'bluesky' as const,
      load: () => fetchBluesky(keyword, since),
    })),
    { source: 'thehackernews', load: () => fetchRss('thehackernews') },
    { source: 'securityweek', load: () => fetchRss('securityweek') },
  ];
  const enabled = collectors.filter(({ source }) => env.NEWS_SOURCES.includes(source));
  const results: PromiseSettledResult<Signal[]>[] = [];
  for (let start = 0; start < enabled.length; start += BLUESKY_PARALLEL) {
    const batch = enabled.slice(start, start + BLUESKY_PARALLEL);
    results.push(...(await Promise.allSettled(batch.map(({ load }) => load()))));
  }
  const signals = env.NEWS_SOURCES.includes('cisa-kev') ? kevSignals(kev) : [];
  results.forEach((result, index) => {
    if (result.status === 'fulfilled') {
      signals.push(...result.value);
    } else {
      log.warn('signals.source_failed', {
        source: enabled[index]?.source,
        error: result.reason,
      });
    }
  });
  // Several keywords find the same post, and one page has several spellings of its URL: keep it once,
  // so the model is not paid twice for it. Whether it is about a vulnerability, the model decides.
  const normalized = signals
    .filter((signal) => isHttpUrl(signal.url))
    .map((signal) => ({ ...signal, url: normalizeUrl(signal.url) }));
  const unique = [...new Map(normalized.map((signal) => [signal.url, signal])).values()];
  return unique.filter((signal) => signal.postedAt >= since);
};
