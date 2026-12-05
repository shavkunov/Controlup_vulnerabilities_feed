import { z } from 'zod';
import { env } from '../libs/env.js';
import { fetchJson, fetchText } from './http.js';

export const nvdDetailUrl = (cveId: string): string => `https://nvd.nist.gov/vuln/detail/${cveId}`;
export const kevCatalogUrl = (cveId: string): string =>
  `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=${cveId}`;
export const epssUrl = (cveId: string): string => `https://api.first.org/data/v1/epss?cve=${cveId}`;

// NVD timestamps are UTC without a zone suffix.
export const parseNvdTime = (value: string): Date =>
  new Date(/[zZ]|[+-]\d\d:\d\d$/.test(value) ? value : `${value}Z`);

const KEV_FEED =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const NUCLEI_INDEX =
  'https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json';
const EPSS_BATCH = 100;

// An empty catalog would read as every story removed from KEV.
const kevSchema = z.object({
  vulnerabilities: z
    .array(
      z.object({
        cveID: z.string(),
        vendorProject: z.string(),
        product: z.string(),
        vulnerabilityName: z.string(),
        dateAdded: z.string(),
        knownRansomwareCampaignUse: z.string(),
        notes: z.string().optional(),
      }),
    )
    .min(1),
});
export type KevEntry = z.infer<typeof kevSchema>['vulnerabilities'][number];

export const fetchKev = async (): Promise<KevEntry[]> => {
  const body = await fetchJson(KEV_FEED, kevSchema);
  return body.vulnerabilities;
};

const cvssMetricsSchema = z
  .array(
    z.object({
      type: z.string(),
      cvssData: z.object({ baseScore: z.number(), version: z.string() }),
    }),
  )
  .optional();

const nvdCveSchema = z.object({
  id: z.string(),
  published: z.string(),
  descriptions: z.array(z.object({ lang: z.string(), value: z.string() })),
  metrics: z
    .object({
      cvssMetricV40: cvssMetricsSchema,
      cvssMetricV31: cvssMetricsSchema,
      cvssMetricV30: cvssMetricsSchema,
      ssvcV203: z
        .array(
          z.object({ ssvcData: z.object({ options: z.array(z.record(z.string(), z.string())) }) }),
        )
        .optional(),
    })
    .optional(),
  affected: z
    .array(
      z.object({
        affectedData: z.array(
          z.object({
            vendor: z.string().optional(),
            product: z.string().optional(),
            packageName: z.string().optional(),
            versions: z
              .array(
                z.object({
                  version: z.string().optional(),
                  lessThan: z.string().optional(),
                  lessThanOrEqual: z.string().optional(),
                  status: z.string().optional(),
                  versionType: z.string().optional(),
                  changes: z.array(z.object({ at: z.string(), status: z.string() })).optional(),
                }),
              )
              .optional(),
          }),
        ),
      }),
    )
    .optional(),
  configurations: z
    .array(
      z.object({
        nodes: z.array(
          z.object({
            cpeMatch: z.array(
              z.object({
                criteria: z.string(),
                vulnerable: z.boolean(),
                versionEndExcluding: z.string().optional(),
                versionEndIncluding: z.string().optional(),
              }),
            ),
          }),
        ),
      }),
    )
    .optional(),
  references: z
    .array(z.object({ url: z.string(), tags: z.array(z.string()).optional() }))
    .optional(),
  cisaVulnerabilityName: z.string().optional(),
});
export type NvdCve = z.infer<typeof nvdCveSchema>;

const nvdResponseSchema = z.object({
  totalResults: z.number().optional(),
  vulnerabilities: z.array(z.object({ cve: nvdCveSchema })),
});
const NVD_API = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const nvdHeaders = (): Record<string, string> =>
  env.NVD_API_KEY ? { apiKey: env.NVD_API_KEY } : {};

export const fetchNvd = async (cveId: string): Promise<NvdCve | null> => {
  const body = await fetchJson(`${NVD_API}?cveId=${cveId}`, nvdResponseSchema, nvdHeaders());
  return body.vulnerabilities[0]?.cve ?? null;
};

export type NvdChange = { id: string; createdAt: Date; types: string[] };

const nvdHistorySchema = z.object({
  cveChanges: z.array(
    z.object({
      change: z.object({
        cveChangeId: z.string(),
        created: z.string(),
        details: z.array(z.object({ type: z.string() })).default([]),
      }),
    }),
  ),
});

export const fetchNvdHistory = async (cveId: string): Promise<NvdChange[]> => {
  const headers: Record<string, string> = env.NVD_API_KEY ? { apiKey: env.NVD_API_KEY } : {};
  const body = await fetchJson(
    `https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=${cveId}`,
    nvdHistorySchema,
    headers,
  );
  return body.cveChanges.map(({ change }) => ({
    id: change.cveChangeId,
    createdAt: parseNvdTime(change.created),
    types: change.details.map((detail) => detail.type),
  }));
};

// NVD matches records that contain every word and lists the oldest first. A query with more hits
// than one page is too broad to identify a vulnerability, so it counts as no hit.
const MAX_SEARCH_HITS = 100;
export const searchNvd = async (query: string, from: Date, to: Date): Promise<NvdCve[]> => {
  const params = new URLSearchParams({
    keywordSearch: query,
    pubStartDate: from.toISOString(),
    pubEndDate: to.toISOString(),
    resultsPerPage: String(MAX_SEARCH_HITS),
  });
  const body = await fetchJson(`${NVD_API}?${params}`, nvdResponseSchema, nvdHeaders());
  const isTooBroad = (body.totalResults ?? 0) > MAX_SEARCH_HITS;
  return isTooBroad ? [] : body.vulnerabilities.map(({ cve }) => cve);
};

// Pages of vendors (and CISA) that publish advisories with their CVE ids as plain HTML. The link comes
// from a post, so nothing else is fetched and redirects are not followed.
const ADVISORY_PAGES = [
  'https://fortiguard.fortinet.com/psirt/',
  'https://sec.cloudapps.cisco.com/security/center/content/',
  'https://security.paloaltonetworks.com/',
  'https://support.apple.com/',
  'https://chromereleases.googleblog.com/',
  'https://www.drupal.org/sa-',
  'https://grafana.com/security/security-advisories/',
  'https://www.cisa.gov/news-events/',
];
const GITHUB_ADVISORY =
  /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/security\/advisories\/GHSA-[\w-]+$/;

export const fetchAdvisory = async (url: string): Promise<string> => {
  const { href } = new URL(url);
  const isOfficial =
    GITHUB_ADVISORY.test(href) || ADVISORY_PAGES.some((prefix) => href.startsWith(prefix));
  return isOfficial ? fetchText(href, {}, 'manual') : '';
};

export type Epss = { score: number; percentile: number };

const epssSchema = z.object({
  data: z.array(
    z.object({ cve: z.string(), epss: z.coerce.number(), percentile: z.coerce.number() }),
  ),
});

export const fetchEpss = async (cveIds: string[]): Promise<Map<string, Epss>> => {
  const scores = new Map<string, Epss>();
  for (let start = 0; start < cveIds.length; start += EPSS_BATCH) {
    const batch = cveIds.slice(start, start + EPSS_BATCH);
    const body = await fetchJson(
      `https://api.first.org/data/v1/epss?cve=${batch.join(',')}`,
      epssSchema,
    );
    for (const row of body.data) {
      scores.set(row.cve, { score: row.epss, percentile: row.percentile });
    }
  }
  return scores;
};

const NUCLEI_LINE = /"ID":"(CVE-\d{4}-\d+)".*"file_path":"([^"]+)"/;

export const parseNucleiIndex = (body: string): Map<string, string> => {
  const templates = new Map<string, string>();
  for (const line of body.split('\n')) {
    const match = line.match(NUCLEI_LINE);
    if (match?.[1] && match[2]) {
      templates.set(
        match[1],
        `https://github.com/projectdiscovery/nuclei-templates/blob/main/${match[2]}`,
      );
    }
  }
  return templates;
};

export const fetchNucleiTemplates = async (): Promise<Map<string, string>> => {
  const body = await fetchText(NUCLEI_INDEX);
  return parseNucleiIndex(body);
};
