import { pool } from '../libs/db.js';

export const STORY_FILTERS = [
  'exploited',
  'critical',
  'zero-day',
  'kev',
  'ransomware',
  'public-exploit',
] as const;
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'unrated'] as const;
export const FIX_STATES = ['available', 'none'] as const;

export type StoryRow = {
  cveId: string;
  headline: string;
  summary: string;
  writtenBy: 'ai' | 'rule';
  vendor: string | null;
  product: string | null;
  publishedAt: Date;
  cvssScore: number | null;
  cvssVersion: string | null;
  epssScore: number | null;
  epssPercentile: number | null;
  exploitation: 'none' | 'poc' | 'active' | null;
  kevAdded: string | null;
  fixedVersions: string[];
  advisoryUrl: string | null;
  patchUrl: string | null;
  exploitUrl: string | null;
  isExploited: boolean;
  isCritical: boolean;
  isKev: boolean;
  isRansomware: boolean;
  isZeroDay: boolean;
  hasPublicExploit: boolean;
  firstSeenAt: Date;
  bumpedAt: Date;
  latestKind: string | null;
  latestDetail: string | null;
  leadSource: string | null;
  leadUrl: string | null;
  sourceCount: number;
  publicationCount: number;
};

const STORY_SELECT = `
  SELECT s.cve_id AS "cveId", s.headline, s.summary, s.written_by AS "writtenBy", s.vendor, s.product,
         s.published_at AS "publishedAt", s.cvss_score AS "cvssScore", s.cvss_version AS "cvssVersion",
         s.epss_score AS "epssScore", s.epss_percentile AS "epssPercentile", s.exploitation,
         s.kev_added AS "kevAdded", s.fixed_versions AS "fixedVersions", s.advisory_url AS "advisoryUrl",
         s.patch_url AS "patchUrl", s.exploit_url AS "exploitUrl", s.is_exploited AS "isExploited",
         s.is_critical AS "isCritical", s.is_kev AS "isKev", s.is_ransomware AS "isRansomware",
         s.is_zero_day AS "isZeroDay", s.has_public_exploit AS "hasPublicExploit",
         s.first_seen_at AS "firstSeenAt", s.bumped_at AS "bumpedAt",
         latest.kind AS "latestKind", latest.detail AS "latestDetail",
         lead.source AS "leadSource", lead.url AS "leadUrl", counts.source_count AS "sourceCount",
         counts.publication_count AS "publicationCount"
    FROM stories s
    LEFT JOIN LATERAL (
      SELECT kind, detail FROM story_events WHERE cve_id = s.cve_id ORDER BY occurred_at DESC, id DESC LIMIT 1
    ) latest ON true
    LEFT JOIN LATERAL (
      SELECT source, url FROM story_sources WHERE cve_id = s.cve_id
       ORDER BY source = 'bluesky', posted_at, id LIMIT 1
    ) lead ON true
    LEFT JOIN LATERAL (
      SELECT count(DISTINCT source) AS source_count, count(*) AS publication_count
        FROM story_sources WHERE cve_id = s.cve_id
    ) counts ON true`;

// Every filter narrows the list (AND); parameterized so no column name is built from input.
const FEED_WHERE = `
  WHERE s.bumped_at >= $1
    AND ARRAY[CASE WHEN s.is_exploited THEN 'exploited' END, CASE WHEN s.is_critical THEN 'critical' END,
              CASE WHEN s.is_zero_day THEN 'zero-day' END, CASE WHEN s.is_kev THEN 'kev' END,
              CASE WHEN s.is_ransomware THEN 'ransomware' END,
              CASE WHEN s.has_public_exploit THEN 'public-exploit' END] @> $2::text[]
    AND ($3::text IS NULL
         OR $3 = CASE WHEN s.cvss_score IS NULL THEN 'unrated' WHEN s.cvss_score >= 9 THEN 'critical'
                      WHEN s.cvss_score >= 7 THEN 'high' WHEN s.cvss_score >= 4 THEN 'medium' ELSE 'low' END)
    AND ($4::text IS NULL
         OR ($4 = 'available') = (cardinality(s.fixed_versions) > 0 OR s.patch_url IS NOT NULL))
    AND ($5::text IS NULL
         OR EXISTS (SELECT 1 FROM story_sources src WHERE src.cve_id = s.cve_id AND src.source = $5))
    AND ($6::text IS NULL
         OR strpos(lower(concat_ws(' ', s.cve_id, s.headline, s.vendor, s.product, s.summary)), lower($6)) > 0)`;

export type FeedQuery = {
  since: Date;
  filter: (typeof STORY_FILTERS)[number][];
  severity?: (typeof SEVERITIES)[number];
  fix?: (typeof FIX_STATES)[number];
  source?: string;
  search?: string;
};

const feedValues = ({ since, filter, severity, fix, source, search }: FeedQuery) => [
  since,
  filter,
  severity ?? null,
  fix ?? null,
  source ?? null,
  search ?? null,
];

// Every story of the window: exposure and grouping by fix are worked out in the service.
export const findStories = async (query: FeedQuery): Promise<StoryRow[]> => {
  const result = await pool.query<StoryRow>(
    `${STORY_SELECT} ${FEED_WHERE} ORDER BY s.bumped_at DESC, s.cve_id`,
    feedValues(query),
  );
  return result.rows;
};

export const findStory = async (cveId: string): Promise<StoryRow | null> => {
  const result = await pool.query<StoryRow>(`${STORY_SELECT} WHERE s.cve_id = $1`, [cveId]);
  return result.rows[0] ?? null;
};

export type SourceRow = { source: string; url: string; title: string; postedAt: Date };

export const findSources = async (cveId: string): Promise<SourceRow[]> => {
  const result = await pool.query<SourceRow>(
    `SELECT source, url, title, posted_at AS "postedAt" FROM story_sources
      WHERE cve_id = $1 ORDER BY source = 'bluesky', posted_at DESC, id`,
    [cveId],
  );
  return result.rows;
};

export type EventRow = {
  kind: string;
  detail: string;
  oldValue: string | null;
  newValue: string | null;
  sourceUrl: string;
  occurredAt: Date;
  detectedAt: Date | null;
};

export const findEvents = async (cveId: string): Promise<EventRow[]> => {
  const result = await pool.query<EventRow>(
    `SELECT kind, detail, old_value AS "oldValue", new_value AS "newValue", source_url AS "sourceUrl",
            occurred_at AS "occurredAt", detected_at AS "detectedAt"
       FROM story_events
      WHERE cve_id = $1 ORDER BY occurred_at DESC, id DESC`,
    [cveId],
  );
  return result.rows;
};

export type ArtifactRow = { kind: string; url: string; title: string; detectedAt: Date };

export const findArtifacts = async (cveId: string): Promise<ArtifactRow[]> => {
  const result = await pool.query<ArtifactRow>(
    `SELECT kind, url, title, detected_at AS "detectedAt" FROM story_artifacts
      WHERE cve_id = $1 ORDER BY detected_at DESC, kind, url`,
    [cveId],
  );
  return result.rows;
};

export type WindowStory = Pick<StoryRow, 'cveId' | 'isExploited' | 'isCritical' | 'isZeroDay'>;

export const findWindowStories = async (since: Date): Promise<WindowStory[]> => {
  const result = await pool.query<WindowStory>(
    `SELECT cve_id AS "cveId", is_exploited AS "isExploited", is_critical AS "isCritical",
            is_zero_day AS "isZeroDay"
       FROM stories WHERE bumped_at >= $1`,
    [since],
  );
  return result.rows;
};
