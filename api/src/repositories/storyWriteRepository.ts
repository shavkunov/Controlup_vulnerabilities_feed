import { pool } from '../libs/db.js';
import { type KnownFacts, type StoryEvent, fingerprintOf } from '../ingestion/changes.js';
import type { StoryFacts } from '../ingestion/facts.js';
import type { BadgeFacts, Badges } from '../ingestion/rules.js';
import type { Signal } from '../ingestion/signals.js';
import type { StoryText } from '../ingestion/writer.js';

export type StoredStory = KnownFacts &
  StoryText & { verifiedAt: Date; epssCheckedAt: Date | null; textAttemptedAt: Date | null };
export type StoryWrite = StoryFacts &
  Badges &
  StoryText & { hasArtifactBaseline: boolean; textAttemptedAt: Date | null };

type StoredRow = {
  cve_id: string;
  headline: string;
  summary: string;
  written_by: 'ai' | 'rule';
  cvss_score: number | null;
  cvss_version: string | null;
  kev_added: string | null;
  exploitation: StoryFacts['exploitation'];
  exploit_url: string | null;
  fixed_versions: string[];
  patch_url: string | null;
  verified_at: Date;
  isRansomware: boolean;
  hasArtifactBaseline: boolean;
  epss_checked_at: Date | null;
  text_attempted_at: Date | null;
  artifact_urls: string[];
};

// KEV-listed stories are always included: a removed CVE is in no feed that could name it.
export const findStoredStories = async (cveIds: string[]): Promise<Map<string, StoredStory>> => {
  const result = await pool.query<StoredRow>(
    `SELECT cve_id, headline, summary, written_by, cvss_score, cvss_version, kev_added, exploitation, exploit_url,
            fixed_versions, patch_url, verified_at, epss_checked_at, text_attempted_at,
            is_ransomware AS "isRansomware", has_artifact_baseline AS "hasArtifactBaseline",
            ARRAY(SELECT url FROM story_artifacts a WHERE a.cve_id = stories.cve_id) AS artifact_urls
       FROM stories WHERE cve_id = ANY($1) OR kev_added IS NOT NULL`,
    [cveIds],
  );
  return new Map(
    result.rows.map((row) => [
      row.cve_id,
      {
        headline: row.headline,
        summary: row.summary,
        writtenBy: row.written_by,
        cvssScore: row.cvss_score,
        cvssVersion: row.cvss_version,
        kevAdded: row.kev_added,
        exploitation: row.exploitation,
        exploitUrl: row.exploit_url,
        fixedVersions: row.fixed_versions,
        patchUrl: row.patch_url,
        verifiedAt: row.verified_at,
        isRansomware: row.isRansomware,
        hasArtifactBaseline: row.hasArtifactBaseline,
        epssCheckedAt: row.epss_checked_at,
        textAttemptedAt: row.text_attempted_at,
        artifactUrls: row.artifact_urls,
      },
    ]),
  );
};

export const listWindowCveIds = async (since: Date): Promise<string[]> => {
  const result = await pool.query<{ cve_id: string }>(
    'SELECT cve_id FROM stories WHERE bumped_at >= $1',
    [since],
  );
  return result.rows.map((row) => row.cve_id);
};

export const findBadgeFacts = async (): Promise<BadgeFacts[]> => {
  const result = await pool.query<BadgeFacts>(
    `SELECT cve_id AS "cveId", published_at AS "publishedAt", cvss_score AS "cvssScore", exploitation,
            kev_added AS "kevAdded", is_ransomware AS "isRansomware", exploit_url AS "exploitUrl"
       FROM stories`,
  );
  return result.rows;
};

export const updateBadges = async (rows: (Badges & { cveId: string })[]): Promise<void> => {
  await pool.query(
    `UPDATE stories s
        SET is_exploited = b.is_exploited, is_critical = b.is_critical, is_kev = b.is_kev,
            is_ransomware = b.is_ransomware, is_zero_day = b.is_zero_day,
            has_public_exploit = b.has_public_exploit
       FROM unnest($1::text[], $2::boolean[], $3::boolean[], $4::boolean[], $5::boolean[],
                   $6::boolean[], $7::boolean[])
            AS b(cve_id, is_exploited, is_critical, is_kev, is_ransomware, is_zero_day, has_public_exploit)
      WHERE s.cve_id = b.cve_id`,
    [
      rows.map((row) => row.cveId),
      rows.map((row) => row.isExploited),
      rows.map((row) => row.isCritical),
      rows.map((row) => row.isKev),
      rows.map((row) => row.isRansomware),
      rows.map((row) => row.isZeroDay),
      rows.map((row) => row.hasPublicExploit),
    ],
  );
};

// EPSS and the exploit link keep their last value when that feed was unavailable on this run.
const UPSERT_STORY = `
  INSERT INTO stories (
    cve_id, headline, summary, written_by, vendor, product, published_at, cvss_score, cvss_version,
    epss_score, epss_percentile, exploitation, kev_added, fixed_versions, advisory_url, patch_url,
    exploit_url, is_exploited, is_critical, is_kev, is_ransomware, is_zero_day, has_public_exploit,
    bumped_at, verified_at, has_artifact_baseline, text_attempted_at, epss_checked_at
  ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19,
            $20, $21, $22, $23, $7, $24, $25, $26,
            CASE WHEN $10::numeric IS NOT NULL THEN $24::timestamptz END)
  ON CONFLICT (cve_id) DO UPDATE SET
    headline = EXCLUDED.headline, summary = EXCLUDED.summary, written_by = EXCLUDED.written_by,
    vendor = EXCLUDED.vendor, product = EXCLUDED.product, published_at = EXCLUDED.published_at,
    cvss_score = EXCLUDED.cvss_score, cvss_version = EXCLUDED.cvss_version,
    epss_score = COALESCE(EXCLUDED.epss_score, stories.epss_score),
    epss_percentile = COALESCE(EXCLUDED.epss_percentile, stories.epss_percentile),
    exploitation = EXCLUDED.exploitation, kev_added = EXCLUDED.kev_added,
    fixed_versions = EXCLUDED.fixed_versions, advisory_url = EXCLUDED.advisory_url,
    patch_url = EXCLUDED.patch_url, exploit_url = COALESCE(EXCLUDED.exploit_url, stories.exploit_url),
    is_exploited = EXCLUDED.is_exploited, is_critical = EXCLUDED.is_critical,
    is_kev = EXCLUDED.is_kev, is_ransomware = EXCLUDED.is_ransomware,
    is_zero_day = EXCLUDED.is_zero_day, has_public_exploit = EXCLUDED.has_public_exploit,
    verified_at = EXCLUDED.verified_at,
    has_artifact_baseline = stories.has_artifact_baseline OR EXCLUDED.has_artifact_baseline,
    text_attempted_at = EXCLUDED.text_attempted_at,
    epss_checked_at = COALESCE(EXCLUDED.epss_checked_at, stories.epss_checked_at)`;

const INSERT_SOURCES = `
  INSERT INTO story_sources (cve_id, source, url, title, posted_at)
  SELECT $1, source, url, title, posted_at
    FROM unnest($2::text[], $3::text[], $4::text[], $5::timestamptz[]) AS item(source, url, title, posted_at)
  ON CONFLICT (cve_id, url) DO NOTHING`;

export const attachSources = async (signalsByCve: Map<string, Signal[]>): Promise<void> => {
  const pairs = [...signalsByCve].flatMap(([cveId, signals]) =>
    signals.map((signal) => ({ cveId, signal })),
  );
  await pool.query(
    `INSERT INTO story_sources (cve_id, source, url, title, posted_at)
     SELECT cve_id, source, url, title, posted_at
       FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::timestamptz[])
            AS item(cve_id, source, url, title, posted_at)
     ON CONFLICT (cve_id, url) DO NOTHING`,
    [
      pairs.map((pair) => pair.cveId),
      pairs.map((pair) => pair.signal.source),
      pairs.map((pair) => pair.signal.url),
      pairs.map((pair) => pair.signal.title),
      pairs.map((pair) => pair.signal.postedAt),
    ],
  );
};

const INSERT_EVENTS = `
  INSERT INTO story_events (cve_id, kind, detail, old_value, new_value, source_url, occurred_at,
                            detected_at, fingerprint)
  SELECT $1, kind, detail, old_value, new_value, source_url, occurred_at, $2, fingerprint
    FROM unnest($3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::timestamptz[], $9::text[])
         AS item(kind, detail, old_value, new_value, source_url, occurred_at, fingerprint)
  ON CONFLICT (cve_id, fingerprint) DO NOTHING`;

const INSERT_ARTIFACTS = `
  INSERT INTO story_artifacts (cve_id, kind, url, title, detected_at)
  SELECT $1, kind, url, title, $2
    FROM unnest($3::text[], $4::text[], $5::text[]) AS item(kind, url, title)
  ON CONFLICT (cve_id, url) DO NOTHING`;

const BUMP = `
  UPDATE stories SET bumped_at = (SELECT max(occurred_at) FROM story_events WHERE cve_id = $1)
   WHERE cve_id = $1`;

export const saveStory = async (
  story: StoryWrite,
  signals: Signal[],
  events: StoryEvent[],
  verifiedAt: Date,
): Promise<void> => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(UPSERT_STORY, [
      story.cveId,
      story.headline,
      story.summary,
      story.writtenBy,
      story.vendor,
      story.product,
      story.publishedAt,
      story.cvssScore,
      story.cvssVersion,
      story.epssScore,
      story.epssPercentile,
      story.exploitation,
      story.kevAdded,
      story.fixedVersions,
      story.advisoryUrl,
      story.patchUrl,
      story.exploitUrl,
      story.isExploited,
      story.isCritical,
      story.isKev,
      story.isRansomware,
      story.isZeroDay,
      story.hasPublicExploit,
      verifiedAt,
      story.hasArtifactBaseline,
      story.textAttemptedAt,
    ]);
    await client.query(INSERT_SOURCES, [
      story.cveId,
      signals.map((signal) => signal.source),
      signals.map((signal) => signal.url),
      signals.map((signal) => signal.title),
      signals.map((signal) => signal.postedAt),
    ]);
    await client.query(INSERT_EVENTS, [
      story.cveId,
      verifiedAt,
      events.map((event) => event.kind),
      events.map((event) => event.detail),
      events.map((event) => event.oldValue),
      events.map((event) => event.newValue),
      events.map((event) => event.sourceUrl),
      events.map((event) => event.occurredAt),
      events.map(fingerprintOf),
    ]);
    await client.query(INSERT_ARTIFACTS, [
      story.cveId,
      verifiedAt,
      story.artifacts.map((artifact) => artifact.kind),
      story.artifacts.map((artifact) => artifact.url),
      story.artifacts.map((artifact) => artifact.title),
    ]);
    await client.query(BUMP, [story.cveId]);
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
};
