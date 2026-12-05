import { pool } from '../libs/db.js';
import type { VulnerabilityClaim } from '../ingestion/extractor.js';
import type { Resolution } from '../ingestion/resolver.js';
import { type Signal, type SourceName } from '../ingestion/signals.js';

type ClaimedSearch = Pick<
  VulnerabilityClaim,
  | 'cve_ids'
  | 'vendor'
  | 'product'
  | 'vulnerability_type'
  | 'affected_versions'
  | 'description'
  | 'advisory_urls'
  | 'search_queries'
  | 'claimed_facts'
  | 'claimed_severity'
>;
export type Publication = {
  signal: Signal;
  claim: ClaimedSearch;
  isRelevant: boolean;
  status: 'resolved' | 'pending_verification' | null;
  resolvedCveIds: string[];
  checkedAt: Date | null;
};

type PublicationRow = ClaimedSearch & {
  url: string;
  source: SourceName;
  title: string;
  body: string;
  postedAt: Date;
  isRelevant: boolean;
  status: Publication['status'];
  resolvedCveIds: string[];
  checkedAt: Date | null;
};

export const findKnownUrls = async (urls: string[]): Promise<Set<string>> => {
  const result = await pool.query<{ url: string }>(
    'SELECT url FROM publication_claims WHERE url = ANY($1)',
    [urls],
  );
  return new Set(result.rows.map((row) => row.url));
};

export const findPublications = async (since: Date): Promise<Publication[]> => {
  const result = await pool.query<PublicationRow>(
    `SELECT url, source, title, body, posted_at AS "postedAt", is_relevant AS "isRelevant", cve_ids,
            vendor, product, vulnerability_type, affected_versions, description, advisory_urls,
            search_queries, claimed_facts, claimed_severity, resolution_status AS status, resolved_cve_ids AS "resolvedCveIds",
            resolution_checked_at AS "checkedAt"
       FROM publication_claims
      WHERE posted_at >= $1
      ORDER BY resolution_checked_at NULLS FIRST, posted_at DESC`,
    [since],
  );
  return result.rows.map((row) => ({
    signal: {
      url: row.url,
      source: row.source,
      title: row.title,
      text: row.body,
      postedAt: row.postedAt,
      cveIds: row.cve_ids,
    },
    claim: {
      cve_ids: row.cve_ids,
      vendor: row.vendor,
      product: row.product,
      vulnerability_type: row.vulnerability_type,
      affected_versions: row.affected_versions,
      description: row.description,
      advisory_urls: row.advisory_urls,
      search_queries: row.search_queries,
      claimed_facts: row.claimed_facts,
      claimed_severity: row.claimed_severity,
    },
    isRelevant: row.isRelevant,
    status: row.status,
    resolvedCveIds: row.resolvedCveIds,
    checkedAt: row.checkedAt,
  }));
};

export const saveClaim = async (signal: Signal, claim: VulnerabilityClaim): Promise<void> => {
  await pool.query(
    `INSERT INTO publication_claims (
       url, source, title, body, posted_at, is_relevant, cve_ids, vendor, product,
       vulnerability_type, affected_versions, description, claimed_severity, evidence_urls,
       advisory_urls, search_queries, requires_resolution, model, claimed_facts
     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
     ON CONFLICT (url) DO NOTHING`,
    [
      signal.url,
      signal.source,
      signal.title,
      signal.text,
      signal.postedAt,
      claim.is_relevant,
      claim.cve_ids,
      claim.vendor,
      claim.product,
      claim.vulnerability_type,
      claim.affected_versions,
      claim.description,
      claim.claimed_severity,
      claim.evidence_urls,
      claim.advisory_urls,
      claim.search_queries,
      claim.requires_resolution,
      claim.model,
      claim.claimed_facts,
    ],
  );
};

export const saveResolution = async (
  url: string,
  { status, matches }: Resolution,
  checkedAt: Date,
): Promise<void> => {
  await pool.query(
    `UPDATE publication_claims
        SET resolution_status = $2, resolved_cve_ids = $3, resolution_evidence = $4,
            resolution_checked_at = $5
      WHERE url = $1`,
    [url, status, matches.map((match) => match.cve_id), JSON.stringify(matches), checkedAt],
  );
};

export const markChecked = async (url: string, checkedAt: Date): Promise<void> => {
  await pool.query('UPDATE publication_claims SET resolution_checked_at = $2 WHERE url = $1', [
    url,
    checkedAt,
  ]);
};
