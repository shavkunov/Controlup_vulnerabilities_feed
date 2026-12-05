import { pool } from '../libs/db.js';
import type { PageParams } from '../libs/pagination.js';
import { toOffset } from '../libs/pagination.js';

export type ExposureState = 'exposed' | 'fixed' | 'unknown' | 'possible';

// A device is stale when its last apps report is older than the freshest report in the data minus
// $staleDays (the dump is a snapshot, so now() would mark every device stale). Classification:
// exposed = any vulnerable finding (last known state, even if stale); fixed = fresh and every finding
// remediated/resolved; unknown = stale or never reported, and not exposed.
const staleCte = (daysParam: string): string => `
  stale AS (
    SELECT device_id FROM devices
     WHERE report_time_apps IS NULL
        OR report_time_apps < (SELECT max(report_time_apps) FROM devices) - make_interval(days => ${daysParam})
  )`;
const STALE = staleCte('$2');

export type ExposureSummary = {
  cveId: string;
  totalDevices: number;
  exposedDevices: number;
  fixedDevices: number;
  unknownDevices: number;
  exposedApplications: number;
  remediableDevices: number;
  topApplication: string | null;
  topApplicationDevices: number;
  isInCatalog: boolean;
};

export const findExposureSummaries = async (
  cveIds: string[],
  staleDays: number,
): Promise<ExposureSummary[]> => {
  const result = await pool.query<ExposureSummary>(
    `WITH ${STALE}
     SELECT ids.cve_id AS "cveId",
            (SELECT count(*) FROM devices) AS "totalDevices",
            COUNT(DISTINCT dvv.device_id) FILTER (WHERE dvv.status = 'vulnerable') AS "exposedDevices",
            COUNT(DISTINCT dvv.device_id) FILTER (WHERE stale.device_id IS NULL)
              - COUNT(DISTINCT dvv.device_id) FILTER (WHERE dvv.status = 'vulnerable' AND stale.device_id IS NULL)
              AS "fixedDevices",
            (SELECT count(*) FROM stale)
              - COUNT(DISTINCT dvv.device_id) FILTER (WHERE dvv.status = 'vulnerable' AND stale.device_id IS NOT NULL)
              AS "unknownDevices",
            COUNT(DISTINCT dvv.product_name) FILTER (WHERE dvv.status = 'vulnerable') AS "exposedApplications",
            COUNT(DISTINCT dvv.device_id) FILTER (WHERE dvv.status = 'vulnerable' AND dvv.is_remediable)
              AS "remediableDevices",
            top.product_name AS "topApplication",
            COALESCE(top.devices, 0) AS "topApplicationDevices",
            COUNT(dvv.device_id) > 0 AS "isInCatalog"
       FROM unnest($1::text[]) AS ids(cve_id)
       LEFT JOIN LATERAL (
         SELECT product_name, COUNT(DISTINCT device_id) AS devices
           FROM device_vuln_view
          WHERE cve = ids.cve_id AND status = 'vulnerable'
          GROUP BY product_name
          ORDER BY devices DESC, product_name
          LIMIT 1
       ) top ON true
       LEFT JOIN device_vuln_view dvv ON dvv.cve = ids.cve_id
       LEFT JOIN stale ON stale.device_id = dvv.device_id
      GROUP BY ids.cve_id, top.product_name, top.devices`,
    [cveIds, staleDays],
  );
  return result.rows;
};

// isTotal rows carry the distinct device counts for the whole application (all versions).
export type ApplicationVersion = {
  application: string;
  version: string | null;
  isTotal: boolean;
  exposedDevices: number;
  fixedDevices: number;
};

// A remediated or resolved row keeps the version it was found on, so a fixed device is shown on the
// version of its newest finding for that product, under any CVE (index from migration 004). Rows of
// one scan share first_seen: a vulnerable row there carries the version it runs, so it wins the tie.
const latestVersion = (alias: string): string => `
  CROSS JOIN LATERAL (
    SELECT newest.current_version FROM device_vuln_view newest
     WHERE newest.product_name = ${alias}.product_name AND newest.device_id = ${alias}.device_id
     ORDER BY newest.first_seen DESC NULLS LAST, newest.status = 'vulnerable' DESC LIMIT 1
  ) latest`;

export const findApplicationVersions = async (
  cveId: string,
  staleDays: number,
): Promise<ApplicationVersion[]> => {
  const result = await pool.query<ApplicationVersion>(
    `WITH ${STALE},
     app_state AS (
       SELECT device_id, product_name, bool_or(status = 'vulnerable') AS is_vulnerable
         FROM device_vuln_view WHERE cve = $1 GROUP BY device_id, product_name
     ),
     shown AS (
       SELECT product_name, current_version AS version, device_id, true AS is_exposed
         FROM device_vuln_view WHERE cve = $1 AND status = 'vulnerable'
       UNION ALL
       SELECT app_state.product_name, latest.current_version, app_state.device_id, false
         FROM app_state
         LEFT JOIN stale ON stale.device_id = app_state.device_id
         ${latestVersion('app_state')}
        WHERE NOT app_state.is_vulnerable AND stale.device_id IS NULL
     )
     SELECT product_name AS application, version, GROUPING(version) = 1 AS "isTotal",
            COUNT(DISTINCT device_id) FILTER (WHERE is_exposed) AS "exposedDevices",
            COUNT(DISTINCT device_id) FILTER (WHERE NOT is_exposed) AS "fixedDevices"
       FROM shown
      GROUP BY GROUPING SETS ((product_name, version), (product_name))
      ORDER BY "exposedDevices" DESC, "fixedDevices" DESC, application, version`,
    [cveId, staleDays],
  );
  return result.rows;
};

export type ExposureDevice = {
  deviceId: string;
  deviceName: string | null;
  osName: string | null;
  lastAppsReport: Date | null;
  applications: string[];
  isRemediable: boolean;
  isStale: boolean;
};

export const findExposureDevices = async (
  cveId: string,
  staleDays: number,
  state: ExposureState,
  page: PageParams,
): Promise<ExposureDevice[]> => {
  const result = await pool.query<ExposureDevice>(
    `WITH ${STALE},
     findings AS (
       SELECT device_id,
              bool_or(status = 'vulnerable') AS is_vulnerable,
              bool_or(is_remediable) FILTER (WHERE status = 'vulnerable') AS is_remediable,
              array_agg(DISTINCT concat_ws(' ', product_name, current_version))
                FILTER (WHERE status = 'vulnerable') AS vulnerable_apps
         FROM device_vuln_view WHERE cve = $1 GROUP BY device_id
     ),
     fixed_apps AS (
       SELECT pairs.device_id,
              array_agg(DISTINCT concat_ws(' ', pairs.product_name, latest.current_version)) AS apps
         FROM (SELECT DISTINCT device_id, product_name FROM device_vuln_view
                WHERE cve = $1 AND status <> 'vulnerable') pairs
         ${latestVersion('pairs')}
        GROUP BY pairs.device_id
     ),
     classified AS (
       SELECT d.device_id, d.device_name, d.os_name, d.report_time_apps, f.is_remediable,
              stale.device_id IS NOT NULL AS is_stale,
              CASE WHEN f.is_vulnerable THEN 'exposed'
                   WHEN stale.device_id IS NOT NULL THEN 'unknown'
                   WHEN f.device_id IS NOT NULL THEN 'fixed' END AS state,
              COALESCE(f.vulnerable_apps, fixed_apps.apps, '{}') AS applications
         FROM devices d
         LEFT JOIN findings f ON f.device_id = d.device_id
         LEFT JOIN fixed_apps ON fixed_apps.device_id = d.device_id
         LEFT JOIN stale ON stale.device_id = d.device_id
     )
     SELECT device_id AS "deviceId", device_name AS "deviceName", os_name AS "osName",
            report_time_apps AS "lastAppsReport", applications,
            COALESCE(is_remediable, false) AS "isRemediable", is_stale AS "isStale"
       FROM classified
      WHERE state = $3
      ORDER BY device_name, device_id
      LIMIT $4 OFFSET $5`,
    [cveId, staleDays, state, page.pageSize, toOffset(page)],
  );
  return result.rows;
};

export type StoryProduct = { cveId: string; vendor: string; product: string };
export type PossibleExposure = {
  cveId: string;
  possibleDevices: number;
  possibleApplications: string[];
};

// For CVEs no scan has reported yet: devices whose installed applications (seen in findings for any
// CVE) match the story's product by name; the product must appear in the application name, plus
// the vendor's first word or the name starting with the product. Versions are not compared.
// ponytail: reads the (product_name, device_id) index per call (~110 ms, migration 003); an
// inventory table per scan if that grows. MATERIALIZED: inlined, the planner rebuilt the inventory
// once per story.
const MATCHES = `
  inventory AS MATERIALIZED (SELECT DISTINCT product_name, device_id FROM device_vuln_view),
  matches AS (
    SELECT ids.cve_id, inventory.product_name, inventory.device_id
      FROM unnest($1::text[], $2::text[], $3::text[]) AS ids(cve_id, vendor, product)
      JOIN inventory
        ON length(ids.product) >= 3
       AND strpos(lower(inventory.product_name), lower(ids.product)) > 0
       AND (strpos(lower(inventory.product_name), lower(split_part(ids.vendor, ' ', 1))) > 0
            OR left(lower(inventory.product_name), length(ids.product)) = lower(ids.product))
  )`;

const productArrays = (stories: StoryProduct[]) => [
  stories.map((story) => story.cveId),
  stories.map((story) => story.vendor),
  stories.map((story) => story.product),
];

export const findPossibleExposure = async (
  stories: StoryProduct[],
): Promise<PossibleExposure[]> => {
  const result = await pool.query<PossibleExposure>(
    `WITH ${MATCHES}
     SELECT cve_id AS "cveId", COUNT(DISTINCT device_id) AS "possibleDevices",
            array_agg(DISTINCT product_name ORDER BY product_name) AS "possibleApplications"
       FROM matches GROUP BY cve_id`,
    productArrays(stories),
  );
  return result.rows;
};

export const findPossibleDevices = async (
  story: StoryProduct,
  staleDays: number,
  page: PageParams,
): Promise<ExposureDevice[]> => {
  // The page of devices comes first, so versions are read only for those devices (index 003).
  const result = await pool.query<ExposureDevice>(
    `WITH ${MATCHES}, ${staleCte('$4')},
     page AS (
       SELECT d.device_id, d.device_name, d.os_name, d.report_time_apps
         FROM devices d
        WHERE d.device_id IN (SELECT device_id FROM matches)
        ORDER BY d.device_name, d.device_id
        LIMIT $5 OFFSET $6
     )
     SELECT page.device_id AS "deviceId", page.device_name AS "deviceName", page.os_name AS "osName",
            page.report_time_apps AS "lastAppsReport",
            array_agg(DISTINCT concat_ws(' ', dvv.product_name, dvv.current_version)) AS applications,
            false AS "isRemediable", stale.device_id IS NOT NULL AS "isStale"
       FROM page
       JOIN matches ON matches.device_id = page.device_id
       JOIN device_vuln_view dvv
         ON dvv.device_id = page.device_id AND dvv.product_name = matches.product_name
       LEFT JOIN stale ON stale.device_id = page.device_id
      GROUP BY page.device_id, page.device_name, page.os_name, page.report_time_apps, stale.device_id
      ORDER BY page.device_name, page.device_id`,
    [...productArrays([story]), staleDays, page.pageSize, toOffset(page)],
  );
  return result.rows;
};

export const findProductNames = async (): Promise<string[]> => {
  const result = await pool.query<{ name: string }>(
    `SELECT product_name AS name FROM device_vuln_view
      WHERE product_name IS NOT NULL
      GROUP BY product_name ORDER BY COUNT(DISTINCT device_id) DESC, product_name`,
  );
  return result.rows.map((row) => row.name);
};

export const findExposedCveIds = async (cveIds: string[]): Promise<Set<string>> => {
  const result = await pool.query<{ cve: string }>(
    `SELECT DISTINCT cve FROM device_vuln_view WHERE cve = ANY($1) AND status = 'vulnerable'`,
    [cveIds],
  );
  return new Set(result.rows.map((row) => row.cve));
};

export const findSnapshotTime = async (): Promise<Date | null> => {
  const result = await pool.query<{ asOf: Date | null }>(
    'SELECT max(report_time_apps) AS "asOf" FROM devices',
  );
  return result.rows[0]?.asOf ?? null;
};
