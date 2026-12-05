import { pool } from '../libs/db.js';
import type { CveFact } from '../ingestion/verifier.js';

export type FactRow = CveFact & { verifiedAt: Date };

// The latest check replaces the earlier one: a fact NVD withdrew, or a claim later verified, changes here;
// what happened when is the story's event history.
export const saveFacts = async (cveId: string, facts: CveFact[], now: Date): Promise<void> => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('DELETE FROM cve_facts WHERE cve_id = $1', [cveId]);
    for (const fact of facts) {
      await client.query(
        `INSERT INTO cve_facts (cve_id, fact_type, value, status, source_url, evidence, is_claimed, verified_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [
          cveId,
          fact.factType,
          fact.value,
          fact.status,
          fact.sourceUrl,
          fact.evidence,
          fact.isClaimed,
          now,
        ],
      );
    }
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
};

export const findFacts = async (cveId: string): Promise<FactRow[]> => {
  const result = await pool.query<FactRow>(
    `SELECT fact_type AS "factType", value, status, source_url AS "sourceUrl", evidence,
            is_claimed AS "isClaimed", verified_at AS "verifiedAt"
       FROM cve_facts
      WHERE cve_id = $1
      ORDER BY status DESC, array_position(ARRAY['severity', 'active_exploitation', 'public_poc', 'fix_available'], fact_type)`,
    [cveId],
  );
  return result.rows;
};
