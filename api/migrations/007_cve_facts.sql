-- What a publication says happened, beyond its severity: hypotheses for verification, never shown as facts.
ALTER TABLE publication_claims ADD COLUMN claimed_facts text[] NOT NULL DEFAULT '{}';

-- One row per CVE and fact type, as last checked at the primary sources. "verified" rows carry the
-- link and the evidence (a value from NVD, CISA KEV or an exploit feed, or a quote checked by code to
-- occur in the vendor's document); "unverified" rows are claims no allowed source confirmed yet.
CREATE TABLE cve_facts (
  cve_id text NOT NULL,
  fact_type text NOT NULL CHECK (fact_type IN ('severity', 'active_exploitation', 'public_poc', 'fix_available')),
  value text NOT NULL,
  status text NOT NULL CHECK (status IN ('verified', 'unverified')),
  source_url text,
  evidence text,
  is_claimed boolean NOT NULL,
  verified_at timestamptz NOT NULL,
  PRIMARY KEY (cve_id, fact_type),
  CHECK (status = 'unverified' OR (source_url IS NOT NULL AND evidence IS NOT NULL))
);
