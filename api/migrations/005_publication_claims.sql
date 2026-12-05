-- What the model says a publication claims. Claims are not facts: nothing here is shown on the page,
-- and stories take their facts from primary sources only.
CREATE TABLE publication_claims (
  url text PRIMARY KEY,
  source text NOT NULL,
  title text NOT NULL,
  body text NOT NULL,
  posted_at timestamptz NOT NULL,
  is_relevant boolean NOT NULL,
  is_new_information boolean NOT NULL,
  cve_ids text[] NOT NULL,
  vendor text,
  product text,
  vulnerability_type text,
  affected_versions text[] NOT NULL,
  description text NOT NULL,
  event_type text NOT NULL CHECK (
    event_type IN ('disclosure', 'active_exploitation', 'exploit_published', 'patch_released', 'kev_added', 'severity_changed', 'other')
  ),
  claimed_severity text CHECK (claimed_severity IN ('critical', 'high', 'medium', 'low')),
  evidence_urls text[] NOT NULL,
  advisory_urls text[] NOT NULL,
  search_queries text[] NOT NULL,
  requires_resolution boolean NOT NULL,
  model text NOT NULL,
  extracted_at timestamptz NOT NULL DEFAULT now(),
  -- NULL until the first attempt. Resolved ids were found in NVD or CISA KEV, never recalled by the model.
  resolution_status text CHECK (resolution_status IN ('resolved', 'pending_verification')),
  resolved_cve_ids text[] NOT NULL DEFAULT '{}',
  resolution_evidence jsonb NOT NULL DEFAULT '[]',
  resolution_checked_at timestamptz
);
