-- One story per CVE. Fact columns are copied from primary sources (NVD, CISA KEV, EPSS, Nuclei);
-- badge booleans are derived from them by api/src/ingestion/rules.ts when the story is written.
CREATE TABLE stories (
  cve_id text PRIMARY KEY CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
  headline text NOT NULL,
  summary text NOT NULL,
  written_by text NOT NULL CHECK (written_by IN ('ai', 'rule')),
  vendor text,
  product text,
  published_at timestamptz NOT NULL,
  cvss_score numeric(3, 1),
  cvss_version text,
  epss_score numeric(6, 5),
  epss_percentile numeric(6, 5),
  exploitation text CHECK (exploitation IN ('none', 'poc', 'active')),
  kev_added date,
  fixed_versions text[] NOT NULL DEFAULT '{}',
  advisory_url text,
  patch_url text,
  exploit_url text,
  is_exploited boolean NOT NULL,
  is_critical boolean NOT NULL,
  is_kev boolean NOT NULL,
  is_ransomware boolean NOT NULL,
  is_zero_day boolean NOT NULL,
  has_public_exploit boolean NOT NULL,
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  bumped_at timestamptz NOT NULL,
  verified_at timestamptz NOT NULL DEFAULT now()
);

-- The feed reads newest first inside a time window.
CREATE INDEX stories_bumped_at_idx ON stories (bumped_at DESC);

-- Posts and articles that mention the CVE: signals, not sources of facts.
CREATE TABLE story_sources (
  id bigserial PRIMARY KEY,
  cve_id text NOT NULL REFERENCES stories ON DELETE CASCADE,
  source text NOT NULL,
  url text NOT NULL,
  title text NOT NULL,
  posted_at timestamptz NOT NULL,
  UNIQUE (cve_id, url)
);

-- What changed and when. The natural key makes repeated ingestion a no-op.
CREATE TABLE story_events (
  id bigserial PRIMARY KEY,
  cve_id text NOT NULL REFERENCES stories ON DELETE CASCADE,
  kind text NOT NULL CHECK (
    kind IN ('published', 'reported', 'kev_added', 'exploited', 'exploit_published', 'cvss_changed', 'fix_released')
  ),
  detail text NOT NULL,
  source_url text NOT NULL,
  occurred_at timestamptz NOT NULL,
  UNIQUE (cve_id, kind, detail)
);
