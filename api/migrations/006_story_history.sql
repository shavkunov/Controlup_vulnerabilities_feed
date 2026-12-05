-- Change history: what a fact was, what it became, when it happened and when we noticed.
-- 005 is taken by another branch (publication claims).
ALTER TABLE story_events
  ADD COLUMN old_value text,
  ADD COLUMN new_value text,
  ADD COLUMN detected_at timestamptz,
  ADD COLUMN fingerprint text;
-- Rows written before this migration keep detected_at NULL: their detection time was not recorded.
ALTER TABLE story_events ALTER COLUMN detected_at SET DEFAULT now();
UPDATE story_events SET fingerprint = 'legacy:' || md5(kind || ':' || detail);
ALTER TABLE story_events
  ALTER COLUMN fingerprint SET NOT NULL,
  DROP CONSTRAINT story_events_cve_id_kind_detail_key,
  DROP CONSTRAINT story_events_kind_check,
  ADD CONSTRAINT story_events_fingerprint_key UNIQUE (cve_id, fingerprint),
  ADD CONSTRAINT story_events_kind_check CHECK (
    kind IN (
      'published', 'reported', 'kev_added', 'kev_removed', 'exploited', 'exploitation_changed',
      'ransomware_changed', 'exploit_published', 'cvss_changed', 'fix_released', 'fix_changed'
    )
  );

ALTER TABLE story_sources ADD COLUMN collected_at timestamptz;
ALTER TABLE story_sources ALTER COLUMN collected_at SET DEFAULT now();
-- The job now stores URLs without a trailing slash, as the collected ones mostly were; of two spellings
-- the oldest row stays. Tracking parameters were not seen in stored rows.
DELETE FROM story_sources newer USING story_sources older
 WHERE newer.cve_id = older.cve_id AND newer.id > older.id
   AND regexp_replace(newer.url, '/+$', '') = regexp_replace(older.url, '/+$', '');
UPDATE story_sources SET url = regexp_replace(url, '/+$', '') WHERE url ~ '^https?://[^/]+/[^?#]+/$';

-- Public exploit code for a CVE. One vulnerability can have many, each with its own link.
CREATE TABLE story_artifacts (
  cve_id text NOT NULL REFERENCES stories ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('poc', 'metasploit', 'nuclei')),
  url text NOT NULL,
  title text NOT NULL,
  detected_at timestamptz NOT NULL,
  PRIMARY KEY (cve_id, url)
);

ALTER TABLE stories
  -- Set once every exploit feed was read for the story: what is found later is news, not backlog.
  ADD COLUMN has_artifact_baseline boolean NOT NULL DEFAULT false,
  ADD COLUMN epss_checked_at timestamptz,
  ADD COLUMN text_attempted_at timestamptz;
