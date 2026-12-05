-- A remediated or resolved finding keeps the version it was found on; the version a fixed device runs
-- now is its newest row for that product (by first_seen, any CVE). The exposure queries look that up
-- per (product, device) with LIMIT 1: an index scan of one entry instead of a full-table sort
-- (215 ms → 3 ms for CVE-2026-125350). EXPLAIN: docs/evidence/performance.md.
CREATE INDEX IF NOT EXISTS device_vuln_view_latest_version_idx
  ON device_vuln_view (product_name, device_id, first_seen DESC NULLS LAST)
  INCLUDE (current_version);
