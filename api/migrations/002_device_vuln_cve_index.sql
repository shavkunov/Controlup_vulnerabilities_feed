-- Exposure aggregates look up device_vuln_view (683k rows) by cve for a page of stories
-- (joined from unnest($1::text[])). The only existing index is on device_id, so every page would
-- scan the whole table. INCLUDE lets the aggregates run as an index-only scan.
-- EXPLAIN before/after: docs/evidence/performance.md.
CREATE INDEX IF NOT EXISTS device_vuln_view_cve_idx
  ON device_vuln_view (cve)
  INCLUDE (status, device_id, product_name, current_version, is_remediable);
