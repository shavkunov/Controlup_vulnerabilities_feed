-- "Possibly exposed" matches story products against the installed applications, built as the
-- distinct (product_name, device_id) pairs of device_vuln_view (683k rows, 3,000 pairs). Without an
-- index that is a hash aggregate over the whole table (~300 ms per read); with this one it is an
-- index-only scan. EXPLAIN before/after: docs/evidence/performance.md.
CREATE INDEX IF NOT EXISTS device_vuln_view_product_device_idx
  ON device_vuln_view (product_name, device_id);
