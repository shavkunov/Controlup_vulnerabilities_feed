-- Provided tables (DDL from pg_dump -s of the dump) with a tiny environment.
-- Freshest apps report is 2026-11-16 06:00 UTC; DEVICE-0004 is stale, DEVICE-0005 never reported.
CREATE TYPE os_family AS ENUM ('windows', 'linux', 'mac');
CREATE TYPE spm_status AS ENUM ('vulnerable', 'remediated', 'resolved');
CREATE TYPE spm_type AS ENUM ('misconfig', 'compliance', 'controls', 'vulnerability', 'patch', 'identity');

CREATE TABLE devices (
  device_id text PRIMARY KEY,
  device_name text,
  hostname text,
  platform_name os_family,
  os_name text,
  os_patch_string text,
  mdes_os_version text,
  mdes_os_architecture text,
  mdes_os_id integer,
  client_version text,
  device_group text,
  device_tags text[],
  manufacturer text,
  model text,
  score double precision,
  severity_agg jsonb,
  issues_count integer,
  deleted boolean,
  last_scan timestamptz,
  report_time timestamptz,
  report_time_apps timestamptz,
  report_time_compliance timestamptz,
  report_time_misconfig timestamptz,
  assigned_template_ids integer[]
);

CREATE TABLE device_vuln_view (
  device_id text,
  signature integer,
  cve text,
  spm_id uuid,
  product_name text,
  app_id uuid,
  is_os boolean,
  current_version text,
  product_id integer,
  eol boolean,
  status spm_status,
  first_seen timestamptz,
  signature_name text,
  spm_type spm_type,
  architecture text,
  language text,
  channel text,
  security_update_id text,
  is_remediable boolean,
  is_remediable_general boolean,
  is_active boolean,
  needs_cdn_bypass boolean,
  resolution_id integer,
  has_chained_patches boolean
);
CREATE INDEX device_vuln_view_device_id_idx ON device_vuln_view (device_id);

INSERT INTO devices (device_id, device_name, platform_name, os_name, last_scan, report_time_apps) VALUES
  ('d1', 'DEVICE-0001', 'windows', 'Microsoft Windows 11 Enterprise', '2026-11-16 06:00Z', '2026-11-16 06:00Z'),
  ('d2', 'DEVICE-0002', 'windows', 'Microsoft Windows 11 Enterprise', '2026-11-15 10:00Z', '2026-11-15 10:00Z'),
  ('d3', 'DEVICE-0003', 'mac', 'macOS', '2026-11-14 10:00Z', '2026-11-14 10:00Z'),
  ('d4', 'DEVICE-0004', 'windows', 'Microsoft Windows 10 Pro', '2026-11-01 10:00Z', '2026-11-01 10:00Z'),
  ('d5', 'DEVICE-0005', NULL, NULL, NULL, NULL);

-- CVE-2026-125350: d1 vulnerable twice in Chrome (duplicate row) plus a resolved Chrome row, and
-- vulnerable in Node.js; d4 vulnerable but stale; d2 resolved on the version it was found on, while
-- a row of the same scan (another CVE, same first_seen) shows what it runs now; d3 remediated.
-- CVE-2026-99362: only a resolved row (also d1's "Linux Kernel" inventory for name matching).
INSERT INTO device_vuln_view (device_id, cve, product_name, current_version, status, is_remediable, first_seen) VALUES
  ('d1', 'CVE-2026-125350', 'Google Chrome', '155.0.8059.85', 'vulnerable', true, NULL),
  ('d1', 'CVE-2026-125350', 'Google Chrome', '155.0.8059.85', 'vulnerable', true, NULL),
  ('d1', 'CVE-2026-125350', 'Google Chrome', '157.0.8103.50', 'resolved', false, NULL),
  ('d1', 'CVE-2026-125350', 'Node.js LTS', '22.11.0', 'vulnerable', false, NULL),
  ('d4', 'CVE-2026-125350', 'Google Chrome', '149.0.7000.10', 'vulnerable', true, NULL),
  ('d2', 'CVE-2026-125350', 'Google Chrome', '156.0.8078.74', 'resolved', false, '2026-11-10 08:00Z'),
  ('d2', 'CVE-2026-0003', 'Google Chrome', '157.0.8103.52', 'vulnerable', true, '2026-11-10 08:00Z'),
  ('d3', 'CVE-2026-125350', 'Google Chrome', '157.0.8103.50', 'remediated', false, NULL),
  ('d1', 'CVE-2026-99362', 'Linux Kernel', '6.8.0', 'resolved', false, NULL);
