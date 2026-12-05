# exposure-dataset.sql.gz: column reference

File: `exposure-dataset.sql.gz`. Two tables, joined on `device_id`.

## `devices` (400 rows, non-deleted devices only)

| Column | Type | Description |
|---|---|---|
| device_id | text (PK) | Anonymized id: 20 lowercase hex chars. Same value as `device_vuln_view.device_id`. |
| device_name | text | Anonymized name, `DEVICE-0001`..`DEVICE-0400`. |
| hostname | text | Same alias as `device_name` (real hostnames differed from names on some devices, so both carry one alias). |
| platform_name | os_family | `windows`, `linux` or `mac`. Null on devices that never reported OS data. |
| os_name | text | OS product name, e.g. "Microsoft Windows 11 Enterprise", "macOS". |
| os_patch_string | text | OS build/feature release, e.g. `25H2`, `27.0.1`. |
| mdes_os_version | text | OS version number as reported by the endpoint, e.g. `10.0.26200`. |
| mdes_os_architecture | text | OS CPU architecture, e.g. `x64`. |
| mdes_os_id | integer | Numeric OS identifier used to match patches to the OS. |
| client_version | text | Version of the ControlUp agent installed on the device. |
| device_group | text | Group the device belongs to, e.g. `Ungrouped Devices`, `user_primary_device`. Generic group names. |
| device_tags | text[] | Generic tags (region, OS, etc.). Original tags were removed or generalized. |
| manufacturer | text | Hardware manufacturer, e.g. `Dell Inc.`. |
| model | text | Hardware model. |
| score | double precision | Device security score (higher is better). |
| severity_agg | jsonb | Open-issue counts by severity: `{"LOW":n,"MEDIUM":n,"HIGH":n,"CRITICAL":n}`. |
| issues_count | integer | Total open issues on the device. |
| deleted | boolean | Always false or null here; deleted devices are excluded. |
| last_scan | timestamptz | Last time a full scan finished on the device. |
| report_time | timestamptz | Last time the device sent a report. |
| report_time_apps | timestamptz | Last report that carried application/vulnerability data. |
| report_time_compliance | timestamptz | Last report that carried compliance results. |
| report_time_misconfig | timestamptz | Last report that carried misconfiguration results. |
| assigned_template_ids | integer[] | Ids of the scan/remediation templates assigned to the device. |

## `device_vuln_view` (682,781 rows, current vulnerability state per device)

One row per device and finding (a CVE on an application or OS component). Only the 400 devices above are present.

| Column | Type | Description |
|---|---|---|
| device_id | text | Anonymized device id. Joins to `devices.device_id`. |
| signature | integer | Id of the detection signature that found the issue. |
| cve | text | CVE identifier, e.g. `CVE-2025-12781`. |
| spm_id | uuid | Id of the finding itself, derived from the CVE (`md5(cve)`), so the same CVE gets the same id on every device. |
| product_name | text | Affected product, e.g. `Python 3.11`. |
| app_id | uuid | Id of the application instance. |
| is_os | boolean | True when the affected component is the operating system. |
| current_version | text | Version installed on the device. |
| product_id | integer | Id of the product in the vulnerability catalog. |
| eol | boolean | True when the product is end of life. |
| status | spm_status | `vulnerable`, `remediated` or `resolved`. |
| first_seen | timestamptz | When the finding was first detected on this device. |
| signature_name | text | Name of the signature. Often null. |
| spm_type | spm_type | Not populated in this dump (null on every row); ignore it. |
| architecture | text | Architecture of the affected install, e.g. `64-bit`. |
| language | text | Language of the affected install, `n/a` when not applicable. |
| channel | text | Release channel of the product, when it has one. |
| security_update_id | text | Vendor update id (e.g. a KB number) that fixes it. |
| is_remediable | boolean | A fix can be applied on this device. |
| is_remediable_general | boolean | A fix exists in general, regardless of this device. |
| is_active | boolean | The finding is currently active. |
| needs_cdn_bypass | boolean | The fix download is blocked by the CDN mask and needs a bypass. |
| resolution_id | integer | Id of the resolution text. The lookup table is not part of this dump. |
| has_chained_patches | boolean | Fixing it takes more than one patch in sequence. |

## Removed on purpose

- `devices`: IPs, MAC, SSID, coordinates, city, country, location, login user, domains, local admin, Azure/Intune ids, security controls, job state.
- `device_vuln_view`: `raw_data` (null on every row in this dump).
- Enum types `os_family`, `spm_status`, `spm_type` are created by the dump.
- The raw `device_vuln` hypertable (12 GB history) and the patch/SPM views are not included.
