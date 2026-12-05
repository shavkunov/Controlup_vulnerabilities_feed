# Performance evidence (guideline §5)

Measured 2026-11-29 on the full dump (682,781 `device_vuln_view` rows), Postgres 16 in Docker Desktop on a Windows laptop.

## Exposure aggregate for a page of 50 stories

The query is `findExposureSummaries` in `api/src/repositories/exposureRepository.ts`. Input: the 50 CVEs with the most rows in the dump (13,760 rows, the heaviest possible page). Run with `EXPLAIN (ANALYZE, BUFFERS)`; the "without" run drops the index inside a transaction and rolls back.

| | Plan on `device_vuln_view` | Buffers read | Execution time |
|---|---|---|---|
| Without `device_vuln_view_cve_idx` | `Seq Scan` over all 682,781 rows, then hash join | 15,408 | 86.5 ms |
| With `device_vuln_view_cve_idx` (migration 002) | `Index Only Scan`, 50 loops × 275 rows | 200 | 20.5 ms |

Key plan lines:

```
-- without
->  Seq Scan on device_vuln_view dvv  (actual time=0.052..36.271 rows=682781 loops=1)
Execution Time: 86.467 ms
-- with
->  Index Only Scan using device_vuln_view_cve_idx on device_vuln_view dvv  (actual time=0.008..0.039 rows=275 loops=50)
Execution Time: 20.470 ms
```

One query per page (`cve = ANY` via `unnest($1::text[])`), no query per story.

## Endpoints

`curl -w %{time_total}`, five runs each, API container on the same machine, 43 stories in the database (all on one page).

| Endpoint | Times (s) |
|---|---|
| `GET /api/stories?window=30d&pageSize=50` (43 stories, exposure, name matching for the CVEs no scan has reported) | 0.148, 0.158, 0.155, 0.146, 0.152 |
| `GET /api/stories/summary` | 0.005, 0.005, 0.005, 0.007, 0.005 |
| `GET /api/stories/CVE-2026-125350` (story, applications, sources, events) | 0.008, 0.008, 0.008, 0.008, 0.008 |

Before name matching ("possibly exposed") was added, the same feed page took 0.007–0.022 s. Most of the 150 ms is `findPossibleExposure`: `EXPLAIN ANALYZE` of its query for three products takes 124 ms, of which 41 ms is a sequential scan of all 682,781 findings to build the distinct (application, device) pairs (there are 111 applications and 3,000 pairs). It stays under the 500 ms target; an inventory table refreshed per scan would remove it (README, "What I would build next").

## Version a fixed device runs now (30 Nov 2026, migration 004)

A remediated or resolved finding keeps the version it was found on, so the story page and the Fixed tab look up each fixed device's newest row for that product (`ORDER BY first_seen DESC NULLS LAST LIMIT 1`, any CVE). For CVE-2026-125350 (154 device/product pairs) that lookup took 215 ms as a parallel sequential scan of all 682,781 rows; with the index on `(product_name, device_id, first_seen DESC NULLS LAST) INCLUDE (current_version)` it is one index probe per pair, 3.1 ms for all 154 pairs. The shipped query probes only the 128 fixed pairs, and breaks a `first_seen` tie in favour of the vulnerable row of the same scan (an incremental sort), 8.9 ms in `EXPLAIN ANALYZE`:

```
->  Limit (actual time=0.066..0.066 rows=1 loops=128)
      ->  Incremental Sort (actual time=0.066..0.066 rows=1 loops=128)
            ->  Index Scan using device_vuln_view_latest_version_idx on device_vuln_view newest (actual time=0.018..0.050 rows=55 loops=128)
Execution Time: 8.945 ms
-- without the index (the same lookup over all pairs)
->  Parallel Seq Scan on device_vuln_view dvv (actual time=0.014..23.863 rows=227594 loops=3)
Execution Time: 215.070 ms
``` Endpoints after the change, three runs each: `GET /api/stories/CVE-2026-125350` 0.019, 0.019, 0.018 s; `GET /api/stories/CVE-2026-125350/devices?exposure=fixed` 0.019, 0.017, 0.020 s.

## "Possibly exposed" (re-measured 30 Nov 2026, migration 003)

Review round 3 measured the "Possibly exposed" device list, the default tab on story pages of CVEs no scan has reported, at 0.9–1.3 s, and the feed at 0.34–0.42 s with 44 stories. Three changes:
- `findPossibleDevices` takes the page of 20 devices first and reads versions only for those devices; it used to join every matching finding (250k rows for Chrome) before paging.
- Migration 003 adds an index on `device_vuln_view (product_name, device_id)`, so the distinct (application, device) pairs come from an index-only scan instead of hashing the whole table.
- The pairs are a `MATERIALIZED` CTE. Left inline, the planner rebuilt them once per story: 456 ms for three products with the index, worse than without it.

`EXPLAIN ANALYZE`, product "Chrome" (vendor Google, 317 matching devices, first page of 20). The "without" runs drop the index inside a transaction and roll back:

| Query | Without index 003 | With index 003 |
|---|---|---|
| Device list, previous query | 1,183 ms | 628 ms |
| Device list, current query | 379 ms | 213 ms |
| Feed name match, three products (current) | 304 ms | 160 ms |
| Feed name match, all 46 stored stories (current) | not run | 262 ms |

Key plan lines (current device list):

```
-- without
->  HashAggregate (actual time=318.141..319.262 rows=3000 loops=1)
      ->  Seq Scan on device_vuln_view (actual time=0.030..69.376 rows=682781 loops=1)
Execution Time: 378.576 ms
-- with
->  Index Only Scan using device_vuln_view_product_device_idx on device_vuln_view (actual time=0.025..58.095 rows=682781 loops=1)
Execution Time: 213.388 ms
```

Endpoints, `curl -w %{time_total}`, five runs each, 46 stories in the database (43 of them with no findings, so they go through name matching):

| Endpoint | Times (s) |
|---|---|
| `GET /api/stories?window=30d&pageSize=50` (all 46 stories) | 0.249, 0.216, 0.217, 0.224, 0.222 |
| `GET /api/stories?window=7d` (default) | 0.164, 0.167, 0.172, 0.168, 0.162 |
| `GET /api/stories/summary` | 0.011, 0.010, 0.009, 0.009, 0.010 |
| `GET /api/stories/CVE-2026-125350` | 0.020, 0.016, 0.015, 0.017, 0.016 |
| `GET /api/stories/CVE-2026-129243/devices?exposure=possible&pageSize=20` | 0.229, 0.229, 0.236, 0.241, 0.245 |
| `GET /api/stories/CVE-2026-123158/devices?exposure=possible&pageSize=20` | 0.253, 0.229, 0.227, 0.226, 0.231 |

The device list still runs the feed's name match first for its total, so it reads the index twice. One read alone, `SELECT count(*) FROM (SELECT DISTINCT product_name, device_id FROM device_vuln_view) x` with `\timing`, takes 110–114 ms (three runs, 30 Nov).

The page-first query is faster at the UI's page size of 20, but not at the API maximum of 100 for an operating-system product: for Microsoft/Windows (138 devices, about 1,500 findings each), review round 3's fix check measured 0.58–0.60 s against 0.50–0.51 s for the previous query, because the 100 devices' 140k finding rows are sorted on disk for `array_agg(DISTINCT …)` (`work_mem` 4 MB). No current story matches Windows.
