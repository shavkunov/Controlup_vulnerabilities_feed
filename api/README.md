# API

Express 5 service on port 8000. It collects vulnerability news, verifies it at NVD, CISA KEV and EPSS, stores
stories in Postgres and serves them with the customer's exposure.

## Layout

- `src/ingestion/`: the refresh job (`refreshJob.ts`) and its steps: collect posts, extract claims with AI, find
  and verify the CVE, decide if it is news, write the text.
- `src/controllers/`, `src/services/`, `src/repositories/`: HTTP, logic and SQL (all SQL lives in repositories).
- `migrations/`: own tables and indexes, applied on start.
- `scripts/`: AI checks on the real model (`eval:writer`, `check:pipeline`).

## Endpoints

- `GET /api/stories`: the feed (time window, filters, sort, paging)
- `GET /api/stories/summary`: the weekly counters
- `GET /api/stories/:cveId`: one story
- `GET /api/stories/:cveId/devices`: exposed, remediated or unknown devices
- `GET /health`

## Commands

Run inside the container (`docker compose exec api ...`):

```bash
npm test           # tests against a real Postgres database (exposure_test)
npm run lint       # ESLint + Prettier
npm run typecheck
```
