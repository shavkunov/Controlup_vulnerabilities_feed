# Technical guideline

Engineering conventions for the home assignment. They mirror the platform the code may later be integrated into, so write the code the way this document describes. Functional requirements are given separately.

## 1. Provided data

A single file, `exposure-dataset.sql.gz`, with two tables: 400 devices and about 683k finding rows.

```bash
createdb exposure
gunzip -c exposure-dataset.sql.gz | psql -d exposure
```

Requires PostgreSQL 15 or newer. `COLUMNS.md` describes every column.

- `devices`: one row per device. Primary key `device_id`.
- `device_vuln_view`: one row per device and finding. Join key `device_id`; external key `cve`.
- `device_vuln_view.status` is an enum: `vulnerable`, `remediated`, `resolved`.
- No severity or score column exists in either table.
- The data is anonymized. Do not attempt to re-identify it, publish it, or commit it to a public repository.

## 2. Stack

| Layer | Use |
|---|---|
| Language | TypeScript everywhere, `strict` on |
| API | Node.js + Express 5 |
| Validation | `zod` for every query, body and param |
| Database | PostgreSQL through the plain `pg` driver. No ORM. Parameterized SQL only |
| Frontend | React 18, MUI 5, TanStack Query 5, React Router 6, axios |
| Tests | API: Mocha + Chai or Jest. UI: Jest + React Testing Library |

No state-management library; server state belongs in TanStack Query.

## 3. Backend layout

```
api/src/
  index.ts              bootstrap, graceful shutdown
  routes.ts             mounts routers
  controllers/          factory functions returning an express Router
  services/             business logic
  repositories/         all SQL
  ingestion/            external clients and refresh job
  libs/                 logger, db pool, errors, pagination
```

- Controllers are factories: `export default (): Router => { const router = Router(); ...; return router; }`.
- Controllers parse and validate input, call a service, shape the response. No SQL in controllers.
- Repositories own all SQL. One connection pool, created once. Placeholders `$1, $2`; never string concatenation.
- Services are the only layer that combines your own tables with the provided tables.
- Your own tables are created by numbered plain-SQL migration files, never by hand. Do not modify the provided tables.
- Writes from external sources must be idempotent: a unique constraint on the natural key and `INSERT ... ON CONFLICT`.

## 4. API conventions

- Prefix `/api`. Resources are plural nouns.
- Lists take `page` and `pageSize`. `pageSize` is capped at 100; larger values still return 100. Every list returns:
  ```json
  { "data": [], "pagination": { "currentPage": 1, "pageSize": 50, "totalRecords": 0, "numPages": 0 } }
  ```
- Filtering and sorting happen server-side. Never ship a whole table to the browser to filter it there.
- One error shape, correct status: 400 invalid input, 404 unknown id, 502 upstream failure, 500 otherwise.
  ```json
  { "code": "INVALID_QUERY", "message": "pageSize must be a positive integer", "details": {} }
  ```
  `details` is plain, finite JSON (no cyclic objects, which break serialization).
- Never leak stack traces, SQL or internal paths in a response.
- `GET /health` returns 200 only when the database answers.

## 5. Database and performance

`device_vuln_view` is about 683k rows. Treat that as realistic size.

- Add the indexes your queries need and state why in the migration. Verify with `EXPLAIN` before and after.
- Never `SELECT *` from `device_vuln_view`; never load it into application memory.
- Aggregate in SQL: `COUNT(DISTINCT device_id)` with `FILTER (WHERE status = 'vulnerable')`. One device can have many rows for the same `cve`, so count devices, not rows.
- Batch lookups: one query with `cve = ANY($1)` for a whole page. No query per item (N+1).
- Target under 500 ms for a 50-item page on a laptop; report what you measured.
- Do not add materialized views unless you can state what refreshes them and when.

## 6. Code style (hard rules)

- **Names.** No single-letter callback variables: `versions.map(version => version.id)`, not `versions.map(v => v.id)`.
- **No nested await.** Never `await f(await g())`. Hoist the inner call into a named `const`.
- **Braces.** Every `if` body is wrapped in `{ }` on its own line, even for one statement.
- **Booleans** start with `is` or `has`. Avoid double negation: `isOverridden` and `!isOverridden`, not `isNotOverridden`.
- **Comments: default to none.** Write one only for something the code cannot say: a gotcha, an implicit contract, or why this approach over the obvious one. Never restate what the code does. One line is the norm. No "before/after/used to be" wording; describe current behavior.
- Prettier and ESLint clean, and `tsc --noEmit` with zero errors, before hand-in.

## 7. Logging and errors

- One logger module. Structured JSON lines to stdout with `level`, `event` and a `context` such as `[CONTROLLER-NAME]`, `[SERVICE-NAME]`, `[WORKER-NAME]`.
- A request id on every line a request causes, carried with `AsyncLocalStorage`.
- One access line per request with `status` and elapsed time.
- 4xx logs at `warn`, 5xx at `error`. Log-only context goes on the error object, not in the response.
- Never log secrets, API keys, auth headers or cookies. Redact them inside the logger's serializer.
- Bound serialization depth and breadth so one oversized object cannot drop or break a log line.
- Outbound calls: timeout, bounded retry with backoff, honor `429` and `Retry-After`. Log URL and status on failure, not the response body.

## 8. Security

- Secrets come from environment variables. Provide `.env.example` with no real values; never commit `.env`.
- Validate every input with `zod`, including route params. Reject unknown query fields.
- Treat external data as untrusted: validate its shape before storing it, render it as text, never `dangerouslySetInnerHTML`, escape anything placed into generated HTML.
- CORS allows only the dev origin.

## 9. Frontend

- Typed, small components; no `any`.
- Fetching only through TanStack Query hooks, one hook per endpoint, with a stable query key that includes every parameter.
- Every list handles loading, empty and error states, and empty looks different from error.
- Pagination and filter state lives in the URL.
- Keyboard accessible and labelled; do not use color as the only signal.

## 10. Testing

- API: at least one test per endpoint against a real Postgres (Docker Compose service) seeded with a small fixture. No mocked database.
- Test that `remediated` and `resolved` rows are not counted as `vulnerable`.
- Test that repeated ingestion leaves the same rows.
- Test that `pageSize` is capped at 100.
- UI: one test covering loading, empty, error and data states of a list.

## 11. Deliverables

1. Git repository with a clear history of small commits. Branch names: `feat/<short-kebab-description>`.
2. `README.md`: run from a clean machine in five commands or fewer, load the dump, run the tests, main design decisions.
3. `docker-compose.yml` for Postgres.
4. `DECISIONS.md`, one page: what was cut, what comes next, what changes at multi-tenant scale (thousands of tenants, billions of rows).

## 12. Review criteria

| Area | What is checked |
|---|---|
| Correctness | Counts are right; `status` handled correctly; edge cases covered |
| SQL and performance | Set-based queries, sensible indexes, no N+1, `EXPLAIN` evidence |
| API design | Validation, pagination, consistent errors, no leaks |
| Code quality | Style rules above, small modules, clear layering |
| Frontend | Query hooks, state handling, accessibility, URL state |
| Testing | Meaningful tests against a real database |
| Judgment | Scope control, honest `DECISIONS.md` |

Where something is unclear, make a reasonable call and record it in `DECISIONS.md`.
