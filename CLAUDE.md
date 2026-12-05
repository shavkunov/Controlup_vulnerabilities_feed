# Project rules

ControlUp home assignment: a "Vulnerability News" page. Two sources of truth, checked on every change:

- [docs/assignment.md](docs/assignment.md): what to build.
- [DEVELOPER_GUIDELINE.md](DEVELOPER_GUIDELINE.md): how to build it (TypeScript only, Express 5, zod, `pg`, React 18 + MUI 5 + TanStack Query 5).

Progress and the next step live in [docs/progress/STATUS.md](docs/progress/STATUS.md); update it at the end of every iteration so work can resume from it.

## Self-checks (run them, do not assume)

| Check | How |
|---|---|
| Guideline style rules | ESLint in `api/` and `ui/` (nested await, boolean names, SQL only in repositories, no `SELECT *`, no raw HTML, 300-line files) |
| Types and format | `tsc --noEmit`, Prettier |
| Behaviour | `docker compose exec api npm test` (real Postgres, `exposure_test` DB), `npm --prefix ui test` |
| Every commit | `.githooks/pre-commit` runs all of the above for the touched package, plus dataset/.env/secret/size checks. Enable once: `git config core.hooksPath .githooks`. Never `--no-verify`. |
| UI | Click through it in a real browser after each UI change |
| Reviews | ponytail-review / ponytail-audit (over-engineering), karpathy-guidelines (surgical, verifiable), egm goldfish reviewers (fresh-eyes review of README and docs/architecture.md against code); results in `docs/reviews/` |

Repeat the review round and fix the feedback until a round finds nothing actionable.

## Rules

- Do not over-complicate: no auth, no extra services, no dependency for what a few lines can do.
- Facts on the page come only from primary sources (NVD, CISA KEV, EPSS, vendor advisory) and carry their link. Posts are signals.
- Never invent: README and docs/architecture.md state only what code, tests or a recorded run show.
- Never commit the dataset or `.env`. Stage explicit paths, not `git add -A`.
