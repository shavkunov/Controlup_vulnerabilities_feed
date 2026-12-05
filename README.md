# Vulnerability News

A page inside ControlUp for Compliance that shows new vulnerabilities as they break, checks each one at NVD,
CISA KEV and EPSS, and shows how many of the customer's devices it hits.

- Architecture and design decisions: [docs/architecture.md](docs/architecture.md)
- The assignment: [docs/assignment.md](docs/assignment.md)

## Run

Needs Docker.

1. Copy the dataset `exposure-dataset.sql.gz` next to this file (it is not in the repository).
2. Optional: copy `.env.example` to `.env` and set `OPENAI_API_KEY` (AI headlines) and `NVD_API_KEY` (faster NVD).
3. Start:

```bash
docker compose up -d --wait
```

4. Open <http://localhost:5173>.

Tests:

```bash
docker compose exec api npm test
docker compose exec ui npm test
```
