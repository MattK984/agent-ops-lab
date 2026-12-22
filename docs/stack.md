# Stack

- **Agent:** Python 3.12 in `agents/cve_triage/` (uv with committed `uv.lock`, code in `src/cve_triage/`, tests in `tests/`). LangGraph, Anthropic or OpenAI as model provider, local embeddings, Postgres with pgvector.
- **Runtime:** `compose.yaml` at the repo root (Postgres + agent), systemd timers and scripts in `ops/`, migrations in `db/`.
- **Dashboard:** Next.js (App Router, TypeScript strict) in `dashboard/`, rendered on the server, own `package.json` and lockfile, Node 26 in the image. Live data through `pg`, sample data through PGlite (dev dependency). Plain CSS, no UI library, no client-side code of our own.
- **Conventions:** follow `CODING_STANDARDS.md` and use the terms in `GLOSSARY.md`.

## Checks

Run from `agents/cve_triage/`:

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q
```

From `dashboard/`:

```bash
npm run lint && npm run typecheck && npm test
```

The Python checks stay out of `dashboard/`, and the dashboard's checks stay out of `agents/`.

Postgres tests skip unless `TEST_DATABASE_URL` points at a throwaway database. The shell suite `bash ops/tests/test_run_job.sh` needs `flock` (Linux). CI runs both on every pull request and push to `main`: the Postgres tests against a pgvector service container with the schema and all migrations applied, and the shell suite on Linux. The dashboard has its own workflow: lint, types, tests and build, the query and role tests on Postgres, and `ops/tests/test_dashboard.sh`. An offline regression test pins the eval's `rules` arm to its v1 numbers using only the committed eval data.

## UI and acceptance

- **Dashboard:** `dev` in `.factory/setup.json` starts it on the committed sample data, `preview` builds it and runs the production server on the same data. Neither needs a database or credentials. Verify pages in a browser at 1440 px and 390 px ([dashboard.md](cve-triage/dashboard.md)). Judge headers and the console on the production build: `next dev` uses a looser policy.
- **Everything else** has no UI: acceptance and QA verify behaviour in a shell, with the commands, file contents and grep/listing checks named in the spec, compared with the expected output. For docs-only features, every claim must trace to a file in the repo.

## Boundaries

- No calls to live services in checks or acceptance: no NVD, model provider, Telegram or LangSmith.
- Synthetic data only. No employer, customer or private repository names.
