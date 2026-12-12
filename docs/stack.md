# Stack

- **Agent:** Python 3.12 in `agents/cve_triage/` (uv with committed `uv.lock`, code in `src/cve_triage/`, tests in `tests/`). LangGraph, Anthropic or OpenAI as model provider, local embeddings, Postgres with pgvector.
- **Runtime:** `compose.yaml` at the repo root (Postgres + agent), systemd timers and scripts in `ops/`, migrations in `db/`.
- **Conventions:** follow `CODING_STANDARDS.md` and use the terms in `GLOSSARY.md`.

## Checks

Run from `agents/cve_triage/`:

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q
```

Postgres tests skip unless `TEST_DATABASE_URL` points at a throwaway database. The shell suite `bash ops/tests/test_run_job.sh` needs `flock` (Linux). CI runs both on every pull request and push to `main`: the Postgres tests against a pgvector service container with the schema and all migrations applied, and the shell suite on Linux. An offline regression test pins the eval's `rules` arm to its v1 numbers using only the committed eval data.

## No UI

There is no browser app. Acceptance and QA verify behaviour in a shell: the commands, file contents and grep/listing checks named in the spec, compared with the expected output. For docs-only features, every claim must trace to a file in the repo. There is no browser preview; the `preview` entry in `.factory/setup.json` only serves `docs/` so the preview container does not crash.

## Boundaries

- No calls to live services in checks or acceptance: no NVD, model provider, Telegram or LangSmith.
- Synthetic data only. No employer, customer or private repository names.
