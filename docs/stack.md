# Stack

- **Agent:** Python 3.12 in `agents/cve_triage/` (uv with committed `uv.lock`, code in `src/cve_triage/`, tests in `tests/`). LangGraph, Anthropic or OpenAI as model provider, local embeddings, Postgres with pgvector.
- **News digest:** Python 3.12 in `agents/news_digest/`, built the same way. LangGraph, Anthropic, `defusedxml` for the feeds, no embeddings. Own database (`db/news/`) and role.
- **Document triage:** Python 3.12 in `agents/doc_triage/`, built the same way. LangGraph, Anthropic, no embeddings; it asks the shared memory as an MCP client (`mcp`, the same version range as in `hive/`). Two programs from one image: the job that proposes and the approver. Own database (`db/docs/`) and a role for each.
- **Shared memory:** Python 3.12 in `hive/` (not an agent), built the same way. Plain Postgres and `psycopg`, no model, no LangGraph, no embeddings. Own database (`db/hive/`) and three roles. A second program of the same image, `python -m hive.mcp_server`, answers the same questions over MCP (official Python SDK `mcp`, version 2, Streamable HTTP), read-only and with a token per client.
- **Document intake template:** Python 3.12 in `templates/document-intake/`, on its own: it shares no code, database or Compose project with the rest. LangGraph and Anthropic for the worker (the demo calls no model); Starlette, Jinja2 and uvicorn for the review page, rendered on the server without JavaScript; plain Postgres 17 (`db/` in the folder) with two roles. Started by hand with `./intake.sh`, never on the server.
- **Runtime:** `compose.yaml` at the repo root (Postgres, agents, shared memory), systemd timers and scripts in `ops/`, migrations in `db/`.
- **Backup:** Bash scripts in `ops/` ([backup.md](backup.md)), encrypted with [`age`](https://github.com/FiloSottile/age), a program on the host (`apt install age`). `ops/fetch-backups.sh` runs on macOS with its Bash 3.2 and BSD tools, started by launchd.
- **Signed ledger checkpoints:** `ssh-keygen` (OpenSSH) on the host and on the second computer, for `ops/ledger-check.sh` and `ops/fetch-backups.sh` ([ledger.md](cve-triage/ledger.md#signed-checkpoints)). It is part of Ubuntu and macOS.
- **Evidence pack:** `python -m cve_triage.evidence` in the image of the CVE triage agent, and `ops/evidence-pack.sh` on the host ([evidence.md](cve-triage/evidence.md)). No new package or service.
- **Dashboard:** Next.js (App Router, TypeScript strict) in `dashboard/`, rendered on the server, own `package.json` and lockfile, Node 26 in the image. Live data through `pg`, sample data through PGlite (dev dependency). Plain CSS, no UI library, no client-side code of our own.
- **Conventions:** follow `CODING_STANDARDS.md` and use the terms in `GLOSSARY.md`.

## Checks

Run from `agents/cve_triage/`, `agents/news_digest/`, `agents/doc_triage/`, `hive/` and `templates/document-intake/`:

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q
```

From `dashboard/`:

```bash
npm run lint && npm run typecheck && npm test
```

The Python checks stay out of `dashboard/`, and the dashboard's checks stay out of `agents/`, `hive/` and `templates/`.

Postgres tests skip unless `TEST_DATABASE_URL` points at a throwaway database. The Postgres tests of the news digest use `TEST_NEWS_DATABASE_URL` (superuser, `db/news/` applied, `psql` on the path); its CI jobs are lint, types, tests, Postgres and the image build. The document triage has the same five jobs and uses `TEST_DOCS_DATABASE_URL` and `TEST_DOCS_ESTATE_DATABASE_URL` ([development](doc-triage/README.md#development)). The document intake template uses `TEST_INTAKE_DATABASE_URL` (superuser, `psql` on the path; the tests apply the schema themselves). Its CI jobs are lint, types, tests, Postgres, `intake.sh` with bash 3.2 and the real demo. No check calls a model: `./intake.sh eval` replays stored answers, and `eval --model` is run by the maintainer. The shell suite `bash ops/tests/test_run_job.sh` needs `flock` (Linux). It also starts the offline tests of the backup and of the daily ledger check, which need `ssh-keygen`; `ops/tests/test_fetch_backups.sh` runs alone on macOS too. `ops/tests/check_backup.sh` is the real round trip of the backup and needs Docker and `age`. CI runs both on every pull request and push to `main`: the Postgres tests against a pgvector service container with the schema and all migrations applied, and the shell suite on Linux. The dashboard has its own workflow: lint, types, tests and build, the query and role tests on Postgres, and `ops/tests/test_dashboard.sh`. An offline regression test pins the eval's `rules` arm to its v1 numbers using only the committed eval data.

## UI and acceptance

- **Dashboard:** `dev` in `.factory/setup.json` starts it on the committed sample data, `preview` builds it and runs the production server on the same data. Neither needs a database or credentials. Verify pages in a browser at 1440 px and 390 px ([dashboard.md](cve-triage/dashboard.md)). Judge headers and the console on the production build: `next dev` uses a looser policy.
- **News digest:** `uv run python tests/sample_week.py` in `agents/news_digest/` prints the dry-run message for made-up feeds, without network, database or model.
- **Document triage:** `uv run python tests/sample_documents.py --full` in `agents/doc_triage/` prints the proposals for the 16 eval documents, without network, database or model.
- **Document intake template:** in `templates/document-intake/`, `uv run python tests/sample_pages.py <folder>` writes the review pages as HTML files, and with `--serve` it starts the working page of the demo in memory on `127.0.0.1:4030` (`--serve-real`: the page of real use, with made-up answers). None of them needs a database or Docker. Check them at 1440 px and 390 px, in light and dark mode. `tests/check_demo.sh` runs the real demo and needs Docker.
- **Shared memory:** in `hive/`, `uv run python tests/sample_hive.py` prints the answers of the command line and `uv run python tests/sample_mcp.py` those of the MCP server, both on sample data without a database.
- **Evidence pack:** in `agents/cve_triage/`, `uv run python tests/sample_evidence.py` prints the sample as Markdown (`--json`: its JSON), without network, database or Docker.
- **Everything else** has no UI: acceptance and QA verify behaviour in a shell, with the commands, file contents and grep/listing checks named in the spec, compared with the expected output. For docs-only features, every claim must trace to a file in the repo.

## Boundaries

- No calls to live services in checks or acceptance: no NVD, news feed, model provider, Telegram or LangSmith.
- Synthetic data only. No employer, customer or private repository names.
