# Coding Standards

Judgement rules for this repo, for people and for coding agents. Formatting, lint and types are enforced by the checks, so they are not repeated here. Run them from `agents/cve_triage`, `agents/news_digest`, `agents/doc_triage`, `hive` and `templates/document-intake` (same versions and rules):

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q
```

ruff and mypy versions are pinned in `pyproject.toml` (dev group only; the Docker image installs with `--no-dev`). mypy runs in normal mode; strict mode is a later step, not a reason to add `Any` everywhere now.

## How the system decides

1. **Deterministic before probabilistic.** Code decides facts (is this host affected, which rule priority applies). The model only judges, and the guard checks every judgement. Never move a fact decision into a prompt.
2. **The guard is the policy.** A model answer that fails the guard never reaches operator output (alert, daily or weekly digest): show the rule floor and "model output rejected". New output paths must go through the same check. In the news digest a rejected item is listed under "Not rated" with its original title; in the document triage the document goes to the operator to handle by hand. The document intake template does the same: the page names only the reason of the guard, never the rejected answer.
3. **Append-only audit.** `cve.analyses`, `news.assessments` and in the schema `docs` the documents, proposals, decisions, releases and events are never updated or deleted; a re-assessment is a new row. The same holds for `hive.facts`, the shared memory, and for all six tables of the schema `intake` in the document intake template. Its `reset` deletes no rows: it deletes the whole volume of the demo, and asks first. `cve.decision_ledger` is written only by its trigger, never by a program or a person, and nothing repairs it. Its signed ledger checkpoints (`.state/ledger-checkpoints/`, and the copies on the second computer) are never changed or deleted by a program. Any new table that records a decision follows the same rule, enforced in the database (trigger + grants), not only in Python.

## Least privilege and side effects

4. **The agent runs as `cve_agent`, never as the owner.** A schema change ships as a numbered migration in `db/migrations/` with the matching grants, and the README apply step is updated in the same change. `cve_risk_owner` decides (accept, revoke, approve), `cve_agent` never does: that role is for a person, no job gets it, and its password is stored nowhere. The news digest runs as `news_agent` in its own database; its schema is in `db/news/`, never in `db/migrations/`. The document triage does the same with `db/docs/` and two roles: `docs_agent` proposes, `docs_approver` decides, and neither may do the other's work. The shared memory does it with `db/hive/` and three roles: `hive_source_reader` reads the sources, `hive_writer` stores, `hive_reader` answers questions. The document intake template has its own database and applies `db/` in its folder with every start: `intake_worker` proposes, `intake_review` decides.
5. **Nothing leaves the system without a stored record.** Outbound messages go through the outbox (`cve.notifications`, `news.notifications`, `docs.notifications`) first; a failed send stays recoverable and is never reported as "nothing to send".
6. **The kill switch wins.** Scheduled work runs only through `ops/run-job.sh` and respects `AGENT_OPS_SCHEDULE`. No new timer, cron entry or background loop around it. There are three exceptions. Two are services that wait for a person: the approver of the document triage (`ops/doc-approver.sh`) waits for taps, and the MCP server of the shared memory (`ops/hive-mcp.sh`) waits for questions and does no work on its own. Neither starts while the switch is off, and `ops/schedule.sh off` stops both. The third is the copy outside (`ops/fetch-backups.sh`, started by launchd): it runs on another computer, only reads backups and signed ledger checkpoints, and is not stopped by the kill switch. The document intake template is no exception: it is started by hand with `./intake.sh` on somebody's own computer, never runs on the server and has no restart policy.
7. **No secrets in code, tests, fixtures, logs or traces.** Settings come from `.env` (see `.env.example`, which lists every setting with a safe placeholder). The document intake template has its own `.env` and `.env.example` in `templates/document-intake/`, for real use only: the demo reads neither. The private backup key never reaches the server, and no container gets the signing key of the ledger or its path. No exchange, brokerage or payment keys in this repo, ever.

## Tests

8. **Failing test first** for every bug fix and behaviour change, in its own commit when practical.
9. **No network in tests.** NVD, the news feeds, Telegram and the model are faked (`httpx.MockTransport`, fake assessors). Postgres tests skip unless `TEST_DATABASE_URL` (news digest: `TEST_NEWS_DATABASE_URL`; document triage: `TEST_DOCS_DATABASE_URL` and `TEST_DOCS_ESTATE_DATABASE_URL`; shared memory: `TEST_HIVE_DATABASE_URL`, `TEST_HIVE_CVE_DATABASE_URL`, `TEST_HIVE_DOCS_DATABASE_URL` and `TEST_HIVE_NEWS_DATABASE_URL`; document intake template: `TEST_INTAKE_DATABASE_URL`) points at a throwaway database; when a change touches SQL, run them.
10. **Exact values.** Assert on concrete priorities, counts and rendered text from the fixtures, not "roughly" or snapshot files nobody reads.

## TypeScript (dashboard)

Checks, from `dashboard/`: `npm run lint && npm run typecheck && npm test`.

- **Strict, no `any`.** Rows get a type next to their query.
- **SQL lives in `dashboard/src/db/` only,** always with parameters. Both data sources run the same queries.
- **Database text is untrusted.** Render it as text, never with `dangerouslySetInnerHTML`. Text that must not be shown (rejected output, error text) is left out in the SQL, not on the page.
- **Read-only.** No form, no server action, no route that takes input beyond checked `GET` parameters.
- **Server-rendered.** No client component of our own; Next's last-resort error page is the only exception.

## Data and docs

11. **Synthetic or public data only.** Both estates are fictional: the plant Musterwerk (`inventory/plant-estate.yaml`) and the bank Musterbank (`inventory/bank-estate.yaml`). Nothing from an employer, customer or real host.
12. **Docs match what runs.** A change to behaviour, settings, schema or scheduling updates the README and the matching file in `docs/cve-triage/`, `docs/news-digest/`, `docs/doc-triage/`, `docs/hive/`, `docs/watch.md` or `docs/backup.md`, or for the document intake template its own `README.md` and `SPEC.md`, in the same change.
13. **Small, named functions; plain errors.** No metaprogramming, no new global state. Errors and output in English, one message per line.
