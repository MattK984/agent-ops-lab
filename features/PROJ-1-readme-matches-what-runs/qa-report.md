# PROJ-1 QA report: README and scheduling docs match what runs

Date: 2026-12-12 · Branch: `factory/2` · Scope: `README.md`, `docs/cve-triage/scheduling.md`

## Automated checks

| Check | Result |
|---|---|
| `uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q` | ✅ 132 passed, 7 skipped (Postgres tests, no `TEST_DATABASE_URL`) |
| `bash ops/tests/test_run_job.sh` | ✅ passed 19, failed 0 |

## Acceptance checks

| # | Check | Result | How |
|---|---|---|---|
| AK-1 | Diff lists only `*.md` | ✅ | `git diff --name-only main`: README.md, scheduling.md, features/INDEX.md, design.md, qa-report.md |
| AK-2 | Every command names an existing file or module | ✅ | All `ops/*.sh`, `ops/systemd/*`, `db/migrations/*`, `cve_triage.notify`, `cve_triage.verify_cpes` exist; `agent-ops-job@cve-triage-daily.service` is an instance of `ops/systemd/agent-ops-job@.service` |
| AK-3 | Every setting is in `.env.example` or `compose.yaml` | ✅ | Only misses: `TEST_DATABASE_URL`, `AGENT_OPS_LOCK_WAIT`, `TRIAGE_PRINT_DIGEST` (allowed exceptions); `ON_ERROR_STOP` is a psql variable, `CODING_STANDARDS` a file name |
| AK-4 | Migrations exist; quick-start loop names 002, 003, 004 | ✅ | All three files exist; the loop lists them in order |
| AK-5 | Outdated phrases gone | ✅ | case-insensitive grep, no hits |
| AK-6 | Relative links resolve | ✅ | all file links exist; anchors `#roadmap`, `#recoverable-delivery`, `#exit-codes` match headings |
| AK-7 | Exit-code table matches code | ✅ | 0/2 and pass-through in `ops/run-job.sh`; 1 = `SystemExit("…")`/uncaught exception; 3 and 4 in `triage.py` (3 checked first); weekly 3 only on its own digest (`weekly.py`); `--retry` 3 on failed or pending (`notify.py`) |
| AK-8 | No denylisted names | ⏳ | maintainer checks locally before merge; no employer, customer or private repo names added |
| AK-9 | Avoided phrases absent | ✅ | case-insensitive grep, no hits |
| — | Results section unchanged | ✅ | section extracted from `main` and branch, `diff` empty |

## Security

Docs only. No secrets, tokens or real host data added. The new `--retry` command reads settings from the container environment only.

## Observations (not changed, docs follow the code)

- Daily job: a pending notification that fails during the resend but is not yet given up (only possible if an earlier run stopped between storing and sending it, so `attempts` is still 0) does not make the job exit 3. The table's "a send failed" covers the normal case, where a resend failure always means given up.

## Decision

READY: no Critical or High findings.
