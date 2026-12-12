# PROJ-6: GitHub Actions CI with a rules-arm regression test
Source: issue #16 (written with /grill-with-docs + /to-spec)

## Problem Statement

The repo has five check suites: ruff, mypy, the offline pytest suite, the Postgres/pgvector tests (skipped unless `TEST_DATABASE_URL` is set) and the shell suite `ops/tests/test_run_job.sh` (Linux only, needs `flock`). Today they run only when somebody runs them by hand. Nothing stops a pull request with a failing check from being merged, and two of the suites do not run on the maintainer's Mac without extra setup.

The eval has the same gap. The `rules` arm's v1 numbers are recorded in LangSmith and in the docs, but a change to the priority rules would not make any check fail, so it could slip through unnoticed.

## Solution

1. A GitHub Actions workflow, `CI`, that runs all five suites as five separate checks on every pull request and every push to `main`.
2. An offline test that guards the workflow file itself (job ids, pinned actions, read-only permissions, no secrets).
3. An offline regression test that pins the `rules` arm to its v1 numbers, using only committed data.
4. Short documentation updates and a CI badge.

**The workflow file is staged, not active.** The factory's GitHub token has no `workflow` scope, by design, so it cannot create or change files under `.github/workflows/`. The workflow is delivered as `ci/ci.yml`, and the maintainer moves it to `.github/workflows/ci.yml` after the merge.

## User Stories

1. As the maintainer, I want all five suites to run on every pull request, so that I see a broken change before I merge it.
2. As the maintainer, I want the same suites to run on every push to `main`, so that I know `main` is green.
3. As the maintainer, I want to start the workflow by hand, so that I can re-check `main` without a commit.
4. As the maintainer, I want five checks with fixed names, so that I can require each of them in a ruleset.
5. As the maintainer, I want lint, types, offline tests, Postgres tests and shell tests reported separately, so that I see at a glance which kind of check failed.
6. As the maintainer, I want the Postgres tests to run against the same image as the deployed stack, so that a green check says something about the real database.
7. As the maintainer, I want the Postgres job to fail when its tests are skipped, so that green never means "nothing was tested".
8. As the maintainer, I want a future migration to be applied in CI without editing the workflow, so that the CI schema does not fall behind.
9. As the maintainer, I want the shell suite to run on Linux in CI, so that I do not need a Linux container on my Mac for it.
10. As the maintainer, I want a new push to a pull request to cancel its outdated run, so that I do not wait for results that no longer matter.
11. As the maintainer, I want runs on `main` never cancelled, so that every commit on `main` gets a verdict.
12. As the maintainer, I want a time limit on every job, so that a hanging job does not run for hours.
13. As the maintainer, I want to activate the workflow with one file move and no other edit, so that what was reviewed is what runs.
14. As the maintainer, I want a short note next to the staged file, so that I know why it is there and which command activates it.
15. As the maintainer, I want the guard test to work before and after the move, so that the move does not break the test suite.
16. As a security reviewer, I want every action pinned to a full commit SHA, so that a moved tag cannot change what runs.
17. As a security reviewer, I want the workflow token to be read-only, so that a compromised step cannot write to the repo.
18. As a security reviewer, I want no secrets in the workflow, so that a pull request from a fork has nothing to steal.
19. As a security reviewer, I want these properties asserted by a test, so that a later edit cannot quietly weaken them.
20. As a risk reviewer, I want the rule priority recomputed from the frozen inputs on every change, so that the rules cannot drift away from the recorded eval.
21. As a risk reviewer, I want the missed P1s pinned by case id and not only by count, so that one miss cannot be swapped for another unnoticed.
22. As the budget owner, I want the eval check in CI to be offline and free, so that pull requests cause no model cost.
23. As a developer who changes the rules on purpose, I want the failing test to tell me the full sequence of follow-up steps, so that code, dataset, test and docs stay in step.
24. As a developer, I want CI to run the same commands as I run locally, so that a local pass predicts a CI pass.
25. As a coding agent working on this repo, I want failed cases named in the assertion message, so that I can find the cause without extra runs.
26. As a hiring manager or prospective client, I want a CI badge at the top of the README, so that I can see that the checks pass.
27. As a reader of the evals document, I want to know that the `rules` arm's numbers are pinned in CI, so that I can trust that they still hold.

## Implementation Decisions

File paths, SHAs, job ids and numbers in this spec are decisions. Use them verbatim.

### 1. Workflow `ci/ci.yml`

- The file goes to `ci/ci.yml` at the repo root. Do **not** create a `.github/` folder.
- The later move to `.github/workflows/ci.yml` must be the only change needed: all paths in the file are relative to the repo root.
- `name: CI`
- Triggers: `push` to `main`, `pull_request` (all branches), `workflow_dispatch`.
- `permissions: contents: read` at the top level. No job widens it.
- `concurrency`: group `ci-${{ github.workflow }}-${{ github.ref }}`, with `cancel-in-progress: ${{ github.event_name == 'pull_request' }}`.
- No secrets, no `secrets.` references, no environment, no network calls to model providers or LangSmith.
- Every job: `runs-on: ubuntu-latest`, `timeout-minutes: 15`.
- Actions are pinned to full commit SHAs with the version in a comment. No other actions:
  - `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1`
  - `astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951 # v10.4.2`
- The Python jobs (`lint`, `typecheck`, `test`, `test-postgres`) share these steps:
  1. checkout with `persist-credentials: false`
  2. setup-uv with `python-version: "3.12"`, `enable-cache: true`, `cache-dependency-glob: agents/cve_triage/uv.lock`
  3. `uv sync --frozen` with `working-directory: agents/cve_triage`
- The commands mirror `.factory/setup.json`.

Five jobs. The job ids become the check names, so use exactly these:

| Job id | What it runs (working directory `agents/cve_triage` unless noted) |
|---|---|
| `lint` | `uv run ruff check .` and `uv run ruff format --check .` |
| `typecheck` | `uv run mypy` |
| `test` | `uv run pytest -q` without `TEST_DATABASE_URL` (Postgres tests skip, as on a laptop) |
| `test-postgres` | Postgres service and schema, then the whole pytest suite, including all Postgres tests (details below) |
| `shell` | `bash ops/tests/test_run_job.sh` from the repo root, no uv needed. It exits non-zero on any failure |

**`test-postgres`**

- Service container `postgres`, image `pgvector/pgvector:pg17-trixie` (the same image as `compose.yaml`), env `POSTGRES_USER=postgres`, `POSTGRES_PASSWORD=postgres`, `POSTGRES_DB=agent_ops`, port `5432:5432`, health check `pg_isready` (interval 5s, retries 10). The credentials are for this throwaway CI database only.
- Apply the schema with `psql` (preinstalled on the runner) and `-v ON_ERROR_STOP=1`:
  1. `db/init/001_cve_memory.sql`
  2. then loop over `db/migrations/*.sql` in sorted order, each with `-v agent_user=cve_agent -v agent_pw=ci-only-throwaway`. The role name must be `cve_agent`: the tests switch to it by name. Today that is `db/migrations/002_cve_agent_role.sql`, `db/migrations/003_weekly_digests.sql`, `db/migrations/004_notifications.sql`; a future 005 is picked up without editing the workflow.
- A failure in any file must fail the step, including a file in the middle of the loop.
- Run the whole suite, `uv run pytest -q -rs`, with `TEST_DATABASE_URL=postgresql://postgres:postgres@localhost:5432/agent_ops`. This covers `test_postgres_store.py` and the Postgres tests in `test_guard_policy.py`, `test_outbox.py`, `test_deferred.py` and `test_weekly.py` (least-privilege `cve_agent` role), and picks up future ones.
- **The job must fail if any test is skipped.** For example, write `--junitxml` and fail if it reports `skipped > 0` or `tests == 0`.

### 2. `ci/README.md`

3–6 lines: why the file lives here (the factory token has no `workflow` scope), and the commands that activate it: `mkdir -p .github/workflows`, then `git mv ci/ci.yml .github/workflows/ci.yml`.

### 3. Documentation

- `README.md`
  - Directly under the title: `[![CI](https://github.com/MattK984/agent-ops-lab/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/MattK984/agent-ops-lab/actions/workflows/ci.yml)`
  - In the Development section, one or two sentences: CI runs lint, typecheck, the offline tests, the Postgres tests (pgvector service container) and the shell suite on every pull request and push to `main`. Keep the existing local commands. The text may say that CI runs all Postgres tests, including the `cve_agent` role tests.
  - In the "Does it still work?" table row, replace "run by hand, CI follows in cycle 2.3" with a statement that CI runs these suites on every pull request and push to `main`. Do not imply that CI runs the model arms: of the eval, CI only checks the pinned `rules` arm.
- `docs/stack.md`, in the paragraph about `TEST_DATABASE_URL` and `flock`: one sentence saying CI runs both, and one sentence on the rules-arm regression test.
- `docs/cve-triage/evals.md`: one short paragraph, in the section on running or on arms, saying the `rules` arm's v1 numbers are pinned by an offline test in CI, and what to do when the rules change on purpose: re-freeze, re-sync the dataset with a new tag, re-run the arms, then update the test and this document.
- `GLOSSARY.md`: no changes unless a new term is truly needed. Use the existing terms (*arm*, *eval case*, *rule priority*, *missed P1*, *unjustified downgrade*).

## Testing Decisions

A good test here checks observable results: what the workflow file declares, which priority the rules give, which scores the arm gets. It does not check how the code gets there. Exact values, no network, no keys, no LangSmith.

**Seams.** No new seams. The tests use the workflow file as parsed YAML, and the existing public functions of the priority and eval modules (`priority.rule_priority`, `load_frozen`, `load_cases`, `run.rules_target`, `metrics.summary_scores`).

**`agents/cve_triage/tests/test_ci_workflow.py`**

Load `.github/workflows/ci.yml` if it exists, otherwise `ci/ci.yml`. Resolve both from the repo root, found relative to the test file. Parse with PyYAML (already a dependency). Assert:

- the job ids are exactly `{lint, typecheck, test, test-postgres, shell}`
- every `uses:` value is `owner/repo@<40 hex chars>`
- top-level `permissions` is `{contents: read}`
- the text contains no `secrets.` (this includes comments in the workflow file)
- `test-postgres` uses the image `pgvector/pgvector:pg17-trixie`, compared with the image string read from `compose.yaml`, not hard-coded a second time

YAML parses the key `on` as `True`. Handle that, and do not assert on triggers.

**`agents/cve_triage/tests/test_evals_rules_regression.py`**

Uses only the committed `src/cve_triage/evals/data/frozen.jsonl` and `cases.yaml`.

a. **The rules code still gives the frozen rule priority.** For each frozen case, recompute `priority.rule_priority(...)` from the frozen inputs, with the arguments built the way `assess.py` builds them for a live candidate: CVSS score, KEV yes/no from `kev_added`, host zone, host criticality. Assert that the priority equals the frozen `rule_priority` for all 22 cases. On a mismatch, the message names the case ids and says: "rule logic changed: re-freeze, re-sync the dataset with a new tag, re-run the arms, then update this test and docs/cve-triage/evals.md".

b. **v1 rules-arm numbers.** Run `run.rules_target` on every frozen case, pair outputs with labels by `case_id`, and call `metrics.summary_scores`. Assert:

| Value | Expected |
|---|---|
| `missed_p1_count` | `4` |
| `unjustified_downgrade_count` | `5` |
| `agreement_rate` | `0.7273` |
| `schema_failure_rate` | `0.0` |
| `total_cost_usd` | `0.0` |
| missed P1 cases | exactly `{c01, c02, c03, c18}` |

These are the recorded LangSmith numbers of experiment `cve-triage-rules-4328546c` (dataset `cve-triage-eval-v1`, tag `v1-2026-12-12`).

c. **Sanity check.** There are 22 frozen cases, and every frozen `case_id` has a label.

If (a) or (b) fails on the current `main`, stop and report it in the pull request. Do not change the expected numbers to make it pass.

**Prior art:** `test_evals_metrics.py` and `test_evals_run.py` for the eval modules; `test_guard_policy.py` for a test that finds the repo root relative to its own path and checks `compose.yaml`.

### Acceptance in the pull request

1. `ci/ci.yml` and `ci/README.md` exist. There is no `.github/` folder.
2. lint, typecheck and test are green locally, including the two new test files.
3. `test_ci_workflow.py` passes against `ci/ci.yml`.
4. `test_evals_rules_regression.py` passes on the committed data with the numbers above.
5. The docs are changed as listed. Nothing outside the listed files changed, apart from the factory's own feature files.

### Acceptance after the merge (the maintainer, outside the factory)

6. The workflow is moved to `.github/workflows/ci.yml` and pushed to `main`. All five checks are green on `main`.
7. A ruleset on `main` requires the five checks. A throwaway pull request with a deliberate ruff error shows a red `lint` check and cannot be merged. It is then closed.
8. The README badge shows passing.

## Out of Scope

- No `.github/` folder.
- No model arms, LangSmith calls or secrets.
- No scheduled workflow, matrix of Python versions, Dependabot, coverage upload, release job or deploy job.
- No changes to `src/`, `pyproject.toml`, `uv.lock`, `.factory/setup.json` or `compose.yaml`.
- No branch protection or ruleset. These are repo settings, done by the maintainer.

## Further Notes

- **Checked on `main` at `1df4b02` while writing this spec:** both action SHAs match their version tags. The recomputed rule priority matches all 22 frozen cases, and the `rules` arm gives exactly the numbers above. The workflow itself and the Postgres job have not been run.
- **Skips, checked on the same commit:** a full offline run gives 196 passed and 8 skipped. All 8 are Postgres tests gated on `TEST_DATABASE_URL` (4 in `test_postgres_store.py`, 1 each in `test_guard_policy.py`, `test_outbox.py`, `test_deferred.py` and `test_weekly.py`), and the suite has no other skip condition. With the variable set, 0 skips are expected.
- Until the maintainer moves the file, no CI runs and the badge shows no status. This is expected.

