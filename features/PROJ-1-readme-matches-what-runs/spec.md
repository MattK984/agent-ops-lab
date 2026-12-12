# PROJ-1: README and scheduling docs match what runs
Source: issue #1 (written with /grill-with-docs + /to-spec)

## Problem Statement

A reader of the README and the scheduling doc does not get an accurate picture of what runs today. The README says the CVE triage agent has no effect outside the system and that delivery is still to come, while P1 alerts and weekly digests already go out over Telegram. It says a person approves everything that leaves the system, which is not true for notifications to the operator. It does not say which host data goes to the model provider or to LangSmith. The quick start skips the migration that stored notifications depend on, the roadmap has old dates, and the scheduling doc describes a delivery-failure behaviour that no longer exists.

For a repo whose point is "AI automations for settings where mistakes are expensive", docs that promise too much or leave out data flows are themselves a defect. `CODING_STANDARDS.md` rule 12 says it directly: docs match what runs.

## Solution

One docs-only change to `README.md` and `docs/cve-triage/scheduling.md`. Afterwards nothing is promised that does not exist, and nothing runs that is not documented. The README stays scannable and answers "what is this, what leaves the host, how do I run it, what comes next". The scheduling doc holds the operating detail: triggers, contents, recoverable delivery, exit codes.

Every behaviour claim traces to a file in this repo. Both documents use the terms in `GLOSSARY.md`.

## User Stories

1. As a first-time reader, I want the status line to say what runs today, so that I do not take finished work for planned work or the reverse.
2. As a first-time reader, I want to know that the timers ship switched off, so that I do not expect a clone to start sending messages.
3. As a risk reviewer, I want a table of everything that leaves the host, so that I can judge the data flows without reading code.
4. As a risk reviewer, I want each destination listed with the exact kind of data it receives, so that I can see which host facts are exposed.
5. As a risk reviewer, I want to know which inventory fields a real inventory would send to the model provider, so that I can assess the pattern for a real estate.
6. As a risk reviewer, I want to know that the model provider also receives installed product versions and earlier analyses that can concern other hosts, so that "one pair per call" does not mislead me.
7. As a risk reviewer, I want to know that LangSmith receives more than the model provider when tracing is on, so that I can decide whether tracing is acceptable.
8. As a risk reviewer, I want no residency or retention promises about the model providers, so that I check the provider's terms instead of trusting a README.
9. As a risk reviewer, I want the difference between a notification and an action stated, so that I understand why one needs no approval and the other does.
10. As a risk reviewer, I want to know when the approval gate arrives, so that I do not assume it is enforced today.
11. As a risk reviewer, I want to know that a P1 alert can contain a model-written recommended action, and only after the guard accepted it, so that "fixed content" is not overstated.
12. As an operator, I want to know what triggers a P1 alert, so that I can read silence correctly.
13. As an operator, I want to know the one case in which a message arrives on a day without P1s, so that it does not confuse me.
14. As an operator, I want to know when the weekly digest arrives and what it contains, so that I know where to look on Monday.
15. As an operator, I want to know that an open finding means "assessed recently", not "unpatched", so that I do not use the number as patch status.
16. As an operator, I want to know who controls the destination and the content of messages, so that I know what to change and where.
17. As an operator, I want the kill switch and its three commands documented, so that I can stop scheduled work quickly.
18. As an operator, I want to know that every P1 alert and weekly digest is stored before it is sent, so that I trust a failed send is not lost.
19. As an operator, I want to know when a pending notification is resent, so that I know whether I have to do anything.
20. As an operator, I want the command that resends pending notifications now, so that I do not have to wait for the next run.
21. As an operator, I want to know that a notification is given up after two failed attempts and how I find out, so that a gap is visible.
22. As an operator, I want to know that the failure alert is sent once and is not stored, so that I do not rely on it as the only signal.
23. As an operator, I want one table of exit codes, so that I can read a failed unit in the journal.
24. As an operator, I want to know which exit codes cause a failure alert, so that I can tell a skipped job from a failed one.
25. As an operator upgrading an existing install, I want the apply step for the notifications migration, so that delivery does not fail on a missing table.
26. As someone cloning the repo, I want the quick start to apply all migrations, so that the first run works.
27. As someone cloning the repo, I want every command in the docs to name something that exists, so that copy and paste works.
28. As someone cloning the repo, I want every setting named in the docs to be real, so that I can find and set it.
29. As a contributor, I want a Development section with the check command, so that I can verify a change before a pull request.
30. As a contributor, I want to know how to run the Postgres tests, so that SQL changes are not only tested offline.
31. As a contributor on macOS, I want to know that the shell suite runs on Linux only, so that I do not debug a platform problem.
32. As a contributor, I want pointers to the coding standards, glossary and agent docs, so that I follow the house rules from the start.
33. As a coding agent, I want the two documents to use glossary terms only, so that I do not learn synonyms the project avoids.
34. As a hiring manager or prospective client, I want a current roadmap with the finished cycle marked done, so that I can see real progress.
35. As a hiring manager or prospective client, I want the results from the first real runs left as they were measured, so that the numbers stay credible.
36. As the maintainer, I want acceptance checks that need only grep and file listings, so that I can verify the pull request in minutes.
37. As the maintainer, I want the change limited to Markdown files, so that merging cannot change behaviour.

## Implementation Decisions

**Shape**

- One ticket, one pull request. Files changed: `README.md` and `docs/cve-triage/scheduling.md`. `GLOSSARY.md` is input, not output.
- No code, schema, unit, compose or settings change. If the docs and the code disagree, the docs follow the code. A suspected bug goes into the pull request description, not into this change.
- English, synthetic data only, no employer, customer or private repo names.
- **Claim rule:** every behaviour claim traces to a repo file (code, unit, compose, `.env.example`). The only live-state claim is the status line; the maintainer confirms it at merge.
- **Vocabulary:** P1 alert, run digest, weekly digest, failure alert, notification, action, pair, rule priority, guard, deferred pair, backlog pass, open finding. Never their `_Avoid_` words.

**README**

1. *Status line.* The triage agent runs daily on the VPS with Telegram delivery; the timer ships off in the repo; next = eval set + CI (2.3, in progress). Remove all wording that calls delivery upcoming.
2. *"Who approved it?" row and approval guardrail.* Remove the claim that nothing happens outside the system and the claim that a person approves everything that leaves it. State the rule instead: notifications to the operator (own chat, fixed format, no effect on other systems) need no approval; actions do. The approval gate arrives with inbox triage in cycle 2.5. Keep the existing sentences on lowering a priority.
3. *New table "What leaves the host"*, four rows:

   | Destination | What it receives |
   |---|---|
   | NVD | The query only (time window, paging, API key); no host data in a triage run |
   | Model provider (Anthropic or OpenAI, one at a time) | One pair per call: host id, role, zone, criticality, data class, owner, compensating controls, patch window; the affected software with its installed version; the rule priority and its reason; CVE facts; recalled analyses |
   | LangSmith, only when tracing is on (EU endpoint by default) | The same prompts and outputs, plus the inputs and outputs of each graph step (matches, selected pairs with their host facts, analyses, run digest) and run metadata |
   | Telegram | P1 rows and run counts, the run digest and weekly digest files, failure alerts |

   Around the table, in a few short lines:
   - The inventory is synthetic. With a real inventory, the host fields above are what would be sent.
   - Recalled analyses are earlier results for similar cases and can name other hosts.
   - Pairs that never go to the model provider (rule priority only) still appear in the LangSmith trace.
   - Embeddings are computed locally; the database stays on the host.
   - The manual CPE check (`cve_triage.verify_cpes`) sends the inventory's CPE strings to NVD, without host ids. It is not part of a scheduled job.
   - On residency and retention at Anthropic or OpenAI, say only "check the provider's terms".
4. *Delivery summary.* Two or three lines: the daily P1 alert, the weekly digest (Monday 07:00 Europe/Berlin), the kill switch `AGENT_OPS_SCHEDULE`, and a link to the scheduling doc. No exit codes in the README.
5. *Quick start.* The migration loop applies 002, 003 and 004, in that order.
6. *"What's here".* List migrations 002, 003 and 004 with one line each, `CODING_STANDARDS.md`, `GLOSSARY.md` and `docs/agents/`.
7. *New "Development" section.*
   - The check command, run from `agents/cve_triage`: `uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q`.
   - Postgres tests are skipped unless `TEST_DATABASE_URL` points at a throwaway database with the init script and migrations 002–004 applied.
   - `bash ops/tests/test_run_job.sh` runs on Linux only (it needs `flock`); on macOS, run it in a Linux container or on the VPS.
   - A pointer to `CODING_STANDARDS.md`. No mention of CI in this section until 2.3 ships it.
8. *Roadmap*, replaced by:

   | Cycle | Dates | Ships | State |
   |---|---|---|---|
   | 2.1 | Nov 23 – Dec 1, 2026 | Stack, tracing and the CVE triage agent with scheduled Telegram delivery | Done |
   | 2.2 | Dec 1 – 12 | Software factory: spec → agent-built PR → acceptance → human merge | Done |
   | 2.3 | Dec 14 – 27 | Eval set (≥15 cases) + CI | In progress |
   | 2.4 | Dec 28 – Jan 10, 2027 | Research/news digest + local assistant | |
   | 2.5 | Jan 11 – Jan 24 | Inbox/document triage with a human approval gate | |
   | 2.6 | Jan 25 – Feb 7 | Spec + skeleton for a regulated document-intake template | |
   | 2.7 | Feb 8 – Feb 21 | Template v0.1 end to end | |

   Give no further detail on the software factory: no upstream repo, server or security setup.
9. *"Results from the first real runs (Nov 2026)"* stays byte-for-byte unchanged.

**Scheduling doc**

10. *What triggers each message and what it contains.*
    - P1 alert: after the daily run, only if the run or its backlog pass has new or changed P1s. It carries P1 rows, run counts and the run digest file.
    - Weekly digest: every Monday, always delivered. It carries open findings and the week's numbers, with its Markdown file.
    - Failure alert: a plain message from the host when a job fails or its container cannot start.
11. *Who controls what.* Whoever can edit `.env` on the host sets the destination (`TELEGRAM_CHAT_ID`) and the kill switch. The code sets the format. The only model-written text in a P1 alert is the recommended action, and only if the guard did not reject the answer.
12. *Open finding.* Use the glossary definition: the latest analysis of a pair from the last `WEEKLY_OPEN_DAYS` days (30 by default). There is no reconciliation with the current patch state, so it means "assessed recently", not "unpatched".
13. *Recoverable delivery.* Replace the delivery-failure bullet with what the code does:
    - Every P1 alert and weekly digest is stored in `cve.notifications` (migration 004) before it is sent. The failure alert is not stored; the host sends it once.
    - Every run with delivery switched on first resends what is pending, oldest first, from the stored text, with no new model call. Manual runs with `TRIAGE_NOTIFY=off` do not resend.
    - `python -m cve_triage.notify --retry` resends pending notifications immediately, whatever `TRIAGE_NOTIFY` says. Show it as a full `docker compose run` command.
    - After 2 failed attempts a notification is given up. The next daily alert names it in a warning line, and is sent for that reason even on a day without P1s. The weekly digest does not carry this warning.
    - If the text goes out and the attached file fails, the retry sends both again, so a duplicate is possible.
14. *Migration 004 apply step*, next to the existing one for 003, run once as the owner. It is idempotent.
15. *One exit-code table*, the only place exit codes are explained:

    | Code | Meaning | Failure alert |
    |---|---|---|
    | 0 | Success, or skipped (kill switch off, or the lock wait ran out); the log line says which | No |
    | 1 | The job did not complete: missing settings, refused database role, or the main run failed | Yes |
    | 2 | `ops/run-job.sh` refused: no job name, or a job that is not on the allow-list | No |
    | 3 | The run is stored, but a send failed or a notification was given up | Yes |
    | 4 | The main run and its alert are fine, but the backlog pass failed | Yes |

    Notes under the table:
    - If 3 and 4 both apply, the job exits 3.
    - `ops/run-job.sh` passes the container's exit code through, so other codes come from Docker itself.
    - The weekly job exits 3 only if its own digest fails to send.
    - `--retry` exits 3 if anything is still pending or was given up in that call.

    Other sections may mention a code in passing but must agree with this table.

## Testing Decisions

A good check here tests what a reader sees: does the named thing exist, is the wrong sentence gone, does the table match the code. The seam is the pull request itself, meaning its diff and the two rendered files. All checks are greps and file listings. No script is committed and no new test is added. The existing precedent is the shell suite, which also asserts on observable output only.

Acceptance checks. Phrase checks 5 and 9 apply to `README.md` and `docs/cve-triage/scheduling.md` only, case-insensitive:

- [ ] 1. `git diff --name-only` against the base branch lists only `*.md` files.
- [ ] 2. Every command in the two documents names an existing file or module.
- [ ] 3. Every setting named is in `.env.example` or `compose.yaml`. Exceptions, because scripts, tests or agent code read them directly: `TEST_DATABASE_URL`, `AGENT_OPS_LOCK_WAIT`, `TRIAGE_PRINT_DIGEST`. Helper variables inside a shell snippet do not count as settings.
- [ ] 4. Every migration listed exists, and the quick-start loop names 002, 003 and 004.
- [ ] 5. These phrases are gone: "no external side effects", "automatic digest delivery", "Next: automatic", "tries once more", "from cycle 2.4".
- [ ] 6. Every relative link resolves.
- [ ] 7. The exit-code table matches `ops/run-job.sh` and the agent code.
- [ ] 8. No denylisted names; the maintainer checks locally before merge.
- [ ] 9. None of these phrases appear: "side effect", "daily message", "weekly report", "open vulnerability", "unresolved CVE", "catch-up run", "outbox entry". The maintainer checks the general rule (glossary terms, not their synonyms) at merge.

Also confirm that the results section has no diff.

## Out of Scope

- Any change to code, tests, schema, units, compose or `.env.example`, including adding the three settings excepted in check 3.
- CI, the eval set, and the approval gate itself.
- Reconciling open findings with the real patch state.
- Storing or retrying the failure alert.
- Changes to what is sent to the model provider or LangSmith; this ticket only documents it.
- The other documents in `docs/cve-triage/` (product brief, setup, checkpoint runbooks), `GLOSSARY.md` and `CODING_STANDARDS.md`.
- Any description of how the software factory is set up.

## Further Notes

- The status line and the state of cycle 2.2 are true at the time of writing. The maintainer confirms or corrects both at merge.
- The existing guardrail heading on human approval contains a phrase from check 9, so it has to be reworded, not only its body.
- No ADR exists for this area, so there is no conflict to flag.

