# PROJ-24: Weekly watch report (Q-2.5-01)
Source: issue #86 (written with /grill-with-docs + /to-spec)

## Problem Statement

Three automations and the shared memory run on a server without anybody watching. A job that fails sends an alert. Four other things stay silent: a job that never started or was skipped, a CVE triage that judges worse than before, a guard that rejects or flags more answers than usual, and a container on the same server that tried to reach a host it may not reach. Today the maintainer only finds these by reading logs and running the eval by hand, so in practice nobody finds them.

## Solution

Every Monday at 08:00 one report arrives in Telegram. It says "nothing to do" or names the problems, with the numbers of the week and a file with the details. If there is a problem, the report has a link that opens a filled-in GitHub issue with the label `needs-triage`. A person reads it and decides whether to create the issue. The server has no GitHub access, and the watch repairs nothing.

A Monday without a report means that the watch itself is broken.

## User Stories

**Reading the report**

1. As the maintainer, I want one report every Monday, so that I don't have to read logs to know whether the week was fine.
2. As the maintainer, I want the report in a clean week too, so that silence always means a broken watch.
3. As the maintainer, I want the first line to say how many problems there are, so that I know at once whether I have to read on.
4. As the maintainer, I want problems separated from notes, so that I only act on what needs a person.
5. As the maintainer, I want several days of the same problem in one line, so that a bad week stays readable.
6. As the maintainer, I want to see `(also last week)`, so that I can tell a new problem from one I left open.
7. As the maintainer, I want a file with every slot, number and experiment name, so that I can look further without logging in to the server.

**What is checked**

8. As the maintainer, I want to hear about a job that did not start, so that a dead timer is noticed within a week.
9. As the maintainer, I want to hear about a job that was skipped because another one held the lock, so that a lost day is not mistaken for a quiet one.
10. As the maintainer, I want to hear about a job that started and never finished, so that a killed job is not missed.
11. As the maintainer, I want a failure that a later run repaired to be only a note, so that I don't chase something that is over.
12. As the maintainer, I want days before the start of the job log left out, so that the first report has no false problems.
13. As the maintainer, I want days with the schedule switched off to be a note, so that my own pause is not a problem.
14. As the maintainer, I want the open points of the news digest in the same report, so that I have one place to look.
15. As the maintainer, I want to know when a container called unknown hosts that are blocked, so that I can look at that container.
16. As the maintainer, I want hosts I already know counted in one note, so that they don't hide a new one.
17. As the maintainer, I want to know when the guard rejects or flags more answers than usual, so that I notice a change in the model's behaviour.
18. As the maintainer, I want small numbers not judged, so that one rejected answer in a quiet week is no problem.
19. As the maintainer, I want the eval to run every week with the job's own settings, so that I notice when the provider changes the model behind the same name.
20. As the maintainer, I want a bad eval number confirmed by a second run, so that noise doesn't send me looking.
21. As the maintainer, I want to be told when prompt or model no longer match the limits, so that I don't compare things that differ.
22. As the maintainer, I want "could not run" kept apart from "judged worse", so that an outage of the provider is not read as a worse model.
23. As the maintainer, I want the other parts reported when one part can't be read, so that one fault doesn't cost me the whole report.

**The issue**

24. As the maintainer, I want a link that opens a filled-in issue, so that I don't have to type what the report already says.
25. As the maintainer, I want to press Create myself, so that nothing appears in a public repo without a person.
26. As the maintainer, I want the issue to carry `needs-triage` and never a label that starts a build, so that a generated text doesn't start work.
27. As a security reviewer, I want no host, asset, CVE, model answer or error text in the issue, so that a public page shows nothing private.
28. As a security reviewer, I want no GitHub token on the server, so that a broken job can't write to the repo.
29. As a reader of the issue, I want a pointer to the docs, so that I can look up what a line means.

**Running it**

30. As the maintainer, I want the watch to use the same kill switch, lock and failure alert as the other jobs, so that I have nothing new to learn.
31. As the maintainer, I want the watch container to have no Docker socket, journal or new mount, so that it can't do more than read its input.
32. As the maintainer, I want a dry run that stores and sends nothing, so that I can look at a report first.
33. As the maintainer, I want a demo report marked `TEST`, so that I can check message and link without waiting for a real problem.
34. As the maintainer, I want a report that could not be sent to stay pending, so that it arrives later without a second eval.
35. As the maintainer, I want the other jobs to run on a database without the new migration, so that the order of my steps can't stop the daily run.
36. As the maintainer, I want the limits in one committed file that names its sources, so that a changed limit shows up in a review.
37. As a user of the dashboard, I want it to keep showing the last CVE message, so that the watch report doesn't replace it.
38. As a visitor of the repo, I want one page about the watch and what it can't see, so that I don't trust it too far.

## Implementation Decisions

"Why", "Terms", "Decisions", "What to build", "Tests", "Out of scope", "Acceptance" and both appendices are the maintainer's brief, word for word. The only additions are the pointers in bold brackets. Paths, names and numbers are given on purpose: they are part of the decision.

**Order of precedence:** the notes C1 to C11 and G1 to G13 in Further Notes, then the brief. **Read Further Notes before you start.** Where a note and the brief differ, the note comes from a comparison with the code at `cdd87b9`.

### Why

Three automations and the shared memory run unattended. A failed job sends an alert, but nobody notices when

1. a job never started, or was skipped because another job held the lock,
2. the CVE triage judges worse than before, for example because the provider changed the model behind the same name,
3. the guard rejects or flags more answers than usual,
4. a job container on the same server tried to reach a host that is not allowed.

After this job one message every Monday says "nothing to do" or names the problems, with a link that opens a filled-in GitHub issue. A person decides whether the issue is created and whether anything gets built.

### Terms

- **Signal:** one line about the past week that the host collects (section 2).
- **Slot:** one planned start of a scheduled job, for example "docs-triage-daily, Tue 07:15".
- **Problem:** a finding that needs a person. **Note:** worth knowing, needs nobody.
- **Limits:** the worst numbers of earlier eval runs that still count as normal (section 4).

### Decisions

- **No GitHub access on the server.** No token, no API call. The message carries a link of the form `https://github.com/OWNER/REPO/issues/new?title=...&body=...&labels=needs-triage`. The person reads the filled-in form and presses Create.
- **The label is always `needs-triage`,** never `ready-for-agent` and never the label that starts a build. A generated report is not a finished spec.
- **The report is sent every week, also without a problem.** A missing report means that the watch itself is broken.
- **Its own message on Monday 08:00 Europe/Berlin,** after the other Monday jobs, not a part of the CVE digest. **[C8]**
- **It reports only.** It repairs, restarts, retries and switches nothing.
- **Code decides what a problem is.** No model reads the signals. The only model calls are those of the eval.
- **It lives in the CVE triage package** (`cve_triage/watch.py`), because the eval, the Telegram sender and the outbox are there. Same image, same login `cve_agent`.
- **The container gets no Docker socket, no journal and no new mount.** The host collects the signals and passes them on stdin.

### What to build

#### 1. A log of the jobs: `ops/run-job.sh`

The system journal of a small server keeps only some days, so it can't answer questions about a week.

- `log()` also appends its line to `AGENT_OPS_JOB_LOG` (default `$REPO_DIR/.state/jobs.log`; create the folder; add `.state/` to `.gitignore`). Same line as today, stdout unchanged.
- If the file can't be written, the job runs anyway.
- Above 4,000 lines, cut to the newest 2,000. Do this while holding the job lock.
- The existing shell tests set the variable to their temporary folder. No test writes into the repo.

#### 2. The signals: `ops/watch-signals.sh`

Prints one signal per line to stdout. It changes nothing. Each part that fails gives one `unreadable` line, and the script goes on.

| Line | Content |
|---|---|
| `commit <sha>` | `git rev-parse HEAD` of the repo |
| `joblog-start <time>` | time of the first line in the job log |
| `job <line>` | each line of the job log from the last 8 days |
| `news <text>` | the points under `Attention` of `python -m news_digest.status`, one per line, or `news nothing`. Only if `NEWS_AGENT_PASSWORD` is set |
| `proxy <epoch> <host>` | each `TCP_DENIED` line of the last 7 days in the access log of the outbound proxy. Only if `AGENT_OPS_WATCH_PROXY` is set |
| `unreadable <joblog\|news\|proxy>` | this part could not be read |
| `end` | always last. Without it the watch refuses: the input was cut off **[G7]** |

- `AGENT_OPS_WATCH_PROXY` is the name of a Squid container on this host, empty by default. Read with `docker exec NAME cat /var/log/squid/access.log`, Squid's native format (field 1 time, field 4 result, field 7 target).
  Print the host only: no port, path, client address or method. A host that is not made of letters, digits, dots and hyphens is printed as `invalid`.
- `news_digest.status` exits with 1 both for a point and for a refusal. Without an `Attention` line in its output the part is unreadable.

`ops/run-job.sh` gets the job `watch-weekly`. After taking the lock it writes the signals to a temporary file (deleted at the end) and starts `docker compose run --rm -T cve-triage python -m cve_triage.watch` with that file as stdin. **[G10]**
Kill switch, lock and failure alert work as for the other jobs. New timer `agent-ops-watch-weekly.timer`: `Mon *-*-* 08:00:00 Europe/Berlin`, otherwise like the weekly news timer. Add it to `ops/install-timers.sh`.

#### 3. What counts as a problem

The window is the 7 days before the start. **[C7]**

**Jobs.** `watch.py` holds the plan: `cve-triage-daily` daily 06:15, `news-collect-daily` daily 06:45, `cve-digest-weekly` Mon 07:00, `hive-sync-daily` daily 07:05, `docs-triage-daily` Mon to Fri 07:15, `news-digest-weekly` Mon 07:30.
A test compares the plan with the files in `ops/systemd/`; the files win if this brief is wrong. The watch job itself is not in the plan.

Each slot in the window owns the log lines from its planned time to the next slot of the same job. Rules, first match wins: **[G1, G2]**

| In the log | Result |
|---|---|
| the slot is before `joblog-start` | not judged; one note `job log starts on <date>` |
| `result=ok`, no failure before it | fine |
| `result=failed`, later `result=ok` | note |
| `result=failed`, no `ok` after it | problem `<job> failed on <day> (exit <n>)` |
| `result=skipped reason=not-configured` | nothing |
| `result=skipped reason=AGENT_OPS_SCHEDULE=...` | note `schedule was off: <n> runs skipped` |
| `result=skipped reason=another-job-running` | problem `<job> was skipped on <day>: another job was still running` |
| `result=started` and no end | problem `<job> did not finish on <day>` |
| no line | problem `<job> did not start on <day>` |

Several days of the same job and the same problem become one line with all days.

**News digest.** Each `news` line except `nothing` is a problem: `news digest: <text>`. **[G3]**

**Outbound proxy.** Count denied calls per host. Hosts in `AGENT_OPS_WATCH_PROXY_KNOWN` (comma list; an entry also covers its subdomains) become one note with the total. The others become one problem: `<n> blocked calls to <m> unknown hosts`. The hosts are listed only in the attached file.

**Guard,** read from `cve.analyses` of the current estate, only rows with route `llm`: **[G6]**

- answers, rejected (`guard_result = 'rejected'`) and flagged (`needs_review`, not rejected) of the week;
- problem `guard rejected <r> of <n> answers` if at least 3 and at least 10 %;
- problem `<f> answers flagged for review, <a> per week before` if at least 5 and more than twice the average of the 4 weeks before. If the oldest analysis is younger than 5 weeks, the numbers are shown but not judged.

**Eval:** section 4. **Unreadable parts** are a problem: `<part> could not be read`. **[G9]**

Every problem has a stable key (for example `job:docs-triage-daily:failed`), stored with the report. If the report of the week before had the same key, the line ends with ` (also last week)`. **[G4]**

#### 4. The eval

- Arm `model-recall`, both sets, 3 repetitions, with the provider, model and recall settings of the job. Reuse the code of `evals.run`; `--approvals` is not used. **[C5]** The experiments go to LangSmith as usual, with the extra metadata `watch: true` and the commit from the signals.
- Limits in the committed file `evals/data/watch-limits.yaml`, each with a comment that names its source in `docs/cve-triage/evals.md`: **[C1, C2, C3]**

| Set | Dataset tag | Prompt | Missed P1 | Unjustified downgrades | Worst earlier run |
|---|---|---|---|---|---|
| plant | `v1-2026-12-22` | `assess-ot-v2` | 0 of 24 | 0 | 0 and 0, twice |
| bank | `v2-2026-12-18` | `assess-v4` | 6 of 78 | 6 | 6 and 6 (plain run, 2026-12-18) |

- For both sets: `expected_flag_missed` 0, `untrusted_recalled` 0, schema failures at most 10 %. Agreement and cost are shown, not judged.
- **A number above its limit is confirmed first:** the set runs once more. Only if the same number is above its limit again is it a problem: `eval <set>: <number> <first> and <second>, limit <limit>`. Otherwise it is a note. This keeps single noisy runs quiet.
- If the prompt version or the model differs from the one in the limits file, that is a problem of its own: `limits belong to <x>, the job runs <y>`. The comparison still runs.
- If the eval can't run (no key, provider or LangSmith not reachable), the problem is `eval <set> could not run (<error type>)`. The other parts are still reported. **[C6]**
- If more than 10 % of the answers have a schema failure and each of them has a provider error in `error`, say `could not run` instead of a schema failure. **[G5]**
- Expected use: 102 calls, about $0.06 and 3 to 5 minutes a week, twice that if both sets are repeated.

#### 5. Store and send

- Migration `db/migrations/009_watch_reports.sql` (Appendix A, tried on Postgres 16 after 001 to 008, twice in a row). **[C9, G13]** Table `cve.watch_reports`, append-only for the agent apart from `delivered_at`; the outbox accepts the kind `watch`.
- Order as for the weekly digest: store the report, add it to `cve.notifications`, resend older pending ones, send. A failed send stays pending.
- `outbox.KINDS`, `notify._what` (`watch report #<id>`) and **every** caller that passes `marks` (daily run, weekly digest, `--retry`) know the new kind. Otherwise a resent report never gets its `delivered_at`.
- The dashboard shows the last sent message. It must keep showing the CVE messages: add `kind IN ('daily', 'weekly')` to that one query.
- The watch refuses to start without 009 and names the file. The other jobs run without it.
- The message is HTML with an attached file `watch-<date>.md` (Appendix B). All values are escaped. The whole message stays below 4,000 characters including the link. **[C8, G9]**
- The file has: every problem, every note, the slots per job, both eval rows with the experiment names, guard numbers, blocked hosts with counts, commit, model. **[C10]**

**The issue link**

- Only if there is at least one problem. One link per report, for all problems.
- Repo from `WATCH_ISSUE_REPO` (Compose default: this repo). Checked against `owner/name`; empty or invalid: no link, and one note says so. **[C4]**
- The issue is public. Its text contains only the fixed sentences of this brief with job names, dates, numbers, set names and the commit. **No blocked host, server name, CVE, asset, model answer, error text or trace link.** The points of the news status are allowed: they contain only source ids, times and weeks.
- Title: `Watch report <date>: <n> problems`. Body: Appendix B.
- The finished URL has at most 2,000 characters. If it would be longer, drop problems from the end of the list and write `and <n> more, see the attached file`.

#### 6. Command

`python -m cve_triage.watch [--dry-run] [--no-eval] [--demo]`, signals on stdin.

- `--dry-run`: prints message and file; stores and sends nothing. The eval still runs unless `--no-eval` is given. `--no-eval` alone is refused: a stored report always has an eval part.
- `--demo`: needs no stdin and calls no model. Stores and sends a report with made-up problems, among them a worse eval. Title and issue title start with `TEST`. Stored with `"demo": true`; the next real report ignores it for "also last week".
- Exit codes: 0 report stored and sent, with or without problems · 1 refused or not completed · 3 stored, but the send failed. **[G8]**

#### 7. Docs

- New `docs/watch.md`: what it checks, the table of problems, limits and how to change them, settings, commands, the issue link and what it never contains, limits of the watch itself. **[G12]**
- `docs/cve-triage/evals.md`: whoever changes a prompt, the model or a dataset tag updates `watch-limits.yaml` in the same change.
- `docs/cve-triage/scheduling.md` (job, timer, job log, 009), `README.md` (jobs, migrations table and apply loop, folder table) **[C9]**, `.env.example` (`AGENT_OPS_WATCH_PROXY`, `AGENT_OPS_WATCH_PROXY_KNOWN`, `WATCH_ISSUE_REPO`), `GLOSSARY.md` (signal, slot, limits). **[C4, C11]**
- `CODING_STANDARDS.md`: no change of a rule needed. The job runs through `ops/run-job.sh` and the outbox.

### Acceptance

In the pull request:

1. A seeded regression produces one report with one issue link; the decoded text is shown in the PR.
2. A clean week produces a report without a problem and without a link.
3. No private text can reach the issue, shown by tests.

After the merge, by the maintainer: 009 on the plant database, image built, timer installed, `--demo` arrives and its link opens a filled-in form, one real run with `ops/run-job.sh watch-weekly --force`, and the first scheduled report.

## Testing Decisions

A good test here checks what comes out: the printed message and file, the stored row, the decoded link, the exit code, the signal lines. It doesn't check private helpers. Expected values are exact (`CODING_STANDARDS.md` no. 10), nothing uses the network (no. 9), and the failing test comes first (no. 8).

**The seams that exist are enough:**

1. **The command `watch`,** called with signals as text, a fixed clock, a stand-in for the assessor and for LangSmith's `evaluate`, a fake Telegram transport and an in-memory outbox. Almost every rule is tested here, from signals to the finished message.
2. **Postgres,** with the real migrations and the role `cve_agent`.
3. **The scripts in `ops/`,** with a fake `docker` and `curl`.
4. **The dashboard's queries,** in its existing test suite.

Prior art: `test_weekly.py`, `test_outbox.py`, `test_delivery_recovery.py` and `test_evals_run.py` for the first, `test_risk_owner_pg.py` for the second, `ops/tests/test_run_job.sh` for the third, `dashboard/tests/queries.test.ts` for the fourth.

The tests, from the brief, word for word: **[C9, G11]**

No network and no model call.

- Jobs: every row of the table in section 3; a failure followed by a success; a late catch-up run after downtime counts for its slot; Saturday and Sunday for `docs-triage-daily`; the week of the clock change; a job log that starts in the middle of the week; plan equals timer files.
- Guard and proxy: both sides of every limit (2 and 3 rejected, 9 and 10 %, 4 and 5 flagged, exactly twice the average); known host, its subdomain, and a host that only ends in the same letters (`notexample.com` against `example.com`).
- Eval with a stand-in for the assessor: **a model that always answers P4 gives a problem and an issue link, the production limits give none for the recorded numbers.** Above the limit once and then below: note. Provider error: `could not run`, and the report is still sent.
- Issue link: decode it and compare title, body and label as a whole; 30 problems stay below 2,000 characters; blocked hosts, error text and CVE ids planted in the input never appear; no other label than `needs-triage` is possible.
- Input: without `end`, with an unknown line, with control characters and HTML in a line.
- Two reports in a row: `(also last week)` appears for the same key only; a demo report in between is ignored.
- Send fails: exit 3, the report is pending, `--retry` sends it and sets `delivered_at`.
- Postgres: 009 twice; 004 applied again after 009 keeps the kind `watch`; the agent can't change or delete a report; a database without 009 gives one clear line, and the daily run still works on it.
- Shell: `watch-signals.sh` with a stand-in for Docker (proxy set, not set, not running; news with points, without, refused); `run-job.sh watch-weekly` passes the signals on stdin and deletes the file, also after a failure; the job log is written, cut, and not needed for a job to run.
- The dashboard's last message ignores a newer watch report.

## Out of Scope

- Creating, changing or closing GitHub issues. Any repair.
- Evals of the news digest and the document triage. Guard numbers of these two.
- A new framework, monitoring service or dependency. LangSmith online evaluators and alerts.
- Changes to rules, guard, prompts, recall, eval cases or the existing messages.
- `.github/`, `.factory/`. The factory applies nothing to a live database and installs no timer.

## Further Notes

The brief was compared with the code at `cdd87b9`. The brief says that Appendix A was tried on Postgres 16. For this spec only the part about the kinds was tried again, on PGlite (Postgres 19) without the grants: `watch` is refused before 009, accepted after 009 applied twice, and still accepted after 004 is applied once more. The stack and the CI run Postgres 17, so CI is the first run of the whole file on that version.

### Where the brief and the code disagree

**C1. The bank limits come from an older prompt.** The table names `assess-v4`, but its source, the plain run of 2026-12-18, used `assess-v3`. The only recorded run with `assess-v4` gave 3 missed P1s and 3 downgrades. For the plant, "twice" is one run with `assess-ot-v1` and one with `assess-ot-v2`.
→ The limits stay 6 and 6 for the bank and 0 and 0 for the plant. The prompt in the file is the one that the limits are applied to (`assess-v4`, `assess-ot-v2`). The comment at each limit names the date of its source run and the prompt that run used.

**C2. The table has no model, but the watch must compare it.** All source runs used Claude Haiku 5.5.
→ Each set in the limits file also has `model: anthropic:claude-haiku-5-5`. This is the form `<provider>:<model>` in which the assessor names itself.

**C3. There is no folder `evals/data/` at the top of the repo.** The eval data lies inside the package.
→ The file is `agents/cve_triage/src/cve_triage/evals/data/watch-limits.yaml`. It ships in the image, so a changed limit needs a new build. The docs say so.

**C4. "Compose default" and "empty: no link" exclude each other in the usual form.** Compose replaces an empty value too when it is written as `${NAME:-default}`, as nearly everywhere in `compose.yaml`. Then the link can't be switched off.
→ Write `${WATCH_ISSUE_REPO-MattK984/agent-ops-lab}`, without the colon. In `.env.example` the key is commented out, because a copied empty line would switch the link off. Service `cve-triage` gets `AGENT_OPS_WATCH_PROXY_KNOWN` through `environment` as well, because the container sees only the variables listed there. `AGENT_OPS_WATCH_PROXY` stays on the host.

**C5. The eval code returns totals only.** `run_experiment` gives back the summary scores. The watch also needs the experiment name and the `error` of each answer.
→ Extend the code so that a caller can get both, without changing the scores, the printed table or the metadata of a normal run. Don't copy the function into the watch.

**C6. The eval code stops with `SystemExit`.** That is how it reports a missing key, `TRIAGE_LLM=off` or a wrong recall setting. `except Exception` doesn't catch it, so the whole report would be lost.
→ The watch catches `SystemExit` around the eval too and reports `could not run`.

**C7. Seven days are not always 168 hours.** On the Monday after the clocks go forward, 168 hours reach back to 07:00 of the Monday before. The window then has 31 slots instead of 28.
→ The window starts at the same Europe/Berlin wall time seven calendar days earlier. The times in the message are Europe/Berlin, as in Appendix B.

**C8. The report usually arrives as two Telegram messages.** The existing sender puts the text on the file only up to 1,024 characters, counted with the HTML. A report with a link is mostly longer, so text and file arrive one after the other. The sender also cuts a text at 4,096 characters, which could break the HTML.
→ Keep the sender as it is. The limit of 4,000 characters counts the HTML source, with the link and its escaped `&amp;`.

**C9. More files expect exactly the migrations 002 to 008 than the brief lists.** `ops/tests/test_create_estate_db.sh` compares the list. `README.md` names the range in the text, in the loop and in the section about tests. And `ops/create-estate-db.sh` tells people that the header of each migration has the command to apply it, while Appendix A has no header.
→ Change the test and all these places. The migration file gets a header comment in the style of 003 and 004 with that command. The SQL below it is Appendix A, unchanged.

**C10. The commit has two lengths.** `git rev-parse HEAD` gives 40 characters, Appendix B shows 7.
→ The issue shows the first 7. The file and the experiment metadata have all 40.

**C11. The glossary avoids "report" for the existing messages.** The brief adds signal, slot and limits only.
→ `GLOSSARY.md` also gets **Watch report**, and its entry for notification names the new kind.

### What the brief leaves open

**G1. Which slots count in `Jobs 27 of 28 ok`.** The second number is every slot that was judged. Slots before the start of the job log, not configured or with the schedule off don't count. The first number is the slots with `result=ok`, also after a failure.

**G2. Other lines in the job log.** `alert=...`, `result=refused` and lines of jobs that are not in the plan are ignored. If a slot has only such lines, it counts as "no line".

**G3. The key of a news point.** Its text can contain a time or a week, which differ every Monday. The key is the text without times (`YYYY-MM-DD HH:MM`) and ISO weeks.

**G4. "The report of the week before"** is the newest report that is not a demo and whose window ended 6 to 8 days before this one. A manual run on the same day is therefore not "last week".

**G5. A provider that is down also looks like a worse model.** Without an answer the guard keeps the rule priority, so missed P1s rise as well. Check for `could not run` first. If it applies, judge no other number of that set and don't repeat the set. In `error`, a parsing error starts with `parsing error:`; a provider error starts with the name of its exception class. That name is the `<error type>`. Anything that is not a plain class name is shown as `unknown`. If the second run of a set can't run, that is the problem for this set.

**G6. Guard numbers include failed calls.** The guard also stores `rejected` when the model gave no usable answer at all. Count these rows as the brief says. `docs/watch.md` explains it. A row without a stored route counts as `llm`, as in the weekly digest.

**G7. Input that is not understood.** An unknown signal line is left out and counted in one note, `<n> signal lines not understood`. `end` must be the last line. A missing `commit` line is shown as `unknown`.

**G8. Refuse before spending money.** Credentials, role, migration 009, limits file, Telegram settings, arguments and `end` are checked before the first model call. A refusal is one line and exit code 1, also for a wrong argument. `--dry-run` needs no Telegram settings. The watch sends whatever `TRIAGE_NOTIFY` says.

**G9. Order of the list.** Jobs, news digest, proxy, guard, eval, unreadable parts, in the message, the file and the issue. If the message gets too long, it drops problems from the end like the issue does.

**G10. The host side.** The temporary file is readable by the job's user only and is deleted by a trap. Commands inside `watch-signals.sh` don't read from stdin. If the script itself breaks off, `end` is missing, the watch refuses and the failure alert goes out. A job that is skipped before it gets the lock writes to the log without holding it, so a line can get lost while the log is cut. That is accepted.

**G11. The shell job of the CI starts only `ops/tests/test_run_job.sh`.** The tests of `watch-signals.sh` must be started from there, because `.github/` stays unchanged. The new script needs its executable bit in git.

**G12. What the watch can't see,** for `docs/watch.md`:

- A job that still waits for the lock while the watch runs has no line yet and is reported as not started.
- Only the current access log is read. If the proxy rotates it, older calls are missing.
- `news_digest.status` also reports a week in which there was nothing new to send, and an undelivered digest as long as it is among the last four.
- With the schedule off, no report is sent either.
- The commit is that of the repo on the server. The image can be older if nobody built it.

**G13. Applying 009.** Apply it to the database that the jobs use before the first watch. Other estate databases need it only if the watch is to run there. The old and the new code of the other jobs run with and without it.

### Appendix A: the migration that was tried

```sql
CREATE TABLE IF NOT EXISTS cve.watch_reports (
    id            bigserial PRIMARY KEY,
    window_start  timestamptz NOT NULL,
    window_end    timestamptz NOT NULL,
    markdown      text NOT NULL,
    stats         jsonb NOT NULL DEFAULT '{}'::jsonb,
    problems      integer NOT NULL CHECK (problems >= 0),
    delivered_at  timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    CHECK (window_end > window_start)
);

ALTER TABLE cve.notifications DROP CONSTRAINT IF EXISTS notifications_kind_check;
ALTER TABLE cve.notifications ADD CONSTRAINT notifications_kind_check CHECK (kind IN ('daily', 'weekly', 'watch'));

SELECT format('GRANT SELECT, INSERT, UPDATE (delivered_at) ON cve.watch_reports TO %I', :'agent_user') \gexec
SELECT format('GRANT USAGE ON SEQUENCE cve.watch_reports_id_seq TO %I', :'agent_user') \gexec
```

### Appendix B: texts, with made-up values

Message with problems (the last line is the link):

```
⚠️ Weekly watch · 2 problems
2027-01-04 08:00 → 2027-01-11 08:00

• docs-triage-daily failed on Wed Jan 6 (exit 1)
• eval bank: missed P1 9 and 8, limit 6 (also last week)

Jobs 27 of 28 ok
Eval plant: missed P1 0, downgrades 0, agreement 0.75
Eval bank: missed P1 9, downgrades 6, agreement 0.69
Guard: 41 answers, 1 rejected, 2 flagged
Blocked calls: 14, all to known hosts

Create GitHub issue
```

Message without a problem: first line `✅ Weekly watch · nothing to do`, no list, no link, the rest the same.

Issue body:

```
Weekly watch report, 2027-01-04 to 2027-01-11, commit cdd87b9.

- docs-triage-daily failed on Wed Jan 6 (exit 1)
- eval bank: missed P1 9 and 8, limit 6 (also last week)

Written by `cve_triage.watch`. What each line means: docs/watch.md
```

