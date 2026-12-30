# Weekly watch report (PROJ-24)

Several jobs run on the server without anybody watching. A job that fails sends an alert. This report is about what
stays silent: a job that never started, an eval that judges worse than before, a guard that rejects more answers than
usual, a container that tried to reach a host it may not reach.

**One report arrives every Monday at 08:00 Europe/Berlin.** It says "nothing to do" or names the problems, with the
numbers of the week and a file with the details. **A Monday without a report means that the watch itself is broken**
(or that the schedule is off). It only reports: it repairs, restarts and retries nothing.

If there is a problem, the message ends with a link that opens a filled-in GitHub issue. A person reads it and presses
Create, or not.

## How it works

1. The host collects **signals**, one line each: `ops/watch-signals.sh`.
2. `ops/run-job.sh watch-weekly` passes them on stdin to the container `cve-triage`. The container gets no Docker
   socket, no journal and no extra mount. Kill switch, lock and failure alert work as for every other job.
3. `python -m cve_triage.watch` decides with fixed rules what a problem is, and runs the eval. No model reads the signals.
4. The report is stored in `cve.watch_reports`, then sent through the outbox like every other message.

| Signal line | Content |
|---|---|
| `commit <sha>` | commit of the repo on the server |
| `joblog-start <time>` | time of the first line in the job log |
| `job <line>` | the job log of the last 8 days |
| `news <text>` | a point under `Attention` of `news_digest.status`, or `news nothing`. Only if `NEWS_AGENT_PASSWORD` is set |
| `proxy <epoch> <host>` | a call the proxy denied in the last 7 days. The host only: no port, path, client or method. A host of another form is printed as `invalid`. Only if `AGENT_OPS_WATCH_PROXY` is set |
| `unreadable <joblog\|news\|proxy>` | this part could not be read |
| `end` | always last. Without it the watch refuses, because the input was cut off |

## What counts as a problem

A **problem** needs a person. A **note** is worth knowing and needs nobody. The window is the 7 days before the start,
from the same time of day in Europe/Berlin. Problems are listed in this order: jobs, news digest, proxy, guard, eval,
unreadable parts. Several days of the same job and problem are one line. ` (also last week)` means that the report of
the week before had the same problem.

**Jobs.** Each planned start (**slot**) owns the lines in the job log until the next slot of the same job. The first
rule that fits wins:

| In the log | Result |
|---|---|
| the slot is before the start of the log | not judged; one note `job log starts on <date>` |
| `result=ok`, no failure before it | fine |
| `result=failed`, later `result=ok` | note |
| `result=failed`, no `ok` after it | problem `<job> failed on <day> (exit <n>)` |
| skipped, not configured | nothing |
| skipped, schedule off | note `schedule was off: <n> runs skipped` |
| skipped, another job was running | problem `<job> was skipped on <day>: another job was still running` |
| started and no end | problem `<job> did not finish on <day>` |
| no line | problem `<job> did not start on <day>` |

`Jobs 41 of 42 ok`: 42 slots were judged, 41 of them ended well, some maybe after a failure. Slots before the start of
the log, not configured or with the schedule off do not count.

- `backup-daily failed on <day> (exit 4)`: **the backup itself is fine**, but no other computer has fetched one for too
  long. Connect the second computer once ([backup.md](backup.md#every-day)).
- `ledger-daily failed on <day> (exit 1)`: **the decision ledger or one of its signed ledger checkpoints is broken.** Exit 2:
  it could not be checked. Run `ops/ledger-check.sh --verify` on the server and read
  [ledger.md](cve-triage/ledger.md#messages-of-the-daily-check). The line is also in the filled-in issue, like that of every
  failed job. **Look at the ledger before you create a public issue** from it.
- The first report after the installation of a new job can list the days before it as `did not start`.

**The other parts:**

| Part | Problem |
|---|---|
| News digest | `news digest: <text>`, one per point of [its status command](news-digest/README.md) |
| Outbound proxy | `<n> blocked calls to <m> unknown hosts`. Hosts in `AGENT_OPS_WATCH_PROXY_KNOWN` are only a note. The names are in the file |
| Guard, rejected | `guard rejected <r> of <n> answers`: at least 3 and at least 10 % |
| Guard, flagged | `<f> answers flagged for review, <a> per week before`: at least 5 and more than twice the average of the 4 weeks before. Not judged while the oldest analysis is younger than 5 weeks |
| Eval, worse | `eval <set>: <number> <first> and <second>, limit <limit>`: above the limit in two runs. Above it once is a note |
| Eval, settings | `eval <set>: limits belong to <x>, the job runs <y>`: prompt version or model changed without the limits |
| Eval, not run | `eval <set> could not run (<error type>)`: key, provider or LangSmith missing, or more than 10 % of the answers failed and every one of them with an error of the provider. No statement about the model |
| Any part | `joblog`, `news`, `proxy` or `guard` `could not be read`. The other parts are still reported |

- The guard numbers count the model answers (route `llm`) of the current estate. The guard also stores `rejected` when
  the model gave no usable answer at all, so an outage of the provider raises this number too.
- `flagged` leaves out the rejected ones.

## The eval and its limits

The watch runs the arm `model-recall` on both sets with 3 repetitions and the provider, model and recall settings of the
job: 102 calls, about $0.06 and 3 to 5 minutes, twice that if both sets are repeated. The experiments are in LangSmith
with the metadata `watch: true`; their names are in the file.

The limits are in `agents/cve_triage/src/cve_triage/evals/data/watch-limits.yaml`, each with a comment that names its
source in [evals.md](cve-triage/evals.md#results). Missed P1s, unjustified downgrades, `expected_flag_missed`,
`untrusted_recalled` and schema failures are judged. Agreement and cost are only shown.

To change a limit:

1. Run the eval and write the result into [evals.md](cve-triage/evals.md#results).
2. Change the number and its comment, in a pull request. The same goes for a new prompt, model or dataset tag.
3. `docker compose build cve-triage`: the file ships in the image.

## The issue link

- The link opens `https://github.com/<owner>/<name>/issues/new` with title, text and label filled in. The server has no
  GitHub token and calls no GitHub API.
- The label is always `needs-triage`, never one that starts a build.
- One link for all problems, and none in a week without a problem.
- The issue is public. It contains only the fixed sentences above with job names, dates, numbers, set names, versions
  and the commit. **It never contains a blocked host, a server name, a CVE, an asset, a model answer, an error text or a
  trace link.** A news point in a form that the watch does not know is only mentioned.
- A link has at most 2,000 characters. If it would be longer, problems are dropped from the end of the list, and the
  text says how many.

## Settings

In `.env`, all optional:

| Setting | Meaning |
|---|---|
| `AGENT_OPS_WATCH_PROXY` | name of a Squid container on this host. Its access log is read with `docker exec`. Empty: not checked |
| `AGENT_OPS_WATCH_PROXY_KNOWN` | hosts whose blocked calls are expected, separated by commas. An entry also covers its subdomains |
| `WATCH_ISSUE_REPO` | `owner/name` for the link. Not set: this repo. Set but empty: no link, and a note says so |

The watch sends whatever `TRIAGE_NOTIFY` says.

## Set it up

```bash
# 009 on the database that the jobs use: write its name instead of $POSTGRES_DB if CVE_DB is set (e.g. agent_ops_plant)
docker compose exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v agent_user=cve_agent -f -' < db/migrations/009_watch_reports.sql
docker compose build cve-triage
docker compose run --rm -T cve-triage python -m cve_triage.watch --demo   # arrives, marked TEST; try its link
ops/run-job.sh watch-weekly --force                                       # one real report
sudo ops/install-timers.sh                                                # adds the timer
```

Without 009 the watch refuses and names the file. The other jobs run with and without it.

## Commands

| Command | What it does |
|---|---|
| `ops/run-job.sh watch-weekly --force` | a real report now, also while the schedule is off |
| `ops/watch-signals.sh` | prints the signals, changes nothing |
| `ops/watch-signals.sh \| docker compose run --rm -T cve-triage python -m cve_triage.watch --dry-run` | prints message and file, stores and sends nothing. The eval still runs |
| the same with `--dry-run --no-eval` | without the eval, so without a model call |
| `docker compose run --rm -T cve-triage python -m cve_triage.watch --demo` | stores and sends a report with made-up problems, marked `TEST`. No signals, no model call |
| `docker compose run --rm -T cve-triage python -m cve_triage.notify --retry` | sends a report that is still pending, without a second eval |

| Exit code | Meaning |
|---|---|
| 0 | report stored and sent, with or without problems |
| 1 | refused (one line says why) or not completed |
| 3 | stored, but the send failed. It stays pending; the next job that sends something, or `--retry`, sends it |

## What the watch can't see

- **Its own absence.** Nobody tells you that the report did not come.
- With the schedule off, no report is sent either.
- **A ledger check that was switched off by its setting.** If `LEDGER_SIGNING_KEY` is emptied, `ledger-daily` is skipped as not
  configured, and the report says nothing about it.
- A job that still waits for the lock while the watch runs has no line yet and is reported as not started.
- Only the current access log of the proxy is read. If the proxy rotates it, older calls are missing.
- `Blocked calls: none reported` also stands there if no proxy is set.
- `news_digest.status` also reports a week in which there was nothing new to send, and an undelivered digest as long as
  it is among the last four.
- The commit is that of the repo on the server. The image can be older if nobody built it.
- Evals and guard numbers of the news digest and the document triage are not part of it.
- A line can get lost if a job is skipped at the moment the job log is cut.
