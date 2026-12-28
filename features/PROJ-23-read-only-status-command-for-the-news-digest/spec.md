# PROJ-23: Read-only status command for the news digest
Source: issue #83 (written with /grill-with-docs + /to-spec)

## Problem Statement

The news digest runs unattended. To find out whether it is healthy, the maintainer has to read the journal of five days of timer runs and compare dates by hand. The database already holds the answer (runs, fetches, digests, deliveries), but only as raw tables. The digest README is also out of date: it says that the first scheduled message is still due.

## Solution

One read-only command, `python -m news_digest.status`, prints the last runs, the state of each feed, the last digests with their delivery, and one line on what needs attention. It changes nothing, fetches nothing and calls no model. The README gets the command and a correct state line.

## User Stories

1. As the maintainer, I want one command that shows the runs of the last days, so that I need no journal output.
2. As the maintainer, I want to see for each run how many feeds were read and how many items were new, so that a half-failed collection is visible.
3. As the maintainer, I want each feed's last good fetch, so that I notice a dead feed before Monday.
4. As the maintainer, I want the last digests with week, size, delivery state, cost and trace id, so that I can check a Monday in one look.
5. As the maintainer, I want one line that names what needs attention, so that I do not have to interpret the tables.
6. As the maintainer, I want an exit code that says the same, so that a script can use it.
7. As a security reviewer, I want the command to be unable to write, so that looking never changes the record.
8. As a security reviewer, I want no feed text in the output, so that third-party text does not reach the terminal.
9. As a reader of the repo, I want the README to say what is true today.

## Implementation Decisions

**Boundaries**

- New module `news_digest/status.py` in `agents/news_digest`. No change to the schema, the grants, the two jobs, the timers, the message, `compose.yaml` or the Dockerfile. No new dependency.
- Read-only: open the store with the existing `open_store(read_only=True)`. The existing credential and least-privilege checks stay in force; a refusal prints its existing message and exits 1.
- Reading and rendering are separate: queries return plain dataclasses, one pure function decides what needs attention, one pure function renders the text. The clock is passed in, as in the two jobs.

**Command**

- S1. `python -m news_digest.status [--days N]`. N is a whole number from 1 to 31, default 7. Anything else is refused by the argument parser (exit code 2).
- S2. Exit code 0 if nothing needs attention, 1 if something does or the start is refused.
- S3. The report goes to stdout. All times are Europe/Berlin, `YYYY-MM-DD HH:MM`.

**Content**

- S4. Runs: every row of `news.runs` started within the last N days, newest first, with start, job and status. After it `<ok> of <all> sources, <n> new items`, counted from the run's own `news.fetches` rows. A run without fetch rows shows `no fetches`. A stored `error` follows after a colon.
- S5. Do not show a duration. `finished_at` is written with the time the run started, so a duration would always be zero.
- S6. Sources: one line per source in `sources.yaml`, in that order, with the time of the last good fetch, or `never read`. If the last three fetches failed, add `, last 3 fetches failed (<error_type of the newest>)`. Use the existing `fetch_history` for the three-in-a-row rule. Sources that are only in the database are not shown.
- S7. Digests: the last 4, newest first: ISO week as `2027-W01`, the end of its window, the delivery state, the number of items by `placement` (message, file), the cost with 4 decimals or `no price set` when it is NULL, and the trace id or `no trace`.
- S8. Delivery state comes from the digest's row in `news.notifications` (`ref_ids` contains the digest id): `sent`, `pending (<n> attempts)` or `not delivered (<n> attempts)`. No such row: `no message stored`.
- S9. Stored error texts are shown on one line: control characters and line breaks become spaces, cut to 200 characters.
- S10. No title, excerpt, URL, message text or model answer is printed.
- S11. Empty sections print `none`.

**Attention**

The last line is `Attention: nothing`, or `Attention:` followed by one indented line per point, in this order:

- S12. `no successful collection in the last 26 hours`: no run of job `collect` with status `ok` started in that time.
- S13. `<job> run of <start> failed`: the newest run of that job has status `failed`. Checked for `collect`, then `weekly`.
- S14. `<job> run of <start> never finished`: the newest run of that job has status `running` and started more than 60 minutes ago.
- S15. `source <id> failed three times in a row`, in the order of `sources.yaml`.
- S16. `digest <week> is not delivered`: one of the 4 digests shown is in a state other than `sent`.
- S17. `no digest for this week (<week>)`: it is Monday 08:00 Europe/Berlin or later in the current ISO week, and no digest is stored for that week. Use the existing helper for the ISO week.

These rules look at the whole table, not only at the last N days.

**Docs** (`docs/news-digest/README.md`)

- S18. The state paragraph becomes: "**State:** running on the server since 2026-12-23. The first scheduled message was delivered on 2026-12-28, with 8 of 26 items. The model passed the eval, just at the limit ([results](evals.md#results))."
- S19. A short section "Check its state" with the command `docker compose run --rm -T news-digest python -m news_digest.status`, one sample output with made-up values, the exit codes, and one sentence that it is read-only and shows no feed text.

## Testing Decisions

- Test at the seams above: the attention rules and the rendering offline with plain data and a fixed clock, the queries against Postgres in the style of the existing `test_db_pg.py`.
- Compare the whole text of the example in Further Notes, not fragments of it.
- Each of S12 to S17 has a test on both sides of its limit: 26 hours, 60 minutes, two against three failed fetches, Monday 07:59 against 08:00.
- Week 53 and the change of year: at 2027-01-01 the current week is `2026-W53`.
- One Postgres test proves that the command writes nothing: row counts of all tables in schema `news` are equal before and after, and a write on its connection is refused by Postgres.
- A stored error with a line break and 500 characters comes out as one line of at most 200 characters.
- An empty database gives a readable report, not a crash.
- Existing tests stay unchanged and green. No network and no model call in tests.

## Out of Scope

- An alert, a timer or a Telegram message for this command.
- Correcting how `finished_at` is written.
- JSON output, a web page, the same command for the other agents.
- Any change to the eval, the prompt or the model.

## Further Notes

Exact expected output for these made-up facts, clock 2027-01-05 09:00 Europe/Berlin, `--days 2`, a source list with only `bsi-press` and `iiot-world`:

```
News digest status, 2027-01-05 09:00 Europe/Berlin

Runs, last 2 days
  2027-01-05 06:45  collect  ok      1 of 2 sources, 3 new items
  2027-01-04 07:30  weekly   ok      1 of 2 sources, 0 new items
  2027-01-04 06:45  collect  failed  0 of 2 sources, 0 new items: every source failed

Sources
  bsi-press   last ok 2027-01-05 06:45
  iiot-world  last ok 2027-01-02 06:45, last 3 fetches failed (timeout)

Digests, last 4
  2027-W01  2027-01-04 07:30  sent  8 in message, 15 in file  $0.0062  trace 00000000-0000-0000-0000-000000000001

Attention:
  source iiot-world failed three times in a row
```

Columns are padded to the widest value in their section, two spaces between columns, no trailing spaces.
