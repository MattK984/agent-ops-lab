# Design: PROJ-24 Weekly watch report (Q-2.5-01)

**Spec:** [spec.md](spec.md)

There is no page. The feature is one scheduled job: the host collects signals, a container judges them, runs the eval,
stores one report and sends it.

## A) Components

```
Monday 08:00 timer
+-- Job runner on the host (kill switch, lock, failure alert: as today)
    +-- Job log: every line of the runner, kept for some weeks
    +-- Signal script: commit, job log, news status, blocked calls, "end"
    +-- Watch command in the CVE triage container (signals on its input)
        +-- 1. Refuse early: arguments, "end", limits file, Telegram, role, migration 009
        +-- 2. Read the signals: anything not understood is only counted
        +-- 3. Judge jobs, news digest, proxy, guard (code only)
        +-- 4. Eval of both sets; a number above its limit is confirmed by a second run
        +-- 5. Write message, file and issue link
        +-- 6. Store report and notification together, then send
```

## B) Data model

One new table holds one row per report: the window, the file, the number of problems, and a small set of facts (keys of
the problems, numbers, commit, model, demo or not). The agent may add rows and set the delivery time, nothing else.
The message goes into the existing outbox under the new kind "watch". The job log is a plain text file in the repo
folder on the host, cut to the newest 2,000 lines when it passes 4,000.

## C) Technical decisions

- **Each problem has two texts.** One for the private message and file, one for the public issue. They are the same,
  except for a news point in an unknown form: the issue then only says that there is one. So the issue can only contain
  known sentences, whatever the input holds.
- **The input is untrusted.** Job names come from the plan, hosts and the commit are checked by form, control characters
  are replaced and HTML is escaped.
- **Judging and rendering use no database and no clock of their own.** So every rule and every text can be tested.
- **The eval code is extended, not copied.** The command for eval runs and the watch prepare an arm and run it through
  the same functions; the watch also gets the experiment name and the single answers.
- **Report and notification are stored in one transaction.** A stored report always has a message to send.
- **All callers of the outbox take the "delivered" markers from one place.** A new kind can't be forgotten by one of them.
- **The demo runs through the same judgement and rendering** with made-up signals and numbers, so it shows the real texts.

## D) Dependencies

- No new packages. The time zone data comes with the Python base image.

## E) Backend needed?

Yes: migration 009, one job, one script on the host. The factory applies nothing to a live database.

## Decision Log

- **Notes also appear in the message, one line each without a bullet, at most four** | **Alternative:** only in the file |
  **Trade-off:** the appendix shows no week with notes; a note such as "schedule was off" would otherwise stay unseen (2026-12-28)
- **No blocked calls reads "none reported"** | **Alternative:** 0 | **Trade-off:** the signals do not say whether a proxy
  is watched at all, and 0 would claim that it is (2026-12-28)
- **A failure after a good run in the same slot is fine** | **Alternative:** a problem | **Trade-off:** follows "first
  match wins" of the spec; such a run was started by hand and sent its own failure alert (2026-12-28)
- **The rejected-answers rule is always judged, the flagged-answers rule only with five weeks of history** |
  **Alternative:** both wait | **Trade-off:** only the second one needs an average (2026-12-28)
- **Input without any line about the job log counts as an unreadable job log** | **Alternative:** every job "did not
  start" | **Trade-off:** says what is known (2026-12-28)

## Umsetzung

Built as planned.

- The first line of a demo message is `TEST · ⚠️ Weekly watch · …`; the title of its issue starts with `TEST `.
- A single problem reads "1 problem", a single run "1 run". Parts that can't be read keep the names of the signal
  lines (`joblog`, `news`, `proxy`) and `guard`.
- `unreadable` is also what a database error while reading the guard numbers gives; the connection itself must work.
- **Deviation from the plan:** none.
