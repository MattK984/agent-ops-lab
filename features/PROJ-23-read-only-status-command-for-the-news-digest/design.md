# Design: PROJ-23 Read-only status command for the news digest

**Spec:** [spec.md](spec.md)

There is no page. The feature is one new command in the news digest package, its tests and two passages of the README.

## A) Components

```
Command "status"
+-- 1. Arguments: number of days, 1 to 31
+-- 2. Open the store read-only (existing credential and rights checks)
+-- 3. Read: runs, sources, digests with delivery, facts for the attention rules
+-- 4. Decide what needs attention (no database, no clock of its own)
+-- 5. Render the text (no database, no clock of its own)
+-- 6. Exit code: 0 nothing to do, 1 something needs attention
```

## B) Data model

Nothing new is stored. The command reads the existing runs, fetches, digests, digest items (only their number) and
notifications (only state and attempts). It never asks the database for a title, excerpt, URL, message or model answer.

## C) Technical decisions

- **Postgres refuses writes, not only the program.** The command uses the read-only connection of the weekly dry run.
- **Reading, deciding and rendering are separate.** The rules and the exact text can be tested without a database.
- **The rules look at the whole table.** The newest run of each job, the last good collection and the digest of the
  current week are read on their own, so `--days` changes only the list of runs.
- **Existing helpers decide the shared facts:** the fetch history for "three times in a row", the digest's own
  function for the ISO week.
- **The queries stay in the new module.** Neither job needs them, so the store interface stays as it is.

## D) Dependencies

- No new packages.

## E) Backend needed?

No change to schema, grants or jobs. Only read queries.

## Decision Log

- **Exactly 26 hours is still in time, exactly 60 minutes is not yet stuck** | **Alternative:** count the limit itself
  as too late | **Trade-off:** follows the wording "in the last 26 hours" and "more than 60 minutes" (2026-12-28)
- **The number of items per digest counts every stored item of that place**, "same story" and "not rated" included |
  **Alternative:** only the rated ones | **Trade-off:** can be higher than the number in the message's headline, but it
  is what is stored (2026-12-28)
- **Stored errors are cleaned and cut, not filtered** | **Alternative:** hide them | **Trade-off:** the cause of a
  failed run stays visible, as the spec asks; what a job stored as its error is shown as it is (2026-12-28)
- **Invisible formatting characters are treated like control characters** | **Alternative:** only line breaks and
  classic control characters | **Trade-off:** a stored error can't reorder the text on the terminal (2026-12-28)

## Umsetzung

Built as planned: the module `status`, offline tests for the rules and the text, Postgres tests for the queries.

- The tests of the whole command use a copy of the test database, because the command opens its own connection and
  the other tests expect empty tables.
- **Deviation from the plan:** none.
