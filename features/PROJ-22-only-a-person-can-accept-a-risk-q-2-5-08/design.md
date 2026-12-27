# Design: PROJ-22 Only a person can accept a risk (Q-2.5-08)

**Spec:** [spec.md](spec.md)

There is no new page. The feature is a database migration, one command for a person, more lines in the explain
tool and a small change to the daily run.

## A) Components

```
Database (one per estate)
+-- Migration 008: role "risk owner", login column, check on complete acceptances
|
Command "decide" (new Compose service cve-decide, used by a person)
+-- 1. Checks without a password: environment, limits, dates, asset, control
+-- 2. Password prompt on the terminal, one try
+-- 3. Rights check of the login (shared with the agent's start check)
+-- 4. Pair and software checks, frozen facts, one stored row
|
Explain tool (read-only, the agent's login)
+-- Decision: control or gap, login
+-- Facts at the decision (new section)
+-- Validity checks: Control and Software (new)
+-- History: login behind each decision
|
Daily run
+-- Start check: refuses a database without 008
+-- Reconcile: software changed -> assess the pair once more
|
Scripts in ops/: refuse the name of the risk owner role for any other role
```

## B) Data model

Nothing moves to a new place: a decision stays one row in the append-only table of finding events.

- **Login:** a new column, filled by the database itself. Nobody but the owner can set it. It stays empty for
  decisions from before this change.
- **Control or reason:** stored with an acceptance, the full text and not the number.
- **Frozen facts:** the five facts of today plus software, rule (version, priority, reason), guard result, model and
  prompt version.

Limits: the reason for "no control" has 1 to 500 characters; all other limits stay.

## C) Technical decisions

- **The database refuses, not only the program.** The agent loses the right to fill the columns every decision
  needs. A mistake in the code can't undo that.
- **The password is asked for last.** Everything that can be checked without the database is checked before, so
  nobody types a password for nothing.
- **One definition of "the software changed".** The accept command, the explain tool and the daily run use the same
  comparison: a product name in the latest analysis is no longer in the asset's inventory entry. So a refused accept
  is always solved by the next daily run.
- **The decision to assess again travels from reconcile to the selection step.** The fingerprint stays untouched,
  so the deployment causes no wave.
- **One rights check with two callers.** The shared part only lists problems. The agent and the decide command each
  write their own message and exit code.
- **Output stays inert.** Everything from the stored decision is escaped, the new facts too.

## D) Dependencies

- No new packages.

## E) Backend needed?

Yes: a database migration and changes to the Python agent. No change to dashboard, shared memory, digests or
Telegram messages, apart from one empty field in the dashboard's sample rows.

## Decision Log

- **Pair with changed software and also a KEV entry below P1:** assessed once, counted once, as `kev_restored` |
  **Alternative:** count under both | **Trade-off:** the sum of the counts equals the number of pairs, as for
  `host_changed` (2026-12-27)
- **The numbered control list is printed below the `refusing:` line** | **Alternative:** all in one line |
  **Trade-off:** readable with four long texts, and still exactly one refusing line (2026-12-27)
- **An empty `PGPASSWORD` or `DATABASE_URL` counts as not set** | **Alternative:** refuse as well | **Trade-off:**
  same reading as the agent's credential check; an empty value holds no password (2026-12-27)
- **Tests with a real login use their own database** | **Alternative:** the shared test database |
  **Trade-off:** slower by a second or two, but the shared one stays clean (2026-12-27)

## Umsetzung

Built as planned, in this order: migration 008; `decide`, `explain`, reconcile and the start check; the service
`cve-decide`, the setup scripts and the dashboard's sample rows; docs.

- **Stored text:** an acceptance stores both keys, `control` and `no_control_reason`; the one not used is null.
- **Row test in Postgres:** a state event with a decision reason now fails the new check first. The older test of the
  "kind" check uses `acceptance_revoked` instead, so it still proves what it proved.
- **Tests with a real login** set a throwaway password and leave the role switched off and without a password.
- **Deviation from the plan:** none.
