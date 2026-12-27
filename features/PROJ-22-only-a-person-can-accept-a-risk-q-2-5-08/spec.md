# PROJ-22: Only a person can accept a risk (Q-2.5-08)
Source: issue #80 (written with /grill-with-docs + /to-spec)

## Problem Statement

A person can record who accepted the risk of an open finding, but that record is weaker than it looks. The database would take the same record from the agent, so nobody can rule out that a job, or anything with the agent's password, accepted a risk. The name next to a decision is free text, and nothing says which login wrote it. And an acceptance doesn't say what protects the asset until the end date, or on which software, rule and model answer it was based. An auditor who asks "who accepted this, and why was that all right on that day?" gets half an answer.

## Solution

The database refuses every decision from the agent. A person decides with a login of its own, `cve_risk_owner`, through a new command that asks for the password each time and stores it nowhere. The database writes down which login made the decision. An acceptance names the compensating control from the inventory, or says why there is none, and keeps the facts of that day. The explain tool shows all of this, and it notices when the control or the software has changed since.

The daily run goes on as before, and old decisions stay as they are.

## User Stories

**Deciding**

1. As a risk owner, I want to accept a risk with a login that no job has, so that nobody can say an agent decided for me.
2. As a risk owner, I want to be asked for the password every time, so that it lies in no file on the server.
3. As a risk owner, I want the password hidden while I type and absent from every output, so that nobody reads it from my screen or a log.
4. As a risk owner, I want mistakes in dates, texts and the control reported before I type the password, so that I don't type it for nothing.
5. As a risk owner, I want to choose the compensating control by its number in the asset's list, so that I don't have to copy a long text.
6. As a risk owner, I want to use the exact text of the control instead, so that my command still says what I meant when the list changes its order.
7. As a risk owner who names no control or a wrong one, I want to see the numbered list of that asset, so that I can correct the command at once.
8. As a risk owner, I want to accept a risk without a control if I write down why, so that an asset without controls can be handled honestly.
9. As a risk owner, I want an acceptance refused when the software changed after the last analysis, so that I don't accept a risk on old facts.
10. As a risk owner, I want to revoke an acceptance even if the software changed or the decision is old, so that I can always take it back.
11. As a risk owner, I want `--dry-run` to show the whole row, so that I can check it before it is stored for good.
12. As an analyst, I want to approve a model analysis with the same login, so that an agent can't approve its own answers.
13. As a risk owner who uses the old command by habit, I want one line that names the new one, so that I'm not stuck.
14. As a risk owner with a wrong password or a role that is not switched on, I want one clear line with the place to look, so that I don't have to read a traceback.

**Checking**

15. As an auditor, I want to see which login wrote a decision, so that I can tell it from the name somebody typed.
16. As an auditor, I want an acceptance without a control shown as a gap, so that I see where nothing protects the asset.
17. As an auditor, I want the CVSS, KEV, software, rule, guard result, model and prompt version of that day, so that I can follow the decision later.
18. As an auditor, I want an acceptance to stop being valid when its control is gone, so that a promise nobody keeps any more is noticed.
19. As an auditor, I want an acceptance to stop being valid when the software changed, so that it doesn't cover a version nobody looked at.
20. As an auditor, I want old decisions marked as recorded before this change, so that missing facts are not mistaken for a gap.
21. As an auditor, I want a rule-only analysis to say that no prompt was used, so that I don't think a model was asked.
22. As an auditor, I want a source on every new fact, so that I can look it up.
23. As an auditor, I want typed text printed without effect, so that nobody can fake a heading or a source.
24. As an auditor, I want the page to say what the login proves and what it doesn't, so that I don't trust it too far.

**Running it**

25. As the maintainer, I want the database itself to refuse a decision from the agent, so that a mistake in the code can't undo the rule.
26. As the maintainer, I want the daily run to keep writing `retired` and `reopened`, so that nothing changes for the operator.
27. As the maintainer, I want a new image to stop on a database without the migration, so that it never runs with too many rights.
28. As the maintainer, I want that same stop when an earlier migration gave the rights back, so that a forgotten step is noticed.
29. As the maintainer, I want to apply the migration twice without harm, so that I don't have to remember whether I did.
30. As the maintainer, I want to set, change and switch off the login with one documented command each, so that I need no extra script.
31. As the maintainer, I want the setup scripts to refuse the name `cve_risk_owner` for another role, so that no password from `.env` ends up on it.
32. As the maintainer, I want dashboard, shared memory, digests and Telegram messages to stay the same, so that this change is small enough to check.
33. As a visitor of the repo, I want to read who may write what in one table, so that I understand the separation without reading SQL.
34. As a risk owner, I want the next daily run to assess a finding again when its software changed, so that I can decide on current facts instead of being refused for good.

## Implementation Decisions

"Why", "Terms", "Decisions", "What to build", "Tests", "Out of scope", "Acceptance" and both appendices are the maintainer's brief, word for word. The only additions are the pointers in bold brackets. Paths, names and numbers are given on purpose: they are part of the decision.

**Order of precedence:** the notes C1 to C8 and G1 to G11 in Further Notes, then the brief. **Read Further Notes before you start.** Where a note and the brief differ, the note comes from a comparison with the code at `1e73839` and a trial of Appendix A.

### Why

Since PROJ-8 a person records with `cve_triage.decide` who accepted the risk of an open finding. Three things are weak:

1. **The agent could do it too.** `decide` uses the agent's own login `cve_agent`, and that role may insert every kind of finding event. The agent job, or anything that gets hold of its password, could
   write a risk acceptance.
2. **`--by` is free text.** Nothing next to it says which login wrote the row.
3. **An acceptance does not say what protects the asset meanwhile,** and it stores only part of the facts it was based on.

After this job the database itself refuses a decision from the agent. The login is stored by the database. An acceptance names its compensating control and keeps the facts of that day.

### Terms

- **Pair, open, decision event, risk acceptance, approval, basis:** as in `docs/cve-triage/decisions.md` and `trust.md`.
- **Risk owner role:** the new Postgres role `cve_risk_owner`. A person uses it, never a job.
- **Login:** the database login that wrote a finding event, stored in the new column `recorded_by`. Not the same as the typed name (`actor`).
- **Old decision:** a decision event with an empty `recorded_by`. It was written before migration 008.

### Decisions

- **One role for all three decision reasons:** `risk_accepted`, `acceptance_revoked` and `analysis_approved`. One login, not one per person: the typed name stays, and the page says so as a limit.
- **The password is typed every time and is stored nowhere on the server:** not in `.env`, not in `compose.yaml`, not in a file, a log or an environment variable.
- **The control must be one the inventory lists for that asset.** If none fits, or the asset has none, the person writes why the risk is accepted without one. The explain tool shows that as a gap.
- **Only the explain tool shows the new details.** Dashboard, shared memory, digests and Telegram messages keep their output.
- **Old decisions are never changed or completed afterwards.** They are shown as recorded before this change.
- **The daily run keeps writing `retired` and `reopened`,** with the same code and the same login.

### What to build

#### 1. Migration `db/migrations/008_risk_owner.sql`

Same style as 005 to 007: header comment with purpose and the one apply command, idempotent, applied by hand as the owner with `-v agent_user=...`. It must run inside one transaction
(`ops/create-estate-db.sh`) and in PGlite, where the dashboard strips every statement of the form `SELECT format(...) \gexec` and runs the rest. So no `DO` block, no `\if` and no other psql command.

**Appendix A holds a version that was tried** on Postgres 16 after migrations 002 to 007, twice in a row, with an old decision in the table. Use it, apart from the header comment and formatting.

How it works, without a trigger:

- The agent role loses the table-wide INSERT on `cve.finding_events` and gets it on `run_id, cve_id, host_id, event, reason, detail` only. A decision needs `actor` and `rationale`
  (existing check `finding_events_kind_shape`), so the agent cannot write one.
- `cve_risk_owner` gets INSERT on `cve_id, host_id, event, reason, actor, rationale, valid_until` only. A state event needs `run_id`, so this role cannot retire or reopen a pair.
- New column `recorded_by`, default `session_user`. No role gets INSERT on it, nor on `id` or `created_at`. So nobody but the owner can set the login or the time by hand.
  The column is added first and gets its default in a second statement: with one statement every old row would carry the owner's name.
- `session_user`, not `current_user`: if the owner switches to the role with `SET ROLE`, the row still names the owner.
- New check `finding_events_acceptance_complete`: an acceptance with a login needs exactly one of `control` and `no_control_reason`, not empty, and a basis with the frozen facts. Old decisions are exempt.
- The role is created with `NOLOGIN` and without a password. A person switches it on (section 2).
- `cve.current_decisions` keeps its columns, so that 006 and 007 can still be applied again. Read `recorded_by` from `cve.finding_events` by id.

**Known trap:** applying 002, 005 or an earlier file again changes the grants of the agent back. 005 gives it the table-wide INSERT again. Say in the header and in the docs: after any earlier migration,
apply 008 again. Section 4 catches it if someone forgets. **[C2]**

#### 2. Switching the role on

No script, one documented command. `\password` asks twice and hashes on the client, so the password never appears in the command line, the shell history or the server log:

```bash
docker compose exec postgres sh -c 'psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "\password cve_risk_owner" -c "ALTER ROLE cve_risk_owner LOGIN"'
```

If the two entries differ, psql stops and the role stays switched off (tried). The same command changes the password later. To switch it off: `ALTER ROLE cve_risk_owner NOLOGIN`.
The role belongs to the whole server, the grants to one database: every estate database needs 008, but the password is set once.

#### 3. `decide` as the risk owner

New Compose service `cve-decide`, same image as `cve-triage` (both get `image: agent-ops-cve-triage:local`, as the document triage does with its two services), profile `decide`,
entrypoint `python -m cve_triage.decide`, default command `--help`. Same hardening as `cve-triage` (read-only, no capabilities, no new privileges, limits: 384 MB, 0.5 CPU).
Environment: `HOME`, `PGHOST`, `PGPORT`, `PGUSER: cve_risk_owner`, `PGDATABASE` and `CVE_INVENTORY` as in `cve-triage`, `LANGSMITH_TRACING: "false"`. **No password, no model key, no LangSmith key, no Telegram token.** **[G1]**

```bash
docker compose run --rm cve-decide accept --cve CVE-... --host fw-ot-01 --by "demo: plant manager" --until 2027-03-27 \
    --risk "TEXT" --option "TEXT" --control 1 [--note "TEXT"] [--synthetic] [--dry-run]
docker compose run --rm cve-decide revoke --cve CVE-... --host fw-ot-01 --by "NAME" --note "TEXT"
docker compose run --rm cve-decide approve --analysis 77 --by "NAME"
```

- All limits and dates are checked before the password is asked for.
- The password is read from the terminal without showing it (`getpass`). **No terminal, no decision:** without a terminal (`-T`, cron, a pipe) it refuses.
- It refuses if `PGPASSWORD` or `DATABASE_URL` is set, and names the new command. So the old way through the service `cve-triage` gives one clear line.
- One try. A wrong password gives `refusing: wrong password for cve_risk_owner`. A role that is not switched on yet gives one line that points to `docs/cve-triage/decisions.md`. Never a traceback, never the password. **[C1, G2, G4]**
- After connecting, a check like `require_least_privilege`: refuses the owner, a superuser, DDL rights, UPDATE / DELETE / TRUNCATE on any `cve` table, a missing append-only trigger, a role that may insert `run_id`
  or `recorded_by`, and a session where `session_user` and `current_user` differ. Share the code with the agent's check instead of copying it. **[C3]**
- Every refusal prints one `refusing: ...` line, writes nothing and exits 2. `--dry-run` needs the password too, because it reads the database.

**The control** (accept only): exactly one of

- `--control VALUE`: the number of the control in the asset's inventory list (1 = first), or its exact text. The full text is stored in `rationale.control`. No match: refuse and print the numbered list of that asset,
  or that the inventory lists none.
- `--no-control "WHY"`: 1 to 500 characters, stored in `rationale.no_control_reason`. Allowed for every asset.

Neither or both: refuse, and print the numbered list if the asset has controls. This one needs the inventory but not the database, so it also comes before the password. **[G5, G8]**

**The frozen facts** go into `rationale.basis`. The five keys of today keep name and meaning (`analysis_id`, `final_priority`, `cvss`, `kev`, `host_hash`). New, for accept and revoke:

| Key | Content |
|---|---|
| `software` | the CPE names of this asset that the latest analysis matched (`evidence.cpes`), with their version |
| `rule` | `{"version", "priority", "reason"}`: the rule run again at the moment of the decision, with today's CVSS, KEV and inventory |
| `guard_result`, `model`, `prompt_version` | from the latest analysis |

- New constant `RULES_VERSION = "rules-v1"` in `priority.py`, next to the rules, with a comment: raise it when the rule floor or the guard changes. Nothing else in that file changes.
- `accept` refuses if a CPE in `software` is no longer in the asset's inventory entry: the software changed after the last analysis, so run the triage first. `revoke` does not refuse for this. **[C8, G5, G6]**
- `revoke` also works on an old acceptance.
- `approve` keeps its rationale. Only the login is new, and it comes from the database.

#### 4. The agent's start check

`require_least_privilege` also refuses when the connected role may INSERT the column `actor` of `cve.finding_events`. The message says: apply `db/migrations/008_risk_owner.sql`.
So a new image on a database without 008 stops loudly instead of running with too many rights. The other jobs that use the check get the same behaviour. **[G3]**

#### 5. The explain tool

Still read-only, still with the agent's login. For the latest risk decision:

- **Section "Decision", new lines** after "Risk accepted":
  - `Compensating control: TEXT`, or `Compensating control: none (gap): WHY`, or for an old decision `Compensating control: not recorded (decision from before migration 008)`.
  - After "Accepted by" or "Revoked by": `Login: cve_risk_owner`, or `Login: not recorded (decision from before migration 008)`.
- **New section "Facts at the decision"** right after "Decision": CVSS, KEV, software, rule (`rules-v1: P2, REASON`), final priority, guard result, model, prompt version, analysis. A key that an old decision does not have is shown as
  `not recorded`. For `model = 'rule-only'` the prompt version line reads `not used (rule only)`, because the analysis row names a prompt version even when no model was asked.
- **Answer sentence:** as today. For a valid acceptance without a control: `Open: risk accepted by X until D (valid, without a compensating control)`.
- **Two new validity checks,** after the six of today and only if the fact was recorded:
  - `Control`: fails if the stored control is no longer in the asset's list. Meaning in the answer: `compensating control removed`.
  - `Software`: fails if a stored CPE name is no longer in the asset's inventory entry. Meaning: `software changed`. Today a version change that leaves the asset affected goes unnoticed, because the host hash does not contain the software. **[C7, G6]**
- **History:** a decision line ends with ` (login cve_risk_owner)`. Old ones have no addition.
- JSON has the same content. Every fact has a source, here `cve.finding_events#<id>`. Typed text (control reason included) is printed inert, as today. **[G9]**

#### 6. Small places that must follow

- `ops/create-docs-db.sh`, `ops/create-hive-db.sh`, `ops/create-news-db.sh`: refuse the role name `cve_risk_owner` for one of their roles, as for the other roles of the stack. `ops/create-estate-db.sh`: refuse it as `CVE_AGENT_USER`,
  and correct its comment about the last migration. **[G10]**
- `dashboard/seed/demo.jsonl` and `dashboard/tests/cases.ts`: decision rows get `"recorded_by": null`, because they stand for decisions from before this change. The seed is also used by the tests of `hive/`. No other change in `dashboard/` or `hive/`.
- Existing Postgres tests that insert decisions as `cve_agent` insert them as `cve_risk_owner` (about 22 fail with 008 today, in `test_decisions_pg.py`, `test_trust_pg.py` and one in `test_reconcile.py`, which sets `created_at` and needs the
  owner for that). Keep what each test proves. Use `SET SESSION AUTHORIZATION`, because `SET ROLE` does not change `session_user`. **[C6]**

#### 7. Docs

- `docs/cve-triage/decisions.md`: who may write what (table: agent, risk owner, owner), switching the role on and off, the new commands, control and frozen facts, the two new checks, old decisions, apply 008.
  Rewrite "Limits": the login is stored now, but one login can be shared, so the typed name is still only a claim. **The database owner can still write or switch off anything; making that visible is a later job.**
  Facts such as CVSS and KEV come from tables the agent fills.
- `docs/cve-triage/trust.md`: the approve command. `docs/cve-triage/current-state.md` and `scheduling.md`: the apply command of 008 next to 007. **[C4, C5]**
- `README.md`: row for 008 in the migrations table, 008 in the apply loop and its comments, one line in the part about guardrails. `GLOSSARY.md`: "risk owner role", "login (of a decision)", "compensating control", and the changed entries for decision event and
  risk acceptance. `CODING_STANDARDS.md` rule 4: `cve_risk_owner` decides, `cve_agent` never does.
- `.env.example`: a comment only, that the risk owner's password does not belong there.

### Acceptance

In the pull request:

1. The database refuses all three decision reasons from the agent role, shown by tests.
2. A daily run still writes `retired` and `reopened`.
3. An acceptance through the new command shows login, control and frozen facts in the explain tool, on `fw-ot-01` of the plant estate with a made-up CVE.
4. No password in `compose.yaml`, `.env.example`, logs, output or test files, apart from throwaway values for test databases.

After the merge, by the maintainer: 008 on both estate databases before the new image starts, the password set, one made-up acceptance on `fw-ot-01` in the plant database, the next daily run `result=ok`. **[C5]**

## Testing Decisions

A good test here checks what a person or the database gives back: the exit code, the printed line, the stored row, the refusal by Postgres. It doesn't check private helpers. Expected values are exact (`CODING_STANDARDS.md` no. 10), nothing uses the network (no. 9), and the failing test comes first (no. 8).

**The seams that exist are enough:**

1. **The commands `decide` and `explain`,** called with an in-memory store and the fixture inventory. The password prompt and the connection are passed in or replaced here, so a test can show that the prompt was not reached.
2. **Postgres,** with the real migrations and the real roles.
3. **The setup scripts in `ops/`,** with a fake `docker`.

Prior art: `test_decide.py`, `test_explain.py` and `test_guard_policy.py` for the first, `test_decisions_pg.py` and `test_trust_pg.py` for the second, `ops/tests/` for the third. The tests of the document triage show how to create a database for one test and drop it again.

The tests, from the brief, word for word: **[C6, G11]**

Offline (`MemoryStore`):

- control: number, exact text, wrong number, wrong text, both options, neither, an asset without controls (`plc-pack-01`), limits of the reason;
- the stored rationale of one acceptance on `fw-ot-01`, compared as a whole;
- refusals before the password prompt: limits, dates, control, `PGPASSWORD` set, `DATABASE_URL` set, no terminal. The prompt must not be reached;
- wrong password and role not switched on: one line, exit 2, no password in stdout or stderr;
- software no longer in the inventory: accept refuses, revoke works;
- explain: a new acceptance with a control, one without, an old one, a revocation, a rule-only analysis, each new check passing and failing, both checks missing for an old decision, Markdown characters in the reason stay inert, every fact has a source;
- an old valid acceptance still gives the same answer sentence as today.

Postgres:

- as `cve_agent`: `risk_accepted`, `acceptance_revoked` and `analysis_approved` are each refused by the database, with and without `actor`; `SET ROLE cve_risk_owner` is refused; `retired` and `reopened` are written and carry `cve_agent` as login;
- as `cve_risk_owner`: all three reasons are written and carry that login; `retired` and `reopened` are refused; setting `recorded_by`, `created_at` or `id` by hand is refused; UPDATE, DELETE and TRUNCATE are refused; no read of `cve.notifications`;
- the check on complete acceptances: every refused form of Appendix B, and both accepted ones;
- 008 applied twice, and after a decision from before 008: that row keeps an empty `recorded_by`;
- 005 applied again after 008: the agent's start check refuses; after 008 once more it passes;
- the agent's start check refuses on a database with 002 to 007 only;
- a whole triage run and a reconcile as `cve_agent` after 008 write their events as before;
- a real login with a password: `decide accept` through a pseudo-terminal, then explain shows login, control and frozen facts.

The eval regression test, both estates and all `dashboard/` and `hive/` tests stay green, with 0 skipped where CI requires it.

## Out of Scope

- The decision ledger with hashes and signed checkpoints, evidence packs, a login per person, single sign-on.
- Dashboard, shared memory, MCP server, digests, Telegram: no new output.
- No change to rules, guard, prompts, recall or evals, apart from the constant `RULES_VERSION`.
- No new dependency. No change to `.github/`, `.factory/` or `ci/`: the workflows apply `db/migrations/*.sql` already, and 008 creates its role itself.
- The factory applies nothing to a live database.

## Further Notes

The brief was compared with the code at `1e73839`. Appendix A was applied to Postgres 16 and 18 after migrations 002 to 007. Both gave the same results: every row of Appendix B came out as listed, the agent was refused all three decision reasons, `retired` still worked, and the two-entry `\password` command behaved as described. The stack and the CI run Postgres 17, so CI is the first run on that version.

### Where the brief and the code disagree

**C1. A role that was never switched on can't be told from a wrong password.** Postgres checks the password first. For a role without a password it answers "password authentication failed", the same as for a wrong one. Only a role that has a password and was switched off later, with the right password typed, gives "is not permitted to log in".
→ Print `refusing: wrong password for cve_risk_owner, or the role is not switched on yet (docs/cve-triage/decisions.md)` for the first answer, and the line that points to the docs for the second.

**C2. Applying 008 again repairs the rights, but not everything that 005 or 002 changes.** 005 also brings back its old `cve.findings_as_of`, which counts decisions as state events. Tried: a retired pair with a later decision was `open` after 005 and 008, and `retired` again only after 006. The agent's start check doesn't see this. 006 in turn stops on a database with stored approvals. And 002 alone takes away the agent's read access to `cve.finding_events`, which 008 doesn't give back.
→ Header and docs say: don't apply 002 to 006 again on a database that holds decisions. If it happened, apply the following migrations in order, and where 006 stops, run only its `cve.findings_as_of` statement, then 007 and 008. To change the agent's password, use `\password` for that role instead of 002. No change to 002 to 007.

**C3. The shared rights check ends with exit code 1.** It raises `SystemExit` with "refusing to start: …", but `decide` must print `refusing: …` and exit 2.
→ The shared part returns the list of problems. Each caller writes its own message, and the one for `decide` doesn't tell a person to connect as the agent.

**C4. `current-state.md` has no command for 007,** only the one for 005. `scheduling.md` has 004 to 007.
→ Put 008 after 005 in `current-state.md`, with one sentence that 006 and 007 come first. Its sentence that the agent role may only SELECT and INSERT changes too: INSERT on six columns.

**C5. The new image name changes when new code starts.** Today a scheduled run after `git pull` still uses the old image until somebody builds. With `agent-ops-cve-triage:local` there is no image of that name yet, so Compose should build one at the next run, and that run stops if 008 is missing. This follows from how Compose works and was not tried.
→ The docs give the order: schedule off, `git pull`, 008 on every estate database, `docker compose build cve-triage`, set the password, schedule on. The old code runs on a database with 008, except for its `decide`. `ops/schedule.sh off` also stops the document approver and the MCP server of the shared memory, and `on` starts neither. So the docs end with `ops/doc-approver.sh up` and `ops/hive-mcp.sh up`.

**C6. More tests change than section 6 lists.** The number of 22 Postgres tests is right. Offline, these change as well: every test that calls `decide accept` without a control; the fake connection in `test_guard_policy.py`, which would answer the new question about `actor` with "yes"; and `ops/tests/test_create_estate_db.sh`, which expects exactly 002 to 007.
→ Change them in the same pull request and keep what each one proves.

**C7. The check `Control` can't fail alone.** The compensating controls are part of the host hash, so a removed control also fails `Host facts`. If the asset is gone, `Host facts`, `Control` and `Software` all fail.
→ Leave the hash as it is and show every failed check. The answer then reads `Open: acceptance no longer valid (host facts changed, compensating control removed)`.

**C8. "Run the triage first" doesn't help when the software changed.** The fingerprint contains CVSS, KEV and the host hash, but not the software. Tried on the fixture estate: after a change from one affected version to another, neither a quiet day nor a run that read the same CVE again wrote a new analysis. The latest analysis keeps the old CPE name, so `accept` would refuse this pair until its CVSS, KEV or host facts change.
→ The daily run assesses an open pair again when a CPE name in the latest analysis is no longer in the asset's inventory entry. This is the same condition as in `accept` and in the check `Software`. It works like the existing re-assessment for changed host facts: same cap, same routes, at most one model call per pair. Fingerprint, rules, guard and prompts stay as they are, and a pair whose software is unchanged is not assessed again. Tests: the changed pair gets one new analysis with the new name, the day after gets none, and `accept` then works. `docs/cve-triage/current-state.md` describes it. Reconcile counts these pairs under a key of their own, `software_changed`, in the JSON summary and in the dry run (action `reassess`, reason `software_changed`). They never count as `host_changed`; a pair where both changed counts only as `host_changed`. The digest line stays as it is and does not show the new count. The re-assessment also happens when the CVE is in today's NVD window. An analysis without stored CPE names is not re-assessed for this reason, so the deployment causes no wave. Tests cover each of these cases.

### What the brief leaves open

**G1. The service `cve-decide` needs more than its environment.** Without the inventory mount it would read the copy inside the image, which can be older.
→ Same read-only inventory mount, network, `depends_on` and log limits as `cve-triage`.

**G2. The role exists on a database without 008,** because roles belong to the whole server. The rights check then fails with "permission denied for schema cve".
→ One line: apply `db/migrations/008_risk_owner.sql` to this database, with its name. Exit 2.

**G3. The agent's new start check must not fail on an old database itself.** Asking Postgres for a right on a column that doesn't exist is an error, for example before 006.
→ Look the column up first. If `actor` or `recorded_by` is missing, the answer is the same: apply 008.

**G4. Other ways the login can fail.** An empty password, Ctrl-C or Ctrl-D at the prompt, a database that doesn't answer, too many connections. psycopg gives no error code for a failed connection, only the text of the server.
→ Recognise the two texts of C1. Everything else gives one general `refusing: …` line without a traceback. An empty password is refused without connecting.

**G5. An asset that is no longer in the inventory.** For `accept` the control is checked before the password, so this case now comes first.
→ `accept` refuses with `host X is not in the inventory` before the prompt. The test for a retired pair uses an asset that is still in the inventory. `revoke` still works and stores `rule` as null, because there are no host facts to run it on.

**G6. Analyses without `evidence.cpes`.** Today's code always writes the key, but the table doesn't require it.
→ Store `software` as null, show `not recorded` and leave out the check `Software`.

**G7. The database checks less than the program.** It wants the keys of the basis but accepts null in them, it takes a control that is only a tab, and it checks nothing on a revocation.
→ Leave Appendix A as it is. The program makes sure of the rest, and the docs don't claim more for the database than it does.

**G8. Reading `--control`.** Only digits mean a number, everything else is compared as exact text, upper and lower case included. `0` and numbers past the end of the list are no match.

**G9. Names and sources in the output.** The JSON key of the new section is `facts_at_decision`, in the same form as `current_state`. A decision in `history` gets the key `login`. The facts of that section have the decision as their source; the checks `Control` and `Software` have the inventory entry, like `Host facts`. Everything from the stored rationale is printed inert, also the CPE names, because they contain `*` and `_`.

**G10. More places that must know the new role or migration.**
→ `ops/dashboard.sh grant` refuses `cve_risk_owner` as `DASHBOARD_DB_USER`; otherwise it would put a password from `.env` on the role and switch it on. `ops/create-estate-db.sh` still says "nothing to do" for a database that stops at 007; its message should say that later migrations are applied by hand. The start check's error text names "003-007", and README and test comments name "002 to 007". The examples in `decisions.md` and `trust.md` use `-T`, which `decide` now refuses.

**G11. Tests with a real login change the whole server.** The password and the LOGIN right of the role are not limited to one database, and the rows have to be committed.
→ These tests, and those that apply 005 or stop at 007, create their own database and drop it. Afterwards the role is back to `NOLOGIN` without a password. The in-memory store records the login too: `cve_agent` for state events, `cve_risk_owner` for decisions, and none for an old decision that a test puts in.

### Appendix A: the migration that was tried

```sql
SELECT format('CREATE ROLE %I NOLOGIN', 'cve_risk_owner')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cve_risk_owner') \gexec
SELECT format('ALTER ROLE %I NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT CONNECTION LIMIT 3', 'cve_risk_owner') \gexec

ALTER TABLE cve.finding_events ADD COLUMN IF NOT EXISTS recorded_by text;
ALTER TABLE cve.finding_events ALTER COLUMN recorded_by SET DEFAULT session_user;

ALTER TABLE cve.finding_events DROP CONSTRAINT IF EXISTS finding_events_acceptance_complete;
ALTER TABLE cve.finding_events ADD CONSTRAINT finding_events_acceptance_complete CHECK (
    recorded_by IS NULL OR reason <> 'risk_accepted' OR (
        (coalesce(btrim(rationale->>'control'), '') <> '')
          <> (coalesce(btrim(rationale->>'no_control_reason'), '') <> '')
        AND coalesce(rationale->'basis' ?& ARRAY['cvss', 'kev', 'software', 'rule', 'prompt_version'], false)
    )
);

SELECT format('REVOKE INSERT ON cve.finding_events FROM %I', :'agent_user') \gexec
SELECT format('GRANT INSERT (run_id, cve_id, host_id, event, reason, detail) ON cve.finding_events TO %I', :'agent_user') \gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), 'cve_risk_owner') \gexec
SELECT format('REVOKE ALL ON ALL TABLES IN SCHEMA cve FROM %I', 'cve_risk_owner') \gexec
SELECT format('GRANT USAGE ON SCHEMA cve TO %I', 'cve_risk_owner') \gexec
SELECT format('GRANT SELECT ON cve.analyses, cve.cves, cve.finding_events, cve.current_findings, cve.current_decisions, cve.analysis_tiers TO %I', 'cve_risk_owner') \gexec
SELECT format('GRANT EXECUTE ON FUNCTION cve.findings_as_of(timestamptz) TO %I', 'cve_risk_owner') \gexec
SELECT format('GRANT INSERT (cve_id, host_id, event, reason, actor, rationale, valid_until) ON cve.finding_events TO %I', 'cve_risk_owner') \gexec
SELECT format('GRANT USAGE ON SEQUENCE cve.finding_events_id_seq TO %I', 'cve_risk_owner') \gexec
```

### Appendix B: forms of an acceptance

`B` stands for `"basis": {"cvss": 7.2, "kev": false, "software": [], "rule": {}, "prompt_version": null}`.

| Rationale | Result |
|---|---|
| `{}` | refused |
| `{B}` | refused |
| `{"control": null, "no_control_reason": null, B}` | refused |
| `{"control": "x", "no_control_reason": "y", B}` | refused |
| `{"control": " ", B}` | refused |
| `{"control": "x"}` | refused |
| `{"control": "x", B}` | stored |
| `{"no_control_reason": "y", B}` | stored |
