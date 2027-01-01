# PROJ-31: Evidence pack for one finding, with seven tests in code (Q-2.7-03)
Source: issue #116 (written with /grill-with-docs + /to-spec)

## Problem Statement

An auditor asks about one open flaw on one asset: why is it open, who decided that, does the decision still hold, and was the record changed since? Today the answer needs three commands and somebody who knows which requirement it belongs to. Nobody gets one document that also says what is missing.

## Solution

One command on the host writes an **evidence pack** for one finding, as JSON and as Markdown: the facts with their sources, the result of seven fixed tests, the requirements they relate to, and everything that is missing. It is code only and read-only. The same input gives the same bytes. It never says that a requirement is met.

## User Stories

**The answer**

1. As an auditor, I want one document per finding, so that I don't have to combine three commands.
2. As an auditor, I want the answer in one sentence first, so that I know at once why the flaw is open.
3. As an auditor, I want the name, login, end date, options, risk and control of the decision, so that I can see who decided what.
4. As an auditor, I want the facts at the decision beside the validity checks, so that I can see what changed since.
5. As an auditor, I want the history of the finding, so that I can follow it from the first analysis.
6. As an auditor, I want to read first that a finding is not open any more, so that I don't look for a running acceptance.

**The seven tests**

7. As an auditor, I want each test to say passed, failed, missing or not applicable, so that absent evidence is not taken for good evidence.
8. As an auditor, I want `failed` to win over `missing` and `missing` over `passed`, so that a fault can't be hidden.
9. As an auditor, I want each result with its reasons, so that I can follow it.
10. As an auditor, I want an expired acceptance to fail, so that an old decision does not count.
11. As an auditor, I want an acceptance without a control shown as missing, with the reason given, so that I see the gap.
12. As an auditor, I want every fact that changed since the decision named, so that I know why it does not hold.
13. As an auditor, I want facts that an old decision never stored shown as missing, so that nobody reads them as checked.
14. As an auditor, I want a changed ledger or an invalid signature to fail, so that a manipulated record is visible.
15. As an auditor, I want to see when the newest records have no signed ledger checkpoint yet, so that I know what is not covered.
16. As an auditor, I want a fault in another finding kept apart from a fault in this one, so that I can judge both.
17. As an auditor, I want a decision by another login to fail, so that only the risk owner role can accept a risk.
18. As an auditor, I want a decision that is only left in the ledger to fail, so that a removed decision is noticed.
19. As an auditor, I want every right named that the agent must not have, so that the separation of duties can be checked.
20. As an auditor, I want all missing and failed reasons again in one list, so that I can ask about them.
21. As an auditor, I want numbers per result and no percentage, so that nobody reads a score into it.

**The evidence**

22. As an auditor, I want each reason to point to numbered evidence, so that I can go back to the source.
23. As an auditor, I want a time and SHA-256 per piece of evidence, so that I can compare it later.
24. As an auditor, I want "nothing found" to name the place that was searched, so that a gap can be checked too.
25. As an auditor, I want the requirements with edition, relation, gap and basis, so that I know how far each one goes.
26. As an auditor, I want version and hash of the control register in the pack, so that I know which rules were used.
27. As an auditor, I want the limits in the pack itself, so that it is not trusted for more than it shows.
28. As an auditor, I want the Markdown to name the hash of its JSON, so that I can see that both belong together.

**Writing a pack**

29. As an operator, I want one command on the host, so that I don't have to handle checkpoints and containers myself.
30. As an operator, I want the same input to give the same bytes, so that I can prove that nothing changed.
31. As an operator, I want to choose the time of the date checks, so that I can repeat an earlier pack.
32. As an operator, I want a pack even if the key is not set up or a test fails, so that a gap does not stop the answer.
33. As an operator, I want an existing file never overwritten, so that an earlier pack survives.
34. As an operator, I want both files or none, so that no half pack is passed on.
35. As an operator, I want an unknown pair kept apart from a read error, so that a Docker fault does not look like a wrong id.
36. As an operator, I want the files private and outside git, so that names and texts of decisions are not published.
37. As an operator, I want the output to name only the place of the files, so that no decision text gets into a log.
38. As an operator, I want to see what the host knows about the signed ledger checkpoints without writing anything, so that I can look safely.

**Safety and upkeep**

39. As a maintainer, I want the signing key kept away from every container, so that the evidence pack opens no new way to it.
40. As a maintainer, I want free text of a decision printed inert, so that it can't add a heading, a link or false evidence.
41. As a maintainer, I want rejected model text left out, so that the rule of the guard holds here too.
42. As a maintainer, I want every other command to refuse too many rights as before, so that the split loosens nothing.
43. As a maintainer, I want existing definitions reused, so that explain tool, digest and evidence pack can't disagree.
44. As a maintainer, I want the register text to say what the tests do, so that an auditor can rely on it.
45. As a reader of the public repo, I want a sample pack that a test keeps current, so that I can see the result without a server.

## Implementation Decisions

**Order of precedence:** the maintainer's answers, then the rules C4 to C13 and G1 to G18, then the brief. All three are in Further Notes. **Read Further Notes before you start:** commands, exact words, file names and the table of the seven tests are there and are part of the decision.

- **A new evidence module** has two commands. `pack` reads the database once and prints JSON. `render` turns that JSON into Markdown and never touches the database.
- **Three steps inside `pack`:** collect the facts, turn them into the seven results, build the pack. The middle step is one function without a database, clock or environment.
- **One connection and one snapshot:** a single `REPEATABLE READ`, read-only transaction as the agent. The store can be given an open connection. A part that can't be read must not end the transaction for the others. [C5]
- **The rights check is split:** one part returns the problems, the old one still exits. Reading the ledger is separated from the rights check in the same way. All other commands behave as before. [C5]
- **No second definition:** acceptance status, words for a failed check, ledger check, rights and "software gone" come from the existing functions.
- **The control register is data.** It changes only in the texts given in the answers and gets version 2. The tests in code do what these texts say.
- **The host checks signatures.** The daily ledger check gets a read-only option that lists the valid ledger checkpoints of one database. The container gets only numbers, hashes and the result. [C11, G10]
- **A new host script** joins the steps, writes the two files and has its own exit codes. [G11 to G14]
- **Everything read is untrusted** in `render`: each value of the JSON is escaped. [C7, C8]
- No migration, role, table, dependency, model call, network call, job or timer.

## Testing Decisions

**What a good test does here:** it uses or attacks the system from outside and checks exact results, reasons, bytes, exit codes and files. It does not look at how the code is split.

**Where to test, highest place first** (agreed with the maintainer):

1. `pack` and `render` as commands, as `cve_agent` on a real Postgres database that the test created.
2. The one function that turns collected facts into the seven results, offline. This is the only new place.
3. Both shell scripts as a whole, with stand-ins for Docker and a real `ssh-keygen` with a throwaway key.

**Prior art:** the Postgres ledger tests have the attacks by the owner and the throwaway databases. The frozen decision cases have the played stories. The shell test of the ledger check has the stand-in for Docker and the throwaway keys. The register test has the forbidden words.

The full list of tests is in the brief under "Tests". The answers and rules change it as follows:

- T-15-02 for the 28 cases is derived from `expected` plus the last `accept` step. [C4]
- T-15-03 for k28 is `missing`. The case file does not change. [C2]
- Accept case 2: triggers off, acceptance removed, triggers on again, T-07-02 `passed`. A second test leaves them off: T-07-02 and T-03-01 `failed`, and the pack is still written. [C3]
- The register test expects version 2. [C1, C3]
- Valid ledger checkpoints and a finding without records: T-03-01 `passed`. No ledger checkpoint at all: `missing`. [G1]
- For every test, `failed` wins over `missing` and `missing` over `passed`.
- Postgres tests keep the usual skip without a test database. "0 skipped" counts in the CI job `test-postgres`. [C13]

## Out of Scope

- Any change to the control register beyond the texts in the answers. If a rule can't be built as written, stop and ask.
- PDF, signature of the evidence pack, dashboard view, weekly job, MCP tool, evidence packs for a whole estate.
- EU AI Act, further controls, document triage.
- Checking that a compensating control works, or that a patch was installed.
- Any change to the frozen cases, to `acceptance_status` or to the output of the explain tool.
- `.github/`, `.factory/`, `ci/`. The factory applies nothing to a live server.

## Further Notes

The brief and the answers are word for word. Only their headings are set two levels lower, so that they fit into this issue.

### Rules from the comparison with the code

Checked against `debda2b`; the brief was written against `92bd2f2` plus the control register, which is merged since (#114). "Tried" means it was run offline. Nothing was tried on Postgres or with Docker.

**Where the brief and the code differ**

- **C1, C2, C3.** See the answers below. They replace the first proposals.
- **C4. The case file alone can't give the result of T-15-02.** k03, k05, k16 and k28 are valid or invalidated but have no control (tried). **Rule:** derive it from `expected` plus the last `accept` step: these four are `missing`. k09 is expired and has no control: `failed`.
- **C5. Splitting `require_least_privilege` is not enough.** `ledger.read` and `open_agent_store` refuse too, and `ledger.snapshot` opens its own connection. **Rule:** also separate reading the ledger from the rights check, and read everything on one connection. Missing agent credentials stay exit 2.
- **C6. Something missing has no evidence to point to.** **Rule:** the evidence list also names the place that was searched, for example `cve.current_decisions`, with "nothing found" and no hash. So every reason points to at least one entry.
- **C7. `explain.plain` does not stop links.** GitHub turns `https://…` and `www.…` into links (tried). **Rule:** the evidence pack also writes `https\://` (any `://`) and `www\.`, which works (tried). `explain.plain` stays as it is. A mail address still becomes a link on GitHub; the docs name that as a limit.
- **C8. The JSON of explain drops the mark for free text,** so `render` can't know it. **Rule:** `render` escapes every value that comes from the JSON.
- **C9. Source names of explain contain the path of the inventory file.** **Rule:** the evidence pack always writes `inventory#HOST`. No path of a computer gets into a pack or the sample.
- **C10. `cve.current_findings` reads the clock of the database.** That matters only for rows dated in the future, which the jobs don't write. **Rule:** keep the view and name this in the docs.
- **C11. `ledger-check.sh` prints faults on stdout.** **Rule:** with `--list` they go to stderr. stdout has only the lines for `--checkpoints -`.
- **C12. The acceptance step meets "never overwrites".** The same finding and `--at` give the same file name. **Rule:** the second run uses another `--out` folder, then `cmp`. In between: no triage run, no decision, no new ledger checkpoint and no change of the inventory file.
- **C13. "No skip" and the Postgres tests.** They skip without `TEST_DATABASE_URL`. **Rule:** that pattern stays. "0 skipped" counts in the CI job `test-postgres`.

**What the brief leaves open**

- **G1. No signed ledger checkpoint yet:** T-03-01 is `missing`. See also the answers.
- **G2. Ledger not readable:** T-03-01 is `missing` too. T-07-01 can't rule out a removed decision, so it is `missing`, unless a wrong login already makes it `failed`.
- **G3. A decision moved to another finding** counts as gone for this one: T-07-01 is `failed`.
- **G4. A database without migration 008:** the decision queries fail there. Exit 2, one line that names the migration.
- **G5. "No CVE row" can't happen in the database:** such a pair is unknown, exit 1. Test this result offline only.
- **G6. Last successful run:** the store gives only its time. A small new read also gives the id; if times are equal, the highest id wins. Exactly 48 hours still passes. A run later than `--at` passes, and the reason says so.
- **G7. First line of the results:** in the order passed, failed, missing, not applicable. Zeros are left out.
- **G8. What the SHA-256 covers:** the stored text of a ledger record, the whole inventory file, and otherwise JSON with sorted keys of the fields read, times in UTC. The docs list the fields.
- **G9. Python's own errors end with 1,** like an unknown pair. `pack` catches them: one line on stderr, exit 2. `render` does the same for wrong input. The line for an unknown pair goes to stderr too.
- **G10. Exit codes of `--list`:** 0 signatures valid, 1 broken (the good lines are still printed), 2 could not be checked, 3 key not set up. `evidence-pack.sh` is silent only about 3.
- **G11. Exit codes of `evidence-pack.sh`:** 0 written. 1 only if the container printed the exact line for an unknown pair, because Docker's own failures end with 1 too. Otherwise 2.
- **G12. Which database:** resolve it as Compose does (`CVE_DB` of the shell, then of `.env`, then `POSTGRES_DB`, then `agent_ops`), and give that one name to `--list` and to the container.
- **G13. Time in the file name:** `20270101T120000Z`, as in the backups, taken from the finished pack and checked against an exact pattern.
- **G14. The `--out` folder:** a new one gets mode 700, an existing one keeps its rights. The docs warn against a folder inside the repo.
- **G15. The played cases can't feed a whole pack.** Their runs have no status, so `last_ok_window_end` fails (tried). They test the results directly. The sample pack gets its own complete case, built offline.
- **G16. CI starts only `test_run_job.sh`,** and `.github/` is out of scope. The new shell test is started from there.
- **G17. Places the brief does not list:** the list of scripts in `install-timers.sh`, the row `ops/` in `README.md`, and `docs/stack.md`.
- **G18. "Pack" is a term of the document intake template already.** In docs and glossary always write "evidence pack", and tell the two apart there.

### Q-2.7-03 evidence pack: answers to C1-C13 and G1-G18

Agreed as proposed: C4 to C13, G1 to G18, and the three test places. Changed: C1, C2, C3. These answers win over the brief and over the first proposals.

#### C1 and C3: the behaviour as proposed, and the register text follows it

The rules are agreed: T-15-03 follows `acceptance_status` and the frozen cases, T-07-02 names every problem. But a register that says something else than the test is wrong for an auditor. So this job changes the register, **with exactly the texts below**, checked by the maintainer on 2027-01-01. `version` becomes 2, `reviewed_on` stays 2027-01-01, and `test_controls.py` expects version 2. No other line of the register changes. The brief's rule "changes no line of it" holds for everything else.

```yaml
# T-15-02, new key
not_applicable: The finding is not open any more.

# T-15-03
passed: KEV, CVSS and priority are not worse than at the decision, the asset facts, control and software are unchanged, and the finding was not reopened since.
failed: At least one got worse, changed or is gone, the finding was reopened, or a fact that the decision should have stored is not there. The pack names each.
missing: There is no acceptance to check, or it is from before software was stored (migration 008) and nothing else failed.
not_applicable: The finding is not open any more.

# T-03-01
missing: The ledger could not be read, the signatures were not checked, or no signed checkpoint covers the newest record of this finding yet.

# T-03-02, new key
not_applicable: There was never a risk decision for this finding, neither in the events nor in the ledger.

# T-07-01
missing: There is no decision, its login was never stored (before migration 008), or the ledger could not be read.

# T-07-02
passed: At the time of the pack, the agent's login can't write a decision, can't change or delete stored events, and has none of the other rights that the start check forbids. The triggers that keep the events unchanged are on.
failed: It has one of these rights, or one of these triggers is off. The pack names each.
```

- `evidence.md` says in one sentence why even a better change of the asset facts turns T-15-03 red: the decision was made for other facts, so a person looks again.
- The reason says "host facts changed", never "worse".

#### C2: an old decision is missing evidence, not passed

`missing` instead of `passed` for T-15-03, if the acceptance is from before migration 008 (no stored software and no login) and no other check fails. The reason names the facts that were never stored. If another check fails, `failed` wins.

The frozen case k28 does not change: its **status** stays `valid`, `acceptance_status` stays as it is. Only the result of the test is `missing`, because missing never counts as passed.

#### Four additions

- **Order of results, for every test:** `failed` wins over `missing`, `missing` wins over `passed`.
- **C3, accept case 2:** the owner switches the triggers off, removes the acceptance and switches them on again. Then T-07-02 is `passed`. A second test leaves them off: T-07-02 and T-03-01 are both `failed`, and the pack is still written.
- **C12:** between the two runs there is also no change of the inventory file.
- **G1:** without any signed checkpoint T-03-01 is `missing`. With valid checkpoints and a finding that has no records, it is `passed` if the whole ledger is intact.

### Brief: Evidence pack for one finding, with seven tests in code (Q-2.7-03, step 2)

Written on 2027-01-01 against main `92bd2f2` plus the pull request "control register" (**merge that one first**). Input for `/to-spec` (public issue on agent-ops-lab, then `/spec-to-factory` as PROJ-31).
The decisions below are made by the maintainer. Skip the grill. **Nothing in this file may name a real employer, person or private host.**

#### Why

An auditor asks about one open flaw on one asset: why is it open, who decided that, does the decision still hold, and was the record changed since? Today the answer needs three commands (`explain`, `ledger verify`, `ops/ledger-check.sh`) and somebody who knows which requirement it belongs to.

After this job, one command writes an **evidence pack** for one finding: the facts with their sources, the result of seven fixed tests, the requirements they relate to, and everything that is missing.

#### Decisions

- **The register is fixed.** `agents/cve_triage/src/cve_triage/controls.yaml` was checked line by line by a person. The job reads it and changes no line of it. Its rules for passed, failed and missing are the specification of the tests.
- **Code only, no model call.** No network either.
- **Four results:** `passed`, `failed`, `missing`, `not applicable`. Missing never counts as passed. No percentage, no score, no word such as "compliant". An open finding without a decision is `missing`, not `failed`.
- **Reuse, don't repeat.** The status of an acceptance comes from `explain.acceptance_status`, the ledger check from `ledger.check`, the rights from the functions in `db.py`. No second definition of any of them.
- **Same input, same bytes.** Input = one snapshot of the database, the inventory file, the register, the signed ledger checkpoints and the time `--at`. Nothing else, above all not the clock, may reach the output.
- **Read-only.** One `REPEATABLE READ`, read-only transaction as `cve_agent`. No migration, no new role, no new table.
- **Started by hand.** No job, no timer, no Telegram, no dashboard.

#### What to build

##### 1. `python -m cve_triage.evidence pack CVE HOST [--at TIME] [--checkpoints -]`

Prints the pack as JSON (sorted keys, UTF-8, one line feed at the end).

- `--at` is an ISO time with a time zone, default now, rounded down to the second, written in UTC. It moves only the date checks (end date, age of the last run), as `--today` does in `explain`. Facts are always those of the snapshot; the docs say so.
- `--checkpoints -` reads what the host found out about the signed ledger checkpoints, on stdin: first line `signatures valid` or `signatures broken`, then `NUMBER HASH` lines as in `ledger checkpoint`. Without the option the signatures count as not checked. Input in another format: exit 2, without repeating it.
- Exit 0: pack written, **whatever the results are**. Exit 1: unknown pair, one line. Exit 2: could not read, one line.

##### 2. `python -m cve_triage.evidence render`

Reads that JSON on stdin and prints Markdown. No database. So both files always say the same.

##### 3. `ops/evidence-pack.sh CVE HOST [--at TIME] [--out FOLDER]`

On the host, for the database of `CVE_DB`, as `cve-triage` uses it:

1. Gets the signed ledger checkpoints of this database and the result of their signatures from `ops/ledger-check.sh`, by a new read-only option `--list DATABASE` there. It uses the same functions as the daily check, prints the lines of point 1 and signs and writes nothing. No second copy of the signature check.
2. Runs `pack` in the container, then `render`.
3. Writes `evidence-<CVE>-<HOST>-<time>.json` and `.md` into the folder (default `.state/evidence-packs/`, mode 700, files 600). It never overwrites: an existing file is exit 2. Both files or none.

- If the key is not set up (`LEDGER_SIGNING_KEY` empty), the pack is still written and the signatures count as not checked. Any other reason why they can't be checked does the same and is one line on stderr.
- CVE id and host id are checked against an exact pattern before they become a file name.
- No container gets the key or its path, as today.
- A pack holds names and free text of decisions. So `.state/` stays out of git (check that it is ignored), and the script says in one line where the files are, not what is in them.

##### 4. The seven tests

Each test gives: id, result, reasons (one line each), and the ids of the evidence it used. "The finding" is the pair of CVE and host.

| Test | How |
|---|---|
| T-15-01 | `missing` for each that is absent: host in the inventory, CVE row, latest analysis with software names, and none of these names gone from the inventory (`software_gone`). The age comes from the newest `window_end` of a run with status `ok`: older than 48 hours before `--at` is `missing` with the word "old". Never `failed` |
| T-15-02 | Latest risk decision. None or revoked: `missing`. Acceptance whose check `expiry` fails: `failed`. Without a control (a reason instead, or from before migration 008): `missing`, and the reason is shown. Otherwise `passed` |
| T-15-03 | All checks of `acceptance_status` except `expiry`. One failed: `failed`, and every failed one is named with the words of `explain.failure`. No acceptance: `missing` |
| T-03-01 | The problems of `ledger.check` with the signed checkpoints, for the whole ledger, and `signatures broken`: `failed`. Otherwise `missing` if the signatures were not checked or the newest checkpoint does not cover the newest record of this finding. Otherwise `passed` |
| T-03-02 | Only this finding: its records against `cve.ledger_source`, both directions, number and content. A difference: `failed`. No risk decision in events and ledger: `not applicable`. Ledger not readable or migration 010 missing: `missing` |
| T-07-01 | Every risk decision of the finding. Login other than `cve_risk_owner`, or a ledger record of a risk decision whose event is gone or is no risk decision any more: `failed`. No decision, or a login that was never stored: `missing`. `failed` wins over `missing` |
| T-07-02 | The same checks as `require_least_privilege`, as a list instead of an exit: any problem is `failed`, and each is named. Rights not readable: `missing` |

- For a retired finding T-15-02 and T-15-03 are `not applicable`; the pack says first that the finding is not open.
- **Today every command refuses to start if the agent has too many rights.** Here that is a result, not a refusal, or T-07-02 could never fail. So split the function: one part returns the problems, the old one still exits. The behaviour of all other commands stays as it is.
- A missing ledger or checkpoint never stops the other tests.

##### 5. Content of the pack

In this order, the same in JSON and Markdown:

1. **Head:** finding, estate database, `--at`, last successful run, "synthetic estate", version and SHA-256 of the register, format `evidence-v1`.
2. **Answer** in one sentence, from `explain`.
3. **Results:** the seven tests, grouped by control, with their reasons. First line: the numbers per result ("4 passed, 1 failed, 2 missing"), no percentage.
4. **What is missing:** every `missing` and `failed` reason again, as one list.
5. **The decision:** options, risk, control, name, login, end date, facts at the decision, validity checks, history. As in `explain`.
6. **Requirements:** per control its goal, scope, open gap, and each reference with edition, relation, why, gap and `basis`. Grundschutz++ references name their source (BSI draft or own).
7. **Evidence list:** E1, E2, … with source (`cve.finding_events#12`, `inventory#fw-ot-01`, `ledger record #3`, …), time and SHA-256 of the content. Every reason in point 3 points to at least one.
8. **Limits:** the sentence "This pack shows what was recorded and tested. It does not state that a requirement is met.", the `limit` of T-07-02, and that `--at` does not turn back the facts.

The Markdown ends with the SHA-256 of the JSON it was made from.

**Text from the database is untrusted.** In Markdown it goes through `explain.plain`; the JSON has it as stored. Text the guard rejected is never in the pack.

##### 6. Docs

- New `docs/cve-triage/evidence.md`: the commands, the seven tests, how to read the results, limits. With one sample pack (`docs/cve-triage/sample-evidence-pack.md`) from a made-up case on `fw-ot-01`, written by the code; a test compares it, so it can't get old.
- `controls.md`: the sentence "No program reads it yet" goes. `ledger.md`: option `--list`, and the last point of Limits (who shows the ledger). `decisions.md`, `README.md`, `GLOSSARY.md` (evidence pack, result), `CODING_STANDARDS.md` only if a rule changes.

#### Tests

Failing test first. All data made up. **No `xfail` and no `skip`.**

- **The 28 frozen decision cases** (`tests/data/cases-decisions.yaml`) through T-15-02 and T-15-03, with the expected result derived from the status and the failed checks in the file. The file is not changed.
- Each of the seven tests: every result it can have, at least once.
- **Accept case 1:** an acceptance past its end date turns T-15-02 red, and T-15-03 stays `passed`.
- **Accept case 2 (Postgres):** the owner removes the acceptance with the triggers off. T-07-01, T-03-02 and T-03-01 are `failed`, T-15-02 is `missing`, T-07-02 stays `passed`.
- **Same input twice** gives the same bytes, JSON and Markdown, also with another system time and another time zone of the process (Postgres).
- A record changed in another finding: T-03-01 `failed`, T-03-02 `passed`.
- Checkpoints: valid, broken, not checked, newest one older than the newest record, strange input.
- The agent with the right to write decisions: T-07-02 `failed`, and every other command still refuses to start.
- Free text with Markdown, HTML, line feeds and a fake `[src: …]` adds no heading, link or evidence line.
- The output of the code itself has no `%` and none of the words that `test_controls.py` forbids (free text of a decision left out).
- Shell, offline, with stand-ins and a real `ssh-keygen` with a throwaway key: `--list` with good, broken and no checkpoints and without a key; it writes nothing; `evidence-pack.sh` with a strange id, an existing file, a container that fails (no half files), and no key path in any output.

The existing tests stay green.

#### Out of scope

- Any change to a line of `controls.yaml`. If a rule can't be built as written, stop and ask.
- PDF, signature of the pack, dashboard view, weekly job, MCP tool, packs for a whole estate.
- EU AI Act, further controls, document triage.
- Checking that a compensating control works, or that a patch was installed.
- `.github/`, `.factory/`, `ci/`. The factory applies nothing to a live server.

#### Acceptance

In the pull request: CI green with 0 skipped, both accept cases shown by a test, sample pack in the docs.

After the merge, by the maintainer: image built on the server, one pack for a finding with a synthetic acceptance, one for an open finding without a decision, and the first one again with the same `--at`: both files identical.

#### Appendix A: what was checked on 2027-01-01, and what was not

- Read in the code: `acceptance_status`, `ledger.check` and `checkpoint_problems` can be called without printing; `cve_agent` may read `cve.runs`, `cve.analyses`, `cve.finding_events`, `cve.decision_ledger` and `cve.ledger_source`; the container has neither the signing key nor the public key file, so only the host can check signatures.
- All eight BSI references and their Grundschutz++ links were compared by script with the BSI files.
- **Not tried:** nothing of this was built as a prototype. `PostgresStore` opens its own connection today, so reading everything in one snapshot needs a way to hand it a connection.

