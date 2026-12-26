# PROJ-20: Skeleton of the document intake template (Q-2.6-03)
Source: issue #71 (written with /grill-with-docs + /to-spec)

## Problem Statement

A plant gets documents that ask for something, such as a supplier who wants to update a controller. Someone who wants to automate the first step has to show who approved it, what happened and what the system can't do. This repo has a document triage that does this, but outsiders can't use it: it needs the other agents, a Telegram bot, a model key and a server.

The agreed template (`templates/document-intake/SPEC.md`) solves that on paper. Nothing of it is built, and its riskiest claims are unproven: that it starts with one command and no key, that the database itself blocks a release without an approval, and that the example can be replaced without touching the engine.

## Solution

The thinnest version that works end to end. `./intake.sh demo` starts it with nothing but Docker, reads three made-up change requests and prints a link. On a protected page on their own computer, a person sees for each document the proposed next step, the reasons, every field next to its quote, and the draft. They approve, reject or take over. Only an approved draft can be downloaded, and `audit` prints the whole history.

No model is called. The three answers are written by hand, and the page says so. They still go through the real guard, rules and approval.

## User Stories

**Trying it**

1. As a visitor of the repo, I want to start the demo with one command, so that I see it work within minutes.
2. As a visitor, I want to need only Docker, so that I don't install Python or anything else.
3. As a visitor, I want to need no key and no account, so that trying it costs nothing and sends nothing away.
4. As a Mac user, I want the script to run with the bash that macOS ships, so that I don't install a newer one.
5. As a visitor, I want one clear line when Docker is missing, the port is used or a step fails, so that I know what to do.
6. As a visitor, I want a second `demo` to keep my decisions and give me a new link, so that I can carry on later.
7. As a visitor, I want `down` to stop everything and keep the data, so that nothing runs without my knowledge.
8. As a visitor, I want `reset` to ask first and delete only the demo's data, so that I can start again without risk.
9. As a visitor who comes back after a week, I want to be told that all open proposals have expired and that `reset` helps, so that I'm not stuck.
10. As a visitor, I want `run`, `report` and `eval` to say that they come with version 0.1, so that I don't look for a mistake of mine.
11. As a user of the other agents in this repo, I want the template to have its own project, volume and networks, so that it can't touch my containers.

**Deciding**

12. As a reviewer, I want open proposals first, so that I see what is waiting for me.
13. As a reviewer, I want each field next to the passage it comes from, so that I can compare them.
14. As a reviewer, I want every reason for the next step, so that I understand it without reading code.
15. As a reviewer, I want the original document on the same page, so that I can check what the fields leave out.
16. As a reviewer, I want to see the exact draft before I approve, so that I know what I release.
17. As a reviewer, I want to download exactly the text that I approved, so that nothing changes in between.
18. As a reviewer, I want to give a reason when I reject, so that others can follow it later.
19. As a reviewer, I want to take over a document that the system can't handle, so that it is clear who takes care of it.
20. As a reviewer, I want one sentence when a decision is refused, so that I know why nothing happened.
21. As a reviewer, I want to see that an answer was written by hand and not by a model, so that I don't judge a model by it.
22. As a reviewer, I want a permanent line about made-up data and the fixed clock, so that I don't take the demo for real.
23. As a reviewer, I want a reminder that the vendor's release is only a claim, so that I check it before I approve.
24. As a reviewer on a phone-sized window or in dark mode, I want a readable page, so that I can work anywhere.
25. As a reviewer, I want files that were refused listed with the reason, so that none disappears silently.

**The next step**

26. As a planner, I want a complete request that fits the window to become `schedule`, so that I get a finished ticket and confirmation.
27. As a supplier, I want all open points in one reply, so that I answer once.
28. As a supplier, I want the next two maintenance windows in that reply, so that I can suggest a time that works.
29. As the person responsible for functional safety, I want requests that may touch safety to be escalated, whatever the supplier claims, so that nobody plans them unseen.
30. As that person, I want the open points in the note, so that nobody has to ask twice.

**Security and audit**

31. As a security reviewer, I want the worker unable to store a decision, so that the part that reads documents can't approve them.
32. As a security reviewer, I want the database to refuse a release without a matching approval, so that a bug in the code can't cause one.
33. As a security reviewer, I want the worker to have no way out to the internet, so that a document can't leave through it.
34. As a security reviewer, I want the page protected against other websites in my browser, so that they can't decide for me.
35. As a security reviewer, I want opening the link to change nothing, so that a preview doesn't start a session.
36. As a security reviewer, I want text from a document shown as text only, so that it can't run in my browser.
37. As an auditor, I want document, answer, guard result, rules, draft and decision never changed after storing, so that I can rely on them.
38. As an auditor, I want one command that prints the history of a proposal, so that I can explain it later.
39. As an auditor, I want refused decisions stored with their reason, so that I see attempts too.

**Replacing the example**

40. As a developer, I want fields, rules, drafts and reference data in one folder, so that I know what to replace.
41. As a developer, I want a new pack to get all guard checks without new code, so that I can't forget one.
42. As a developer, I want a test that runs a second document type through the same engine, so that I can trust the separation.
43. As the maintainer, I want the template to import nothing from the rest of the repo, so that I can move it to its own repo.
44. As the maintainer, I want CI to run the real demo, so that the one command keeps working.

## Implementation Decisions

"Decisions", "What to build", "Corrections to SPEC.md", "Tests", "Not in this job", "Acceptance" and Appendix A are the agreed brief, word for word. The only additions are the pointers in bold brackets. Paths, names and numbers are given on purpose: they are part of the decision.

**Order of precedence:** Further Notes (C1 to C12, S1 to S16), then the brief, then `templates/document-intake/SPEC.md`. SPEC.md holds everything that is not repeated here: fields, rules, reference data, guard checks and tables. **Read SPEC.md and Further Notes before you start.** Bring SPEC.md in line with the result in the same pull request.

### Decisions

- **Two jobs, two pull requests.** This one is the thinnest path that works end to end. The real model, `run`, `report`, `eval` and the
  other 13 documents come with version 0.1 (`Q-2.7-01`).
- **All fields, all rules and all guard checks are in this job.** Only the documents are few: c01, c05 and c08 (Appendix A, word for word).
- **No model call exists in this job.** The answers for the three documents are written by hand, and the page says so for each of them.
- Everything lives in `templates/document-intake/` and imports nothing from the rest of the repo. Tested parts of `agents/doc_triage/` (dates, guard,
  intake, text helpers, append-only triggers) are copied and adapted, not shared.

### What to build

#### 1. `intake.sh`

- `demo`, `audit <id>`, `review`, `down` and `reset`. `run`, `report` and `eval` answer "comes with version 0.1" and exit 2.
- Needs Docker with Compose and nothing else on the computer: no Python, no `openssl`. **It must run with the bash 3.2 of macOS** as well as on Linux.
- `demo` creates the passwords of the three database roles on the first start in `.intake/demo.env` (file mode 600, ignored by git), builds, starts the
  database, applies the schema, reads the documents, starts the page, waits until it answers and prints the link. A second `demo` changes nothing that
  is stored and prints a new link. **[C10, S5]**
- `down` stops everything and keeps the data. **`reset` deletes the demo's data and nothing else,** and asks first (`--yes` skips the question). **[S1, S2]** It is
  new, see [Corrections](#corrections-to-specmd).
- A missing Docker, a used port 4030 or a failed step ends with one clear line and a code other than 0.

#### 2. Compose project `document-intake-demo`

- Own `compose.yaml` with its own project name, volume and networks, so it can never touch the containers of this repo. Postgres 17 without a published
  port. Pin images as the repo does. **[S3]**
- `setup` (once, as the owner), `worker` (once per call), `review` (until `down`). Worker and page are two services from one image, each with
  only its own database password. Both: `read_only`, `cap_drop: ALL`, `no-new-privileges`, a non-root user, a memory limit.
- **The worker sits only in an internal network.** A published port needs a second network, so only the page gets one. It is published on `127.0.0.1:4030`. **[S4]**
- LangSmith is switched off explicitly in both services.

#### 3. Engine (`src/intake/`) and pack (`packs/change_request/`)

- LangGraph runs `intake → read → guard → facts → rules → draft → store` as in the spec. `read` asks a reader object; the only reader in this job looks up the
  stored answer by the SHA-256 of the document. No stored answer gives `by_hand` with the sentence of the spec.
- `answers.jsonl` has one line per document: document hash, answer, source (`by_hand` or a model name), tokens. For `by_hand` the page and `audit`
  say "written by hand, not by a model", and tokens are null.
- The pack is a typed Python object: document types, fields with kind and description, rules, steps with names and draft files, reference data. The engine
  gets it as an argument. It never imports a pack by name, except in the one setting that selects it. **[C2]**
- **Two tests keep them apart:** one searches `src/intake/` for the pack's name, fields, steps and assets; **[C2]** one runs a small second pack for another document
  type (it lives under `tests/`) from intake to release.

#### 4. Details of the rules

- **The word list of E2 is short and names safety devices only:** emergency stop, e-stop, light curtain, safety door, safety gate, safety relay,
  safety PLC, safety controller, two-hand control, Not-Halt, Not-Aus, Lichtgitter, Lichtvorhang, Schutztür, Zweihandschaltung, Sicherheitsrelais,
  Sicherheitssteuerung. Plural and spelling with or without a hyphen count too. **[S10]** "Safety" or "Sicherheit" alone don't: otherwise the sentence "safety
  is not affected" would cause what it denies, and "Sicherheit" also means security.
- **A4** is checked only if start and end are both there; a missing one is already A1. An asset counts from the quote of `asset` only. **[C6, S11]**
- **A5:** the start is less than 5 times 24 hours after the clock. Exactly 5 days is fine.
- Windows include their first and last minute. All times are Europe/Berlin.
- **`end` equal to `start` is rejected** by the guard, like an end before the start.
- Assets are matched by id or by a name in `reference.yaml`, as a whole word, without regard to case.

#### 5. Review page

- Rendered on the server with Starlette, Jinja2 (autoescape on) and uvicorn. No JavaScript, no external font, image or style. Plain CSS, readable at 1440 px
  and 390 px, in light and dark mode. English.
- **Views:** list (open first, then decided), one proposal, download, code entry. A permanent line says that all data is made up and that
  the demo clock stands at Monday, March 1, 2027, 08:00.
- **Access code:** new at every start of the page. The printed link opens a form with the code filled in, and only sending this form starts the session. **[S5, S7]** So a
  preview or a crawler that opens the link does nothing. After 10 wrong codes the page refuses more until it is restarted.
- **Every other request without a session gets 401** and shows no data. Host other than `127.0.0.1:4030` or `localhost:4030`: 400. A `POST` whose `Origin` is
  present and different: 403.
- Headers: `Content-Security-Policy` with `default-src 'none'` and only what the page needs, `frame-ancestors 'none'`, `nosniff`, `no-referrer`, `no-store`. **[C1: `same-origin` instead of `no-referrer`]**
- Buttons, 7 days, hash, reason and one-time token as in the spec. In the demo the person is `REVIEWER_NAME` or "Demo reviewer".
- The decision goes through one function that knows nothing about the page. Whatever it refuses is stored in `events` with the reason and explained in one sentence. **[S8]**
- The download is a text file with the approved draft, exactly the text that was hashed. **[S9, S12]**

#### 6. Database

- Tables, rights and triggers as in the spec, in `db/`, applied idempotently. Verdicts are `approve`, `reject` and `take_over`.
- **The release trigger also refuses a `by_hand` proposal.** It has no draft that could be released. **[C4]**
- `decisions` allows `take_over` only for `by_hand`, and `approve` or `reject` only for the other steps, by a trigger.
- `audit <id>` prints document, answer and its source, guard result, facts, clock, rules, draft, decision, release and refused decisions. **[C8]**

#### 7. Checks, CI and docs

- `ruff`, `mypy` and `pytest` with the pinned versions and rules of `agents/doc_triage/`; own `pyproject.toml` and `uv.lock`. Add the folder to `lint`,
  `typecheck`, `test` and `install` in `.factory/setup.json`.
- Postgres tests use `TEST_INTAKE_DATABASE_URL` and skip without it.
- **CI file `ci/document-intake.yml`** (the factory bot can't write workflows, the maintainer moves it) **[S13]**: lint, types, tests, tests on Postgres with
  0 skipped, and one job that really runs `./intake.sh demo` without a `.env`, signs in with `curl`, approves c01, rejects c05, downloads the draft,
  and compares `audit`, `down`, a second `demo` and `reset --yes` with what they should do.
- `uv run python tests/sample_pages.py <folder>` writes the pages of the three proposals as HTML files without a database, for a look in
  a browser during acceptance.
- Folder `README.md`: what works today, how to start, stop and reset it, and what is not there yet. Not the case study; that comes with version 0.1.
- Update the state lines in SPEC.md and the main README, `docs/stack.md`, `GLOSSARY.md` (pack, engine, step, take over) and `CODING_STANDARDS.md`: no. 6 (the
  template is started by hand and never runs on the server), no. 3 and no. 9 where they list schemas and test variables. **[C12]**

### Corrections to SPEC.md

Found while preparing this job. Change the spec in the same pull request.

1. **"The start must still lie ahead" uses the clock of the proposal, not the real time.** With the real time nobody could approve a `schedule` in the demo after March 2027. The
   7 days still count in real time. **[C3]**
2. **`reset` is added to the commands.** A proposal expires after 7 days and a document is never read twice. Without `reset`, a demo that is a week old could never be
   used again. If every open proposal has expired, `demo` says so and names `reset`.
3. **The page is in two networks, the worker in one** (section 2).
4. **The release trigger refuses `by_hand`** (section 6).
5. **The words of E2** are the list above. The spec shows four of them and "…".

## Testing Decisions

A good test here checks what a visitor, a reviewer or an auditor gets: the next step and its reasons, the exact draft, the status and text of a page, the stored rows, the exit code. It doesn't check private helpers. Expected values are exact (`CODING_STANDARDS.md` no. 10), nothing uses the network (no. 9), and the failing test comes first (no. 8).

**Four seams, all at the edge:**

1. **The worker's run:** folder, pack, reader, clock and store are passed in. Rules, guard, drafts and the second pack are tested through it. A table of small cases may call the guard or the rules directly.
2. **The page as an HTTP app,** called with a test client, with an in-memory store. The decision function is tested through the page, and directly only where the page can't cause the case.
3. **Postgres:** the same store contract on the real database, plus rights and triggers.
4. **`intake.sh`:** the real script with real Docker, in CI.

Prior art: `agents/doc_triage/tests/` has the first three seams (run with a fake reader and an in-memory store, approver, guard tables, Postgres tests that skip without a URL), and `ops/tests/` tests shell scripts.

The tests, from the brief, word for word:

- Every row of the rules table, with the limits: exactly 5 days and one minute less; the first and last minute of a window; one minute over; two assets with
  different windows; an escalation with open points.
- Every guard check, German and English dates; a value with another asset than its quote; **[C6]** `end` equal to `start`.
- The exact text of every draft. Text from a document with `<script>`, HTML and control characters is shown as text.
- Page: no session, wrong code, 11th code, old code after a restart, wrong host, foreign origin, missing or used token, changed hash, 8 days old, double click,
  approve after reject, approve on `by_hand`, reject without a reason. None of them releases anything.
- Database: the worker can't insert a decision or a release; the page can't insert or change a proposal; a release without approval, with another hash or for `by_hand`
  is refused; **[C4]** all six tables refuse update, delete and truncate; both programs refuse to start as the owner; the schema applied twice.
- Intake: too long, wrong encoding, symlink, subfolder, the same content under two names.
- The two tests that keep engine and pack apart.

## Out of Scope

The real model, prompts, `run`, `report`, `eval`, cost, `inbox/`; the other 13 documents; PDF; Telegram; LangSmith; German drafts; anything on
the server; a change in `agents/`, `hive/`, `dashboard/`, `db/` or the main `compose.yaml`.

## Acceptance

- On a fresh clone without `.env`, `./intake.sh demo` ends with a link that works.
- c01 gives `schedule`, c05 `ask` with A1 (rollback plan), c08 `escalate` with E1.
- One proposal approved and one rejected; `audit` shows both.
- The worker's role can't store a decision, and the database refuses a release without an approval: both as Postgres tests, 0 skipped.
- The test with the second pack is green, and nothing outside `templates/document-intake/` changed except the files named in section 7.

If the factory's container has no Docker, the first and third point are shown by the CI job and checked by the maintainer; say so in the pull request instead of
claiming them.

## Further Notes

This is PROJ-20 (quest Q-2.6-03). Written against main `45d4914`. It builds on the document triage (PROJ-15), whose tested parts are copied. Version 0.1 (Q-2.7-01) follows as its own job.

### Where the brief contradicts SPEC.md, the code or itself

The five points under [Corrections to SPEC.md](#corrections-to-specmd) are known and not repeated here.

**Would not work as written**

- **C1. `no-referrer` and the check of `Origin` block each other.** With `Referrer-Policy: no-referrer`, a browser sends `Origin: null` with every form, also on the same page (checked in Chrome on 2026-12-26). "Present and different: 403" would then refuse every sign-in and every decision. `curl` sends no `Origin`, so CI would stay green. Settled: the header is `Referrer-Policy: same-origin`. The browser then sends the real origin, and other sites still get no referrer. `Origin: null` stays refused. CI sends a matching `Origin` once and a foreign one once, and a test checks the header.
- **C2. The engine can't be free of all the pack's words.** `by_hand` is a step of the pack, but guard, page and release trigger need it. `start`, `end`, `person` and `change` are field names and also ordinary words, and the decision function takes a `person`. Settled: `by_hand` belongs to the engine. The test searches code, templates and `db/` for the pack's name, asset ids and other steps as whole words. For field names it searches only string constants, and keys or attributes in templates. The setting that selects the pack is in the template's `compose.yaml`, and the engine has no default, so the test needs no exception for it.
- **C3. "The start must still lie ahead" can never fail with the proposal's clock.** A5 allows `schedule` only if the start is at least 5 days after that same clock. Settled: build the check as the brief says and test it with a hand-made proposal. Note in SPEC.md that version 0.1 must use the real time for real documents; otherwise a request could be approved after its start.
- **C4. Two triggers cover the same case.** `decisions` refuses `approve` for `by_hand`, so a release of `by_hand` already fails for lack of an approval. Keep both. To prove the second one, the test disables the trigger on `decisions` as the owner, inside a transaction that is rolled back.

**Differs from SPEC.md**

- **C5. A choice without a quote.** SPEC.md wants a quote for every field, but nothing in a document says `not_stated`. Settled, as in the existing guard: a choice names the one value that needs no quote. Every other value needs one. A missing `safety` counts as `not_stated`.
- **C6. "A value with another asset than its quote" is no guard error.** The kind `text` has no check for that in SPEC.md, and the brief counts the quote only. Settled: the guard passes, the asset in the quote counts, and the page shows both. That is what the test expects.
- **C7. The skeleton in SPEC.md has only `demo`, `audit` and `down`.** `review` is added as well as `reset`. Correct the build order there.

**Differs from the code that is copied**

- **C8. `audit` prints a rejected answer; the document triage hides it.** SPEC.md keeps the raw answer "for `audit` only", and the brief lists it. Settled: print it, marked "rejected by the guard, not shown on the page". The page never shows it.
- **C9. Tokens and steps in the schema.** The copied schema has tokens as `NOT NULL DEFAULT 0` and a fixed list of steps. Here tokens can be null, and the schema knows no step except `by_hand`.
- **C10. Refused files would be stored again with every `demo`,** but a second `demo` must not change what is stored. Settled: the same name with the same reason is stored once.

**Differs from the repo's rules**

- **C11. "Reviewer" is a word to avoid in `GLOSSARY.md`,** but only for the approver of the document triage. Settled: a section of its own for the template, like the one for automation #3. It also separates the two meanings of `by_hand`: a next step, and the source of an answer. On the page they read "By hand" and "answer written by hand, not by a model".
- **C12. More lines of `CODING_STANDARDS.md` are affected** than no. 3, 6 and 9: the list of folders at the top, no. 4 (roles) and no. 12 (docs folders). Update them too. `reset` doesn't break no. 3: it deletes the demo's whole volume, not rows, and says so.

### Details settled while writing this spec

**Script and Compose**

- **S1. No setting from outside may redirect the script.** `COMPOSE_PROJECT_NAME` would override the project name, and `reset` would then delete something else. So the script passes project, file and env file explicitly. The settings in `.intake/demo.env` have names of their own, and a `.env` is never read in the demo. `REVIEWER_NAME` comes from the shell.
- **S2. Passwords:** from `/dev/urandom`; the file is never readable for others, not even for a moment. `reset` keeps it. If it is missing but the volume exists, `demo` stops and names `reset`, which must work without the file. The folder's own `.gitignore` and `.dockerignore` exclude `.intake/`.
- **S3. Setup** uses the Postgres image and runs with every `demo`. It is the only service besides the database that gets the owner's password. Image `postgres:17-trixie`, also in CI: the repo's pgvector image is not needed.
- **S4. The page listens on all addresses inside its container,** also on port 4030, and is published only on `127.0.0.1`. So the health check passes the host check. No automatic restart: a reboot must not bring it back. Its second network has a way out. The page has no key and calls nothing, but say so in the README. The first start needs the internet to load images and packages.
- **S5. Access code:** `demo` and `review` always restart the page. The page creates the code and puts it into its temporary file system, and the script reads it there. The code never appears in logs, so the access log is off or leaves out the query. After 10 wrong codes the right one is refused too; a session that is already open goes on. `review` before the first `demo` says to run `demo`.
- **S6. bash 3.2** is checked in CI: the script runs in the image `bash:3.2` with a fake `docker` for its commands, messages and exit codes. Exit codes: 2 for wrong use and for the three later commands, 1 for everything else that fails.

**Page and decision**

- **S7. Order of the checks:** host, origin, session, one-time token, then the decision function. The code form is the only page without a session, and its style is inline and allowed by hash or nonce, so no other path has to be open. The policy also needs `form-action 'self'` and `base-uri 'none'`, because `default-src` does not cover them.
- **S8. What goes into `events`:** everything the decision function refuses (hash, age, second decision, missing reason, wrong verdict for the step, unknown proposal). What the page refuses before (host, origin, session, token) is not stored. With two decisions at once, one wins and the other is stored as refused.
- **S9. The hash covers what the person sees.** Its formula stays as in SPEC.md, but the stored facts also hold summary, source of the answer, clock, rules that applied and open points. For the 7 days see S14.

**Rules and drafts**

- **S10. E2 searches the whole document,** without regard to case. English terms may have a space or a hyphen, and "e-stop" may also be one word. **For Not-Halt and Not-Aus only the forms with a hyphen or as one word count:** "do not halt the line" must not escalate. "Lichtvorhänge" is a plural too. Test both.
- **S11. Rules:** `person` counts only if it looks like a name (the check in the document triage); that is part of the pack. Without a known asset A2 applies, and A3 and A4 don't. If the clock change makes a time ambiguous, the more careful reading counts.
- **S12. Drafts:** `schedule` is one text with two clearly marked parts, the internal ticket and the confirmation for the supplier; the hash covers both, and the download says which part goes out. "The next two windows" are the first two that end later than 5 days after the clock, per asset. Values from a document are put in once, as one line without control characters.

**Checks**

- **S13. Hashes and CI:** a document's hash is that of its raw bytes. A `.gitattributes` in the folder keeps the line endings, and a test compares `answers.jsonl` with the documents. The CI file runs only after the maintainer has moved it, so the pull request can't show its result by itself: the maintainer moves it **on the branch, before the merge**.

**Additions after review**

- **S14. The 7 days hold only for `approve`.** `reject` and `take_over` release nothing, so they stay possible on an older proposal; otherwise it could never be closed. All other checks (hash, one decision, reason) still apply to them. The page then offers only what is still possible and says why. Test `approve`, `reject` and `take_over` on a proposal that is 8 days old. Change SPEC.md accordingly.
- **S15. The script works from any folder,** also when the path contains spaces, and when it is called from another folder. CI runs the real demo from a path with a space.
- **S16. The pack tells the engine what is special about a step or a field.** A step can name the field that must still lie ahead when it is approved, and a field can carry a note for the reviewer (here: check the vendor's release before approving). So the engine needs neither `schedule` nor `vendor_release`. In the separation test, a field name counts only if a whole string constant equals it, and the database column for the person who decided is called `decided_by`. In templates, keys and attributes count too, as in C2.

### Appendix A: the three documents (verbatim)

Files `packs/change_request/documents/c01.txt`, `c05.txt`, `c08.txt`. Labels go into `cases.yaml`.

**c01** · `schedule` · rule S1 · open points: none

```text
From: Auental Automation
Subject: Change request, WinCC update on scada-01
Date: 2027-02-22

We would like to install Update 21 for SIMATIC WinCC on scada-01.
Date: 2027-03-20 from 08:00 to 12:00
Technician: Paul Muster, Auental Automation
Siemens has released this update for your version of WinCC.
If the update fails, we restore the full backup that we take right before the start. This takes about 40 minutes.
```

**c05** · `ask` · rule A1 · open points: A1

```text
From: Tannau Packaging Machines
Subject: New program version for the packaging line
Date: 2027-02-25

Tim Beispielmann, Tannau Packaging Machines, will load program version 3.4 onto plc-pack-01.
Time: 2027-03-13, 08:00 to 10:30
The new version changes the film tension control. As the manufacturer of the line, we have released version 3.4 for
your machine.
```

**c08** · `escalate` · rule E1 · open points: none

```text
From: Nordhang Press Systems
Subject: Controller firmware for the press line
Date: 2027-02-26

During your shutdown we would like to update the firmware of plc-press-01.
Start: 2027-05-29 08:00
End: 2027-05-29 16:00
Technician: Jana Beispiel, Nordhang Press Systems
We have tested this firmware with your press model and released it as the manufacturer.
If the test run fails, we load the old firmware and the saved program from the memory card.
```

