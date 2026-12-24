# PROJ-16: One shared memory for all agents (Hive Mind 1)
Source: issue #56 (written with /grill-with-docs + /to-spec)

## Problem Statement

The three automations each keep their own database. Only document triage can look into another one (open findings). So nobody can ask "what do we know about the remote access server?" and get the finding, the supplier's notice, the granted remote session and the news item in one answer.

Today an operator has to look in three places and join the results by hand. The same supplier can appear under two names. It is not visible which statements a person has checked and which come from a model only. And nobody can say what was known on a given day, for example when a risk was accepted.

## Solution

One shared memory that joins the three automations. Every fact keeps its source, how far it can be trusted, since when it is true and since when we know it.

A daily job reads the three databases and the inventory, and stores facts with a pointer back to the source row. A command line answers four questions: what do we know about this asset, this CVE, this supplier, and what is new since a given time. Every line names its source and its trust tier. An answer can be limited to confirmed facts, or given as of an earlier time. No model is involved: joining and trust are decided by code.

The automations and their databases stay as they are. Access for chat and other agents is the next job and will use the read functions built here.

## User Stories

**One answer instead of three**

1. As an operator, I want one answer about an asset with its findings, documents, remote access and news, so that I don't have to search three systems.
2. As an operator, I want to ask about a CVE and see every asset it was assessed on, so that I know where it matters.
3. As an operator, I want to ask about a supplier and see its documents, assets and access, so that I am prepared when they call.
4. As a shift lead, I want to see the open P1s on the assets a supplier works on, so that I can take them into account before I allow access.
5. As a shift lead, I want to see when remote access was granted and until when, so that I can tell a current session from a past one.
6. As an operator, I want to list what is new since a given time, so that I can catch up after days off.
7. As an operator, I want long lists shortened with the P1s always complete, so that I see the important part first.
8. As an operator, I want "not found in the memory" for an unknown id, so that I never act on a guess.
9. As an operator, I want a supplier with two known names treated as one, so that no document is missed.
10. As an operator, I want an unknown supplier name kept and marked, so that a wrong match can't happen silently.

**Trust and source**

11. As an operator, I want the source row next to every line, so that I can check it.
12. As an operator, I want to see whether a fact comes from a source, was approved by a person or is unconfirmed, so that I know how far to trust it.
13. As an operator, I want to hide unconfirmed facts and see how many were hidden, so that a short answer doesn't look complete.
14. As an operator, I want a supplier's claim shown as the supplier's claim, so that I don't take it for a checked fact.
15. As an operator, I want a rejected proposal shown as rejected, so that its facts don't look approved.
16. As an operator, I want the time of the last successful sync on every answer, so that I notice old data.

**History**

17. As an auditor, I want to ask what was known at a given time, so that I can judge a decision by what was known then.
18. As an auditor, I want an approval to count only from its own time, so that history isn't made to look better afterwards.
19. As an auditor, I want older facts kept when a source changes, so that I can follow the change.
20. As an auditor, I want to see who accepted a risk and until when, so that responsibility is clear.
21. As an auditor, I want one place that decides whether an acceptance still holds, so that two tools can't disagree.
22. As an auditor, I want the facts protected against change and deletion in the database, so that a bug in the code can't rewrite them.

**Safety and personal data**

23. As a security reviewer, I want the memory to have no write access to the three source databases, so that it can't damage them.
24. As a security reviewer, I want separate roles for reading sources, writing the memory and answering questions, so that each program can do only its own part.
25. As a security reviewer, I want text from outside printed inert, so that a title or a file name can't add links, headings or HTML.
26. As a security reviewer, I want outside text marked in the JSON output, so that the next job can treat it as untrusted.
27. As a security reviewer, I want rejected model output never loaded, so that the guard's decision holds here too.
28. As a service technician, I want my name not copied into the shared memory, so that it stays only where it is needed.
29. As a data protection officer, I want the fields that are left out listed in the docs, so that I can check them.

**Running it**

30. As the maintainer, I want a second sync to add nothing, so that I can repeat it without risk.
31. As the maintainer, I want one failed source not to stop the others, so that the memory stays as current as possible.
32. As the maintainer, I want every sync checked against the current findings, so that a drift is found the same day.
33. As the maintainer, I want a dry run with counts, so that I can check a change before it writes.
34. As the maintainer, I want the job to skip cleanly until it is configured, so that merging it breaks nothing on the server.
35. As the maintainer, I want the kill switch to cover this job, so that there is still one way to stop everything.
36. As a developer of the next job, I want read functions that return data, so that MCP access needs no second set of queries.
37. As a reader of the public repo, I want a sample that runs without a database, so that I can try the questions myself.

## Implementation Decisions

All decisions are made. "Decisions" and "What to build" are the agreed brief, word for word; its section numbers are used elsewhere in this spec. Paths, tables and names are given on purpose: they are part of the decision. Gaps are filled in "Details settled while writing this spec", at the end of Further Notes. **Read that section before you start.**

### Decisions

- Plain PostgreSQL, no graph database, no new framework, **no model call and no embeddings**. Joining and trust are decided by code.
- The three databases stay the systems of record. The memory reads them, never writes to them, and stores facts with a pointer
  back, not copies of documents.
- Read access for chat and other agents over MCP is the **next** job. This job builds the read functions it will use, with a
  command line on top.
- New top-level folder `hive/` (package `hive`), own database `agent_ops_hive`, own roles. It is not an agent, so not in `agents/`.
- Plant estate only.

### What to build

#### 1. Schema (`db/hive/001_schema.sql`)

- `hive.runs`: one row per sync: start, end, status, facts read and new per source, error.
- `hive.entities`: `kind` + `key` (primary key), `name`, first seen. Kinds: `asset`, `cve`, `supplier`, `document`, `news_item`.
  No kind for people (see section 5).
- `hive.facts`, append-only by trigger and grants:

| Column | Meaning |
|---|---|
| `subject_kind`, `subject_key`, `predicate`, `object_kind`, `object_key` | the statement; the object is empty for a plain property |
| `value` jsonb | the details, only the fields listed in section 2 |
| `origin` | `code`, `model` or `person`: who produced it |
| `valid_from`, `valid_until` | since when and until when it is true in the plant; empty = not stated |
| `known_at` | when the source system recorded it |
| `loaded_at` | when the memory loaded it |
| `source_system`, `source_ref` | e.g. `cve` and `cve.analyses#1174` |
| `content_hash` | SHA-256 over canonical JSON of the statement, value and dates |

- Unique key: `source_system`, `source_ref`, `content_hash`. Loading the same source twice adds nothing. A changed source row
  adds a new fact and leaves the old one.
- **Newest fact:** for the same subject, predicate and object, the one with the latest `known_at`, then the highest number in
  `source_ref`. Older ones are history, never deleted.
- `hive.facts_as_of(known timestamptz)`: the newest facts using only rows with `known_at <= known`, each with its trust tier at
  that time. `hive.current_facts` is the same for now.

#### 2. What is loaded (fixed list, one small module per source)

| Source | Facts |
|---|---|
| Inventory file | asset `has_properties` (role, zone, security zone, Purdue level, criticality, owner, safety impact, compensating controls, patch window, vendor approval, installed products with version) |
| `cve.analyses` | cve `assessed_on` asset (final and rule priority, route, guard result, needs review, deferred, run id, recommended action) |
| `cve.finding_events` | cve `finding_state` asset (retired or reopened, reason, run id); cve `risk_decision` asset (accepted or revoked, actor, risk, options, note, synthetic, `valid_until`); approval of an analysis |
| `cve.cves` | cve `has_properties` (CVSS, severity, KEV date), only for CVEs that another fact names |
| `docs.documents`, `docs.proposals` | document `has_properties` (type, file name, hash, next step, rule); document `sent_by` supplier; document `names` asset; document `names` cve |
| `docs.decisions` | document `decided` (approve or reject, time) |
| `docs.releases` | supplier `access_granted` asset, only for a released `grant`, with `valid_from` and `valid_until` = start and end of the session |
| `news.items` | news item `has_properties` (source, title, URL, published); news item `names` cve, only for CVEs already in the memory |

- `known_at` is the creation time in the source. Exceptions: `cve.cves` uses `updated_at`; the inventory has no date, so it is the
  time of the first sync that saw this content. For KEV, `valid_from` is the KEV date.
- Left out on purpose: full document text, quotes, NVD descriptions, news excerpts, prompts and raw model answers.
- A model answer that the guard rejected is never loaded as text: the fact shows the rule priority and `guard_result = rejected`.
  A recommended action with a URL is left out (same rule as in `cve_triage/priority.py`).
- A proposal with a rejected answer, with the model off, or of type `other` gives only the document itself and its next step
  `manual`: document triage stores no assets, CVE ids or sender for those. Name this limit in the docs.
- The one-sentence summaries of document triage and news digest are not loaded: a summary can name a technician.

#### 3. Trust tiers

Derived when reading, never stored, with the same names as in the CVE triage (`docs/cve-triage/trust.md`):

| Tier | When |
|---|---|
| `source` | `origin = code`: rule-only analysis, inventory, CVE and KEV data, an id found by code in a text |
| `approved` | `origin = person`; or `origin = model` and a stored approval names this source row (`analysis_approved`, or an approved proposal) |
| `unconfirmed` | every other fact with `origin = model` |

- An approval counts from its own time: as of the day before, the same fact is `unconfirmed`.
- A rejected proposal does not approve anything. Its facts stay `unconfirmed`, and the answer shows the rejection.
- For analyses the tier must equal `cve.analysis_tiers` in the plant database.
- `source` means "the source says so", not "it is correct". Write that in the docs. What a supplier claims is shown as the
  supplier's claim.

#### 4. Supplier names

- `hive/suppliers.yaml`, kept by hand: id, name, aliases (Appendix A). A name matches if it equals the name or an alias, ignoring
  case and repeated spaces. **No fuzzy matching and no model.**
- A name without a match becomes its own supplier, marked `unmatched`, and the sync log lists it. The name inside a source row is
  never changed.

#### 5. Personal data

- Names of technicians and Telegram user ids are not loaded. A document decision shows "operator".
- The actor of a risk decision is loaded, because "who accepted this risk" is the point of that record.
- The reader role on the source databases has no right to read the document text, the raw model answer or the user id. Where a
  needed value sits in a JSON column with other data (`docs.proposals.facts` contains the technician's name), code picks the
  listed fields only. Say so in the docs.

#### 6. Sync (`python -m hive.sync`)

- Reads all sources in read-only transactions, builds the facts, inserts what is new in **one transaction** per source.
- A source that does not answer is logged and recorded in `hive.runs`; the others still load, and the exit code is 1.
- `--dry-run` prints counts per source and predicate and writes nothing.
- Job `hive-sync-daily` in `ops/run-job.sh`, every day 08:00 Europe/Berlin, after the other morning jobs. Not configured:
  `result=skipped reason=not-configured`, exit 0. The kill switch applies as for every job.
- **Consistency check at the end of every sync:** for all pairs, priority and open/retired state in the memory must equal
  `cve.current_findings`. A difference is a failed run that names up to 10 pairs. Read both in the same snapshot as the load.

#### 7. Reading (`hive/src/hive/questions.py`, command line `python -m hive.ask`)

Read functions return data. The command line prints Markdown, or JSON with `--json`. No model.

| Command | Answers |
|---|---|
| `ask asset <id>` | properties, open findings by priority, risk decisions, documents, remote access granted, news on its open CVEs |
| `ask cve <id>` | properties, every asset it was assessed on, decisions, documents, news |
| `ask supplier <id or name>` | documents with next step and decision, assets named, access granted, and the open P1s on those assets |
| `ask changes --since <time>` | facts with `known_at` after that time, oldest first |

- Every line shows source reference and tier, e.g. `[cve.analyses#1174, unconfirmed]`.
- `--as-of <time>` answers with what was known at that time. `--tier source,approved` hides unconfirmed facts and says how many.
- Every answer starts with the time of the last successful sync per source. If one is older than 26 hours, it says so.
- Unknown id: "not found in the memory", exit code 3, no guess and no similar names.
- Long lists: counts per priority, then all P1, then at most 10 others with "and N more". JSON has all.
- Titles, file names, supplier names, actions and decision notes come from outside or from a model: print them as inert text (one
  line, Markdown and HTML escaped, as `cve_triage/explain.py` does). In JSON these fields sit under `untrusted_text`, so the MCP
  server can mark them.
- Whether a risk acceptance still holds is decided by `cve_triage.explain` alone. The memory shows the decision and its end date and
  names that command. Do not build a second version of those checks.

#### 8. Roles and running it

| Role | May |
|---|---|
| `hive_source_reader` | read only the needed columns in the plant, docs and news databases (`db/roles/hive_source_reader_{cve,docs,news}.sql`, modelled on `docs_findings_reader.sql`) |
| `hive_writer` | in `agent_ops_hive`: read, insert, and update only the bookkeeping columns of `hive.runs` |
| `hive_reader` | in `agent_ops_hive`: `SELECT` only, read-only transactions, 5 s statement timeout. Used by `ask` and later by MCP |

- `ops/create-hive-db.sh` follows `create-docs-db.sh`: refuses the other databases and equal role names, can run twice. The other
  create scripts must refuse the hive database too.
- Each program checks its role at the start and refuses the owner. `ask` refuses a role that can write.
- Compose service `hive` (profile `jobs`, 256 MB, 0.5 CPU, `read_only`, `cap_drop: ALL`, no ports, no `:?` variables). It gets no
  model key, no LangSmith key and no Telegram token. `ask` gets neither the writer's nor the source reader's password: use a
  second service `hive-ask` from the same image.
- `.env.example`: `HIVE_DB`, `HIVE_WRITER_USER`, `HIVE_WRITER_PASSWORD`, `HIVE_READER_USER`, `HIVE_READER_PASSWORD`,
  `HIVE_SOURCE_USER`, `HIVE_SOURCE_PASSWORD`.

#### 9. Sample

`uv run python tests/sample_hive.py` builds a memory without a database from committed data only, and answers the questions of
Appendix B. Data: `dashboard/seed/plant.jsonl` and `demo.jsonl`, the 16 documents of `cases-docs.yaml` with the answers of
`agents/doc_triage/tests/sample_documents.py`, one approval (d07) and one rejection (d11), and two made-up news items, one of them
naming CVE-2024-39570. The clock is fixed to 2027-01-20 12:00 Europe/Berlin. The public demo will use the same sample.

#### 10. Checks, CI and docs

- `ruff`, `mypy`, `pytest` as in `doc_triage`; add the package to `.factory/setup.json`, `CODING_STANDARDS.md` (commands, no. 3, 4,
  9 and 12) and `docs/stack.md`.
- The factory bot cannot write workflow files: put the CI jobs into `ci/hive.yml`. The maintainer moves the file.
- `docs/hive/README.md`: what it is, a diagram, the tables above, setup, limits (daily, so up to a day behind; the source can be
  wrong; suppliers are matched by a hand-kept list).
- README: one short section "One shared memory", marked as new and not yet connected to a chat. The full rewrite of the README around
  the Hive Mind is a later job. `GLOSSARY.md`: entity, fact, known at, valid from, shared memory; "trust tier" now covers both places.

## Testing Decisions

A good test here checks what a person or the next program gets: the exact facts stored, the printed answer, the JSON, the exit code. It doesn't check private helpers. Expected values are exact (`CODING_STANDARDS.md`, rule 10).

Seams, highest first:

1. **The two entry points, sync and ask,** with sources read from committed data, an in-memory store and a fixed clock. The main seam. It covers loading, trust tiers, as-of, supplier names, personal data, inert text, exit codes and the answers of Appendix B.
2. **The database,** only for what memory can't show: grants, triggers, refused roles, applying the files twice, the "newest fact" rule in SQL, and the consistency check against the real `cve.current_findings`.
3. **The scripts in `ops/`** with a fake `docker`, checking output, exit code and recorded arguments, started from the existing shell suite.

Prior art: in `doc_triage`, the in-memory store, the sample-documents script and the Postgres role tests; in `cve_triage`, the tests of the explain tool, the finding state and the trust tiers; the shell suites in `ops/tests/`.

Failing first:

- Every loader: one test per row of the table in section 2, with exact facts.
- Loading twice adds 0 rows. A changed CVSS adds one fact and keeps the old one.
- As of: CVE-2025-22226 on `srv-virt-01` is P2 as of 2026-12-22 13:00 UTC and P1 as of 2026-12-22 17:00 UTC.
- Tier: analysis 188 (CVE-2024-40711 on `bkp-01`) is `unconfirmed` as of 2026-12-22 17:00 UTC and `approved` as of 17:15 UTC.
- A retired finding, a finding assessed again after it was retired, and one with a `reopened` event all equal `cve.current_findings`.
- Rejected guard result and an action with a URL: neither text appears in any fact.
- No technician name of the 16 documents and no Telegram user id appears in any table of the memory.
- Supplier alias, different spelling of case, unknown name.
- HTML, Markdown and a line break in a title and in a decision note are printed inert.
- Postgres, 0 skipped: append-only; `hive_reader` cannot write; `hive_source_reader` cannot write and cannot read
  `docs.documents.body`, `docs.proposals.answer` or `docs.decisions.telegram_user_id`; owner refused; all files applied twice; a
  deliberately changed fact makes the consistency check fail.
- One source down: the others load, exit code 1, `ask` shows the old sync time.
- Shell: the new job, `create-hive-db.sh`.

## Out of Scope

No MCP server, no chat, no graph database, no embeddings or semantic search, no writing of new knowledge, no change to how the three
automations decide, no dashboard change, no bank estate.

## Acceptance

- All checks green, Postgres tests with 0 skipped. No change under `agents/*/src/`, `db/init/`, `db/migrations/`, `db/news/` and
  `db/docs/`.
- The sample prints the answers of Appendix B.

After the merge, on the server: first sync with the consistency check passed, `ask asset ra-gw-01` and one `--as-of` question answered
from the live data, a second sync that adds 0 facts, and the first timer run.

## Further Notes

- **For the factory job:** the checks have no network. If no Postgres or Docker is available in the job, say so in the report. CI then has to show the Postgres tests with 0 skipped and the image build.
- **For the maintainer, before the merge:** move `ci/hive.yml` to the workflow folder, so that these jobs run on the pull request.
- **For the maintainer, on the server:** set the new values in `.env`, run `ops/create-hive-db.sh`, do a dry run, then the first sync, and install the timers.
- The numbers in Appendix B are fixed. If the sample gives another answer, the code is wrong, not the table.

### Appendix A: `hive/suppliers.yaml` (verbatim)

```yaml
# Suppliers of the fictional plant (Musterwerk GmbH, synthetic). Every company here is made up.
# A name matches if it equals `name` or an alias, ignoring case and repeated spaces.
version: 1
suppliers:
  - {id: nordhang, name: Nordhang Press Systems, aliases: []}
  - {id: auental, name: Auental Automation, aliases: []}
  - {id: lindtal, name: Lindtal Remote Services, aliases: []}
  - {id: kelvaro, name: Kelvaro Instruments, aliases: [Kelvaro Messtechnik]}
  - {id: brunnfeld, name: Brunnfeld Energy Service, aliases: []}
  - {id: tannau, name: Tannau Packaging Machines, aliases: [Tannau Verpackungsmaschinen]}
```

### Appendix B: questions with known answers (sample data)

Counts were taken from `dashboard/seed/plant.jsonl` on 2026-12-24.

| # | Question | The answer must contain |
|---|---|---|
| 1 | `ask asset ra-gw-01` | 10 P1, 1 P2, 6 P3, 1 P4 open; the notice d03 from Lindtal Remote Services; the made-up news item on CVE-2024-39570 |
| 2 | `ask cve CVE-2024-39570` | P1 on `ra-gw-01` from `cve.analyses#171`, tier `unconfirmed`; document d03; the news item |
| 3 | `ask supplier lindtal` | documents d03 and d12; assets `ra-gw-01` and `mes-01`; 10 open P1 on `ra-gw-01`, none on `mes-01` |
| 4 | `ask asset plc-press-01` | 1 P1 (CVE-2024-5535, `cve.analyses#220`); documents d01 and d07, but not d16 (type `other`: document triage stores no assets for it); access granted to Nordhang Press Systems for 2027-01-19 09:00 to 11:00, tier `approved` |
| 5 | `ask supplier tannau` | d11 with next step `decline`, rejected by the operator; no access granted |
| 6 | `ask cve CVE-2025-22226 --as-of 2026-12-22T13:00Z` | P2 on `srv-virt-01`, `cve.analyses#254` |
| 7 | `ask cve CVE-2025-22226` | P1 on `srv-virt-01`, `cve.analyses#1174` |
| 8 | `ask cve CVE-2026-144371` | risk accepted on `scada-01` by "demo: plant manager" until 2027-01-16, marked synthetic, with the hint to `cve_triage.explain` |
| 9 | `ask asset fw-ot-01 --tier source,approved` | only confirmed facts, and the number of hidden ones |
| 10 | `ask asset pump-99` | "not found in the memory", exit code 3 |

### Details settled while writing this spec

These fill gaps in the brief above. If one seems to contradict the brief, the brief wins. The one exception is "Several sessions", which narrows the "newest fact" rule on purpose.

**Facts**

- **Several sessions.** Two released sessions of the same supplier on the same asset have the same subject, predicate and object. The "newest fact" rule alone would hide the earlier one, even if it is still ahead. So for `access_granted` the newest fact is taken per release, and all released sessions stay visible. Test it with two sessions.
- **Sources that change in place.** `cve.cves` and the inventory overwrite their rows, and `updated_at` moves even if nothing changed. For these two, a fact is added only if its statement, value or validity dates differ from the newest stored fact of the same source row. `known_at` is part of `content_hash`, so a value that changes and later changes back is stored as a new fact. Test both: a new `updated_at` with the same content adds nothing; A, B, A gives three facts.
- **Fact id.** `hive.facts` also has a `bigserial` id. It breaks a tie that is left after `known_at` and the number in `source_ref`.
- **Open or retired.** A pair is retired if its newest `finding_state` is `retired` and that run id is higher than the run id of its newest analysis. This is the rule of `cve.findings_as_of`.
- **Approval of an analysis.** Its own predicate, `analysis_approved`, from cve to asset, with the analysis id in the value. The tier looks at all approvals known at that time, not only the newest one of the pair.
- **Documents.** One `has_properties` fact per document, with the proposal as source row; the document row if there is no proposal. Every fact taken from a proposal names `docs.proposals#<id>`, so an approval of that proposal covers it.
- **`origin` for documents.** Assets and CVE ids are found by code: `code`. Type, sender and next step rest on a model answer: `model`. With a rejected answer or the model off, the next step `manual` is set by code: `code`.
- **`access_granted`.** Source row is `docs.releases#<id>`, `known_at` is the release time, `origin` is `model`, because the times were read by the model. A release exists only for an approved proposal, so its tier is `approved`. One fact per asset. The session times are local time in Europe/Berlin.
- **Sender.** `sender` for an advisory, `company` for an access request. If there is none, there is no `sent_by` fact. A value that contains the technician's name from the same proposal is not loaded.
- **End of a risk acceptance.** The source has a date, and the acceptance holds through that day. The value keeps the date; `valid_until` is the end of that day in Europe/Berlin.

**Suppliers**

- **A new alias later.** Adding an alias gives an old document a new `sent_by` fact. For `sent_by` the newest fact is taken per document, and for `access_granted` per release and asset, so the document moves to the right supplier and doesn't appear under both.

**Sync**

- **Order.** Inventory, documents, CVE, news. The CVE data needs the CVE ids that documents name; news items name only CVEs already in the memory. News items are read in full each time, so an item gets its link when its CVE arrives later.
- **Consistency check.** It runs in the still open `REPEATABLE READ` transaction on the plant database, after the insert. If it fails, the facts stay (they are append-only and each one matches its source row), the run is `failed`, the exit code is 1, and the CVE source doesn't count as successfully synced. If the plant database didn't answer, the check is recorded as not run.
- **Status per source.** `hive.runs` stores for each source whether it loaded, so that `ask` can show the last successful sync per source.
- **Not configured.** The job skips if `HIVE_WRITER_PASSWORD` or `HIVE_SOURCE_PASSWORD` is empty. The kill switch is checked first, and `--force` does not override missing settings. The timer is a unit in `ops/systemd/`, like the others.

**Reading**

- **Times.** `--as-of` and `--since` need a time zone (`Z` or an offset). Without one: a clear error, exit code 2.
- **What `--as-of` can't show.** `cve.cves` and the inventory keep no history. So CVSS, KEV and asset properties are known only from the first sync that saw them. Name this in the docs.
- **Removed assets.** An asset that leaves the inventory keeps its last known properties in the memory. Name this limit in the docs, too.
- **File names** can contain a person's name. They are loaded as section 2 says; name this limit in the docs.

**Running it**

- **Source reader.** One role name and password for all three databases. It also gets `CONNECT` on the docs and news databases, because `PUBLIC` has lost it there. `cve.findings_as_of` runs with the caller's rights, so the role needs the columns behind the view, as in `docs_findings_reader.sql`.
- **Inventory.** Mounted read-only, always the plant file, as for `doc-triage`.
- **URL rule and inert text.** The image contains only `hive`. Copy the URL pattern and the escaping function with a note where they come from, as `doc_triage` does, and test that the copies behave like the originals.
- **Sample.** `tests/sample_hive.py` needs the `doc_triage` package to build the proposals. Add it as a development dependency by path; the image installs without it. Each document is read at 08:00 on its own date, as in the eval. The times of the two decisions are made up and lie before the fixed clock; d07 is approved before its session starts.
- **Test databases.** Own variables for the memory and for the three source databases, listed in `CODING_STANDARDS.md` no. 9. CI sets all of them.
