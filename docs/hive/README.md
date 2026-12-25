# One shared memory (Hive Mind 1, PROJ-16)

The CVE triage, the document triage, the news digest and the plant's inventory each know a part. The shared memory puts
those parts together: one place that answers "what do we know about this asset?", with the source and the trust tier on
every line. New here? Start with [the main ideas](concept.md) or the [case study](case-study.md).

**State:** on the server since Dec 24, 2026. It has a command line and an [MCP server](mcp.md), which also runs
since that day. Two clients use it: a coding assistant and a chat (Open WebUI with Claude Haiku 5.5). Their questions and the
answers go to the model provider. The sixth question, `briefing`, and its first client among the agents, the
[document triage](../doc-triage/README.md#what-the-shared-memory-knows), are built (PROJ-19) and not yet on the server.

```mermaid
flowchart LR
  I[inventory file] --> S
  D[(document triage)] --> S
  C[(CVE triage)] --> S
  N[(news digest)] --> S
  S[sync, daily<br/>no model] -->|append only| H[(hive.facts)]
  H --> A[ask<br/>overview · asset · cve<br/>supplier · changes · briefing]
  H --> M[MCP server<br/>the same questions, read-only]
  M -->|briefing| D
  C -.->|consistency check| S
```

- **The three databases stay the systems of record.** The memory only reads them. It stores facts with a pointer back to the
  source row, not copies of documents.
- **No model call and no embeddings.** Code decides what belongs together and how far to trust it.
- **Plant estate only.**

| Program | Runs | What |
|---|---|---|
| `python -m hive.sync` | Job `hive-sync-daily`, every day 07:05 Europe/Berlin, before the document triage | Loads new facts, then runs the consistency check |
| `python -m hive.ask` | By hand | Answers six questions. It can only read |
| `python -m hive.mcp_server` | While it is switched on (`ops/hive-mcp.sh up`) | Answers the same questions over MCP: [mcp.md](mcp.md) |

## Ask

```bash
docker compose run --rm -T hive-ask overview
docker compose run --rm -T hive-ask asset ra-gw-01
docker compose run --rm -T hive-ask cve CVE-2024-39570 --as-of 2026-12-22T13:00Z
docker compose run --rm -T hive-ask supplier lindtal --tier source,approved
docker compose run --rm -T hive-ask changes --since 2027-01-18T00:00+01:00 --json
docker compose run --rm -T hive-ask briefing --asset plc-press-01 --supplier auental \
  --from 2027-01-19T10:00+01:00 --to 2027-01-19T12:00+01:00
```

| Question | Answer |
|---|---|
| `overview` | Where to start: open findings per priority, how many open P1 are in CISA KEV and how many the model raised, every asset with its counts (most open P1 first), 30 open P1 with CVSS and KEV date, the suppliers with their ids |
| `asset <id>` | Properties, findings, risk decisions, documents that name it, remote access granted, news on its open CVEs |
| `cve <id>` | Score and KEV date, findings per asset, risk decisions, approved analyses, documents, news |
| `supplier <id or name>` | Its documents, remote access granted, the assets it touches with their open P1 |
| `changes --since <time>` | What the sources recorded since then |
| `briefing --asset <id>` | The facts for one decision: open P1, open findings in CISA KEV, remote access already approved in the time given, earlier requests of the supplier, earlier documents on the same CVEs, and the counts of the remote access server |

- **A briefing gives facts, not advice.** `--asset` and `--cve` may be repeated, at most 10 each. `--supplier`, `--cve` and
  `--from` with `--to` are optional; without them that part says "not asked". An asset the memory doesn't know is named, and only
  if it knows none of them is the exit code 3. Two sessions that touch (one ends when the other starts) don't overlap.
- **A line with a count** has no source row of its own. It says how many findings are unconfirmed and names the most urgent one
  with its row.
- **The remote access server** is the asset `ra-gw-01`, a fixed value in the code: the inventory has no field for it.
- **Known exploited first:** the open P1 in `overview` are ordered by KEV date (newest first), then the higher CVSS, then the
  newest assessment, then CVE and asset id. If CVSS and KEV date are not known at that time or hidden by the filter, the line
  says so, and that P1 comes last.
- **Why it is urgent:** every open P1 and P2 that is shown has a `why` line, with the reason of exactly that assessment:

  ```text
  - P1 CVE-2025-22226 on srv-virt-01, open (rule P1, guard passed): … [cve.analyses#1174, unconfirmed]
    - why: rule P1: CVE is in CISA KEV (known exploited); guard: agrees with rule floor [cve.analyses#1174, source]
  ```

  The reason is `source`, because code wrote it, also where a model wrote the assessment. If the model raised or lowered the
  priority, the line says so and from which one. The model's reasoning is not in the memory: the dashboard shows it for the
  latest assessment, `python -m cve_triage.explain` shows state and history. Without a stored reason the line says that. P3, P4
  and retired findings have their reason only in `--json`.
- **`--as-of <time>`** answers with what was known at that time. Times need a time zone (`Z` or an offset).
- **`--tier <list>`** shows only facts of these trust tiers. The newest facts are chosen first and filtered second, so an old
  confirmed state never looks like the current one. The answer says how many facts it hides. A fact that is only reached
  through a hidden one is hidden as well.
- **`--json`** gives everything, for a briefing without line breaks; the Markdown shortens long lists to every P1 and 10 others, and `overview` to 30 P1. Text from outside is kept apart
  there under `untrusted_text`.
- **Text from outside is printed inert:** no links, no formatting.
- Every answer starts with the last successful sync per source, and warns if one is older than 26 hours.

| Exit code of `ask` | Meaning |
|---|---|
| 0 | Answered |
| 1 | Settings or role refused, or no database |
| 2 | Wrong arguments, such as a time without a time zone |
| 3 | Not in the memory |

## What it stores

| Source | Facts |
|---|---|
| Inventory file | asset `has_properties` (role, zone, security zone, Purdue level, criticality, owner, safety impact, compensating controls, patch window, vendor approval, installed products) |
| `cve.analyses` | cve `assessed_on` asset (final and rule priority, route, guard result, needs review, deferred, run id, recommended action); cve `priority_reason` asset (the reason of the rule and what the guard did, both written by code), if one is stored |
| `cve.finding_events` | cve `finding_state` asset (retired or reopened), cve `risk_decision` asset (accepted or revoked, with end date), cve `analysis_approved` asset |
| `cve.cves` | cve `has_properties` (CVSS, severity, KEV date), only for CVEs that another fact names |
| `docs.documents`, `docs.proposals` | document `has_properties` (type, file name, hash, next step, rule), `sent_by` supplier, `names` asset, `names` cve |
| `docs.decisions` | document `decided` (approve or reject) |
| `docs.releases` | supplier `access_granted` asset, with start and end of the session |
| `news.items` | news item `has_properties` (source, title, address, published), `names` cve if the memory knows it |

Every fact has two kinds of time: **valid from / until** (when it is true in the plant, if stated) and **known at** (when the
source recorded it). `--as-of` uses known at.

### Trust tiers

The tier is worked out when a question is asked, never stored:

| Tier | When |
|---|---|
| `source` | Written by code: rule-only analysis, the reason of a priority, inventory, CVE and KEV data, an id found by code in a text |
| `approved` | Written by a person, e.g. a risk decision; or written by a model, and a person approved that analysis or proposal |
| `unconfirmed` | Written by a model, not approved (or rejected) |

`source` means "the source says so", not "true". For analyses the tiers are those of `cve.analysis_tiers`.

### Left out on purpose

- **Text:** full documents, quotes, NVD descriptions, news excerpts, prompts and raw model answers. Also the one-sentence
  summaries, because a summary can name a technician.
- **Rejected model answers.** The fact shows the rule priority and "guard rejected"; the reason names only the kind of the
  problem, such as "identity mismatch".
- **What the guard quotes from a model or a parser:** names of cited fields, a control that the asset doesn't have, error texts.
  They are cut off before the reason is stored.
- **The model's reasoning** behind a priority.
- **Recommended actions with a web address,** as in the CVE triage.
- **People from documents.** No technician's name and no Telegram id; a decision on a document says "operator". If the company
  field of an approved access request also contains the technician's name, the access is listed under the supplier
  `withheld`. The person who signed a risk decision is shown.

### Suppliers

`hive/suppliers.yaml` is a list kept by hand. A name matches exactly (case and repeated spaces don't matter) or not at all:
no similar names, no model. An unknown name is stored under a key of its own and marked "unmatched"; the sync log lists it.
To join it, add an alias, build the image again and let the sync run: the document then moves to the right supplier.

## The sync

1. Inventory, documents, CVE, news, in this order. Each database is read in one read-only snapshot, and each source is stored
   in one step. If one source fails, the others still load.
2. Only new content is added. A second run adds nothing.
3. **Consistency check:** priority and open or retired of every (CVE, asset) pair must equal `cve.current_findings`. A difference
   fails the run and names the first ten pairs. The facts stay, since they can't be deleted.

| Exit code of the job | Meaning |
|---|---|
| 0 | All sources loaded, check passed |
| 1 | Settings or role refused, a source failed, or the check found a difference |

1 triggers the failure alert. `hive.runs` keeps the counts and the error per run.

**If the check fails:** compare the named pairs with `python -m cve_triage.explain`. The CVE database is right, the memory is
wrong. Find the cause before you use the answers; the memory can be built again from its sources at any time (new
`HIVE_DB`, script, sync), but then loses the older states of CVSS, KEV and asset properties.

## Setup on the server

The databases of the plant, the document triage and the news digest must exist.

```bash
cd /opt/agent-ops && git pull
# In .env: the HIVE_* values; three different passwords from: openssl rand -hex 24
ops/create-hive-db.sh                              # database, schema, three roles; safe to run twice
docker compose build hive                          # one image for all three services
docker compose run --rm -T hive                    # dry run: counts per source, writes nothing
docker compose run --rm -T hive python -m hive.sync
sudo ops/install-timers.sh                         # adds the timer
ops/schedule.sh on                                 # switches on all scheduled jobs of this repo
```

- **While `HIVE_WRITER_PASSWORD` or `HIVE_SOURCE_PASSWORD` is empty,** the job skips with `reason=not-configured`.
- **To change a password,** edit `.env` and run `ops/create-hive-db.sh` again.
- **The inventory is always the plant,** whatever `CVE_INVENTORY` says.

| Setting | Default |
|---|---|
| `HIVE_DB` | `agent_ops_hive` |
| `HIVE_WRITER_USER`, `HIVE_READER_USER`, `HIVE_SOURCE_USER` | `hive_writer`, `hive_reader`, `hive_source_reader` |
| `HIVE_WRITER_PASSWORD`, `HIVE_READER_PASSWORD`, `HIVE_SOURCE_PASSWORD` | empty |

### Roles

| Role | May | May not |
|---|---|---|
| `hive_writer` | Read the memory; insert runs, entities and facts; update the bookkeeping of a run | Change or delete a fact |
| `hive_reader` | Read the memory, in read-only transactions of at most 5 seconds | Write anything |
| `hive_source_reader` | Read the needed columns in the three source databases | Write anything, open the memory, read document text, raw model answers or Telegram ids |

- Facts are append-only twice: by grants and by triggers, which also stop the owner.
- All programs check their role at the start and refuse the owner or a role with other rights. `ask` and the MCP server do not
  get the other two passwords.
- `docs.proposals.facts` and `cve.analyses.evidence` are single JSON columns, so the source role can read all of them, also the
  technician's name. The sync picks single keys.

## Limits

- **Up to a day behind.** It is a daily copy, made at 07:05: an approval of today is known tomorrow. For what holds right now, ask the source; whether a risk acceptance still
  holds is only decided by `cve_triage.explain`, and the answer names that command.
- **The source can be wrong.** A document that names an asset is a claim of its sender. Nobody checks who wrote it.
- **The supplier list is kept by hand.** Removing an alias later doesn't move documents back.
- **`--as-of` can't show older CVSS, KEV or asset properties** than the first sync that saw them: those sources keep no
  history.
- **An asset that leaves the inventory** keeps its last known properties, and `overview` still lists it.
- **File names can contain a person's name.** They are stored as they are.
- **Documents of type "other", with a rejected answer or with the model off** give only the document and the next step
  `manual`: the document triage stores no assets, CVE ids or sender for them.

## Development

From `hive/`:

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q
uv run python tests/sample_hive.py       # sync and questions on the sample data in this repo, without a database
uv run python tests/sample_mcp.py        # the same data through the MCP server and a client
```

Postgres tests are skipped unless all four variables are set. They need a superuser, `psql` and four **throwaway** databases
on one server, which they empty:

| Variable | Applied before |
|---|---|
| `TEST_HIVE_DATABASE_URL` | `db/hive/` |
| `TEST_HIVE_CVE_DATABASE_URL` | `db/init/`, `db/migrations/` |
| `TEST_HIVE_DOCS_DATABASE_URL` | `db/docs/` |
| `TEST_HIVE_NEWS_DATABASE_URL` | `db/news/` |

The exact commands are in the CI job `hive-test-postgres`. The tests also apply `db/hive/` and
`db/roles/hive_source_reader_*.sql` themselves, twice.
