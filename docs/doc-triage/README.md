# Document triage (automation #3, PROJ-15)

A job reads incoming documents every weekday morning and proposes one next step for each. The operator gets one
Telegram message per document with the facts, the quotes they come from, the rule and a finished draft, and taps
**Approve** or **Reject**. Nothing is released before that tap.

**State:** on the server since 2026-12-23. That day one proposal was approved and one rejected from the inbox to the audit.
The eval passed on the second run ([evals](evals.md#results)). All documents are made up.

## What it does

| Program | Runs | What |
|---|---|---|
| `python -m doc_triage.run` | Job `docs-triage-daily`, Monday to Friday 07:15 Europe/Berlin | Reads new documents, stores and sends one proposal each. It cannot approve |
| `python -m doc_triage.approver` | All the time, started by hand | Takes the taps, stores decision and release, sends the approved draft |
| `python -m doc_triage.audit <id>` | By hand | Prints the history of one proposal |

```
load → extract → guard → decide → render → store → deliver        one graph and one trace per document
```

The model only reads: one call per document. Code checks its answer, matches the assets, chooses the next step and
writes the draft. After approval the operator gets the draft as a file and sends it themselves. Nothing goes to a
supplier or another system.

### Intake

- `.txt` and `.md` files directly in `DOCS_INBOX`, UTF-8, at most 20,000 characters. Empty files, symlinks, subfolders and
  other file types are refused. Hidden files are skipped.
- A refused file is listed with its reason in `docs.runs` and in the log. **It is not sent to Telegram**, so look at the
  log if a document has no proposal.
- A document is known by the SHA-256 of its content and never triaged twice, whatever its name.

### Guard

An answer is rejected if

- the document id differs, or a limit is exceeded (summary 220, value 200, quote 400 characters),
- a quote is not in the document, word for word (line breaks don't matter),
- the name of the sender, company or person is not in its own quote,
- date or time of `start` or `end` is not in its quote, or the end is not after the start,
- the summary contains a link, or a CVE id or number that is not in the document,
- facts of the other document type are filled in.

A rejected or failed answer is never shown. The proposal then says "handle by hand" and "model output rejected"; the raw
answer is kept in `docs.proposals` for audit only.

One thing is corrected before the check: if the model puts its whole answer into an extra object (`{"answer": {...}}`), only
that envelope is removed. The content is never changed.

### Next step

The first rule that matches wins:

| Document | Condition | Next step |
|---|---|---|
| Other, or rejected answer | | handle by hand |
| Advisory | No asset of the plant is named | no action |
| Advisory | An asset is named | ticket |
| Access request | Permanent access, or not through the plant's remote access server | decline |
| Access request | Company, person's name, purpose, start, end or asset missing, way in not stated, over 8 hours, or start in the past | ask |
| Access request | Otherwise | grant |

- **Assets** are matched by host id, inventory keyword or product name as a whole word. CVE ids are found by pattern in the
  text, never taken from the model.
- **"One of our technicians" is not a name.** A person needs at least two words, the first and last with a capital letter.
- **The triage sets no priority** and never says that a version is affected. A ticket shows the priority stored by the CVE
  agent and the installed version next to the quoted affected versions.
- **"Findings not checked"** means the plant database did not answer or its role is not set up. It is not good news.

### Approval

A tap counts only if

1. it comes from `DOCS_APPROVER_ID` in `DOCS_APPROVER_CHAT_ID`,
2. its hash belongs to the stored proposal, and the proposal still matches that hash,
3. the proposal is at most 7 days old and has no decision yet,
4. for an approved `grant`: the session has not started yet. Otherwise the answer is "Session start has passed. Please
   reject."

Anything else releases nothing and is stored as an event. The database checks again: a release without an approval with
the same hash is refused by a trigger.

- **Approve:** the draft arrives as a file marked "Approved". The operator sends it.
- **Reject:** nothing is released. Reply to the message within 7 days to store a reason; the first reply counts.
- **Wrong proposal:** reject it with a reason and handle the document by hand. There is no change button.
- **No reaction to a tap:** Telegram keeps taps for at most 24 hours. If the approver was down longer, tap again.
- **After 7 days** a proposal can no longer be decided. Handle the document by hand.

## Settings

In `.env` (see `.env.example`). LangSmith and the Anthropic key are shared with the other agents.

| Setting | Default | |
|---|---|---|
| `DOCS_AGENT_PASSWORD`, `DOCS_BOT_TOKEN`, `DOCS_APPROVER_CHAT_ID`, `DOCS_INBOX` | empty | While one is empty, the job skips with `reason=not-configured` |
| `DOCS_APPROVER_PASSWORD`, `DOCS_APPROVER_ID` | empty | Also needed by the approver |
| `DOCS_FINDINGS_PASSWORD` | empty | Without it proposals say "findings not checked" |
| `DOCS_DB`, `DOCS_AGENT_USER`, `DOCS_APPROVER_USER`, `DOCS_FINDINGS_USER` | `agent_ops_docs`, `docs_agent`, `docs_approver`, `docs_findings_reader` | Own database, three roles |
| `DOCS_LLM` | `on` | `off`: no model call, every document goes to "handle by hand" |
| `DOCS_LLM_MODEL` | `claude-haiku-5-5` | |

- **`DOCS_BOT_TOKEN` needs a second bot.** Only one program can read a bot's updates.
- **`DOCS_INBOX`** is an absolute path on the host. It is mounted read-only; the files must be readable for uid 10001.
- **The inventory is always the plant**, whatever `CVE_INVENTORY` says.

## Setup on the server

```bash
cd /opt/agent-ops && git pull
# Create the second bot with @BotFather and send it a message, so that it may write to you.
# In .env: the DOCS_* values; three different passwords from: openssl rand -hex 24
ops/create-docs-db.sh                              # database, schema, three roles; safe to run twice
docker compose build doc-triage                    # one image for both services
docker compose run --rm -T doc-triage              # dry run: prints the proposals, stores and sends nothing
sudo ops/install-timers.sh                         # adds the timer
ops/schedule.sh on                                 # switches on all scheduled jobs of this repo
ops/doc-approver.sh up
```

- A dry run reads the database and, unless `DOCS_LLM=off`, sends the new documents to the model. It leaves no trace.
- To change a password, edit `.env`, run `ops/create-docs-db.sh` again and restart the approver (`down`, `up`).

### The approver and the kill switch

- `ops/doc-approver.sh up | down | status`. `up` refuses while `AGENT_OPS_SCHEDULE` is not `on` and names missing settings.
- `ops/schedule.sh off` sets the switch and stops the approver. If the stop fails, it says so and exits with 1.
- `ops/schedule.sh on` does not start it: run `up`.
- It restarts by itself after a crash or reboot, but not after a stop.
- **Editing `AGENT_OPS_SCHEDULE` in `.env` by hand does not stop it.** Use `ops/schedule.sh off`.

## Delivery

Document, proposal and message are stored in one step before anything is sent. First both files go out, then the message
with the buttons, so the operator can only tap once everything has arrived. If sending fails, every later run tries again,
without a model call, until the message is 7 days old. A repeated file is possible.

The approver also stores first. If it stops before the draft is sent or the message is edited, it does the rest when it
starts again.

| Exit code of the job | Meaning |
|---|---|
| 0 | Done, also with an empty inbox |
| 1 | Settings or role refused, or a document could not be processed. The next run tries that document again |
| 3 | Stored, but at least one message was not delivered |

1 and 3 trigger the failure alert.

## Database

`db/docs/001_schema.sql` and `002_roles.sql`, in their own database. `db/roles/docs_findings_reader.sql` goes to the plant
database.

| Role | May | May not |
|---|---|---|
| `docs_agent` | Read all; insert runs, documents, proposals, notifications; update run status and delivery columns | Insert a decision, a release or an event |
| `docs_approver` | Read proposals, decisions, releases, events, notifications; insert decisions, releases, events | Insert a proposal or document, update anything |
| `docs_findings_reader` | Read the needed columns of the current findings in the plant database | Write anything |

- Documents, proposals, decisions, releases and events are append-only twice: by grants and by triggers.
- Both programs check their role at the start and refuse the owner or a role with other rights.
- One decision per proposal, by a unique key.

**Who approved it?** The history shows document, facts, guard result, rule, proposal, decision, release and trace id:

```bash
docker compose run --rm -T doc-triage python -m doc_triage.audit 12
```

## What leaves the host

| Destination | What it receives |
|---|---|
| Anthropic | Per new document: a short id and the full text |
| LangSmith, if tracing is on | The same, the answer, and each step: matched assets with zone, owner, patch window and installed version, findings, draft and message. Tag `doc-triage` |
| Telegram (approval bot) | The message, the document, the draft; after approval the draft again |

The documents and the plant are made up. With real ones, all of this would be sent.

## Limits

- **A request that gives a start date without a time** is usually rejected by the guard and handled by hand, also if the rules
  would decline it (eval case d10).
- **Only the fields for names, dates and times are compared with their quote.** Product, purpose, versions, fix,
  "permanent" and the way in are only shown next to it: read the quote.
- **The name check knows capital letters, not people.** German nouns pass, for example "Ein Techniker". So does an invented
  name in a document.
- **Nobody checks who wrote a document.** Before you send a grant, confirm the request with the supplier through a known
  contact.
- Times with a time zone in the quote ("09:00 UTC") are not converted; all times are read as local time. Look at the quote.
- Number words ("three systems") in the summary are not checked.
- An asset counts if its name appears anywhere in the document, also in "X is not affected".
- One approver, one chat. PDF and e-mail are not read.

## Development

```bash
cd agents/doc_triage
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q
uv run python tests/sample_documents.py            # dry run over the 16 eval documents, offline, fake model
uv run python tests/sample_documents.py --full     # with every message and draft
```

The Postgres tests need `psql` and two throwaway databases, used as superuser:

- `TEST_DOCS_DATABASE_URL`: both files in `db/docs/` applied.
- `TEST_DOCS_ESTATE_DATABASE_URL`: `db/init/`, all migrations and `db/roles/docs_findings_reader.sql` applied.

The exact commands are in the CI file `doc-triage.yml` (job `docs-test-postgres`). The scripts are tested by `bash ops/tests/test_run_job.sh`.
