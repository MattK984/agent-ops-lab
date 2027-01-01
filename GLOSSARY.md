# agent-ops-lab

AI automations for settings where mistakes are expensive. Automation #1 triages CVEs against a synthetic asset estate (a fictional plant, the lead demo, or a fictional bank, the frozen eval estate) and tells the operator what needs attention.

## Outgoing messages

**P1 alert**:
The daily Telegram message to the operator, sent only when a run has new or changed P1s; carries the run digest as an attachment.
_Avoid_: daily message, notification (as a synonym), report

**Run digest**:
The markdown summary of one triage run, grouped by priority and host.
_Avoid_: report, daily digest

**Weekly digest**:
The Monday summary of open findings, the risk acceptances that need a new decision and the week's numbers, sent to the operator with its markdown file.
_Avoid_: weekly report, weekly alert

**News digest**:
The Monday message with at most 8 items on OT security and industrial AI, sent with its full markdown file (automation #2). See docs/news-digest/README.md.
_Avoid_: weekly digest (that is the CVE summary), newsletter

**Watch report**:
The Monday message that says "nothing to do" or names what went wrong in the unattended jobs, the news digest, the eval, the guard and the outbound proxy, with its markdown file. Sent every week; no report means that the watch itself is broken. See docs/watch.md.
_Avoid_: weekly digest (that is the CVE summary), monitoring, health check

**Failure alert**:
The plain message the host sends when a scheduled job fails or cannot start.
_Avoid_: error notification

**Notification**:
One stored outgoing message (a P1 alert, a weekly digest, a watch report, a news digest or a proposal) that is pending, sent or given up.
_Avoid_: message, outbox entry

**Action**:
An effect outside the system beyond informing the operator, such as writing to another system or contacting a third party; requires human approval. Notifications to the operator are not actions.
_Avoid_: side effect

## Weekly watch

**Signal**:
One line about the past week that the host collects for the watch (`ops/watch-signals.sh`): the commit, a line of the job log, a point of the news digest, a blocked call. Untrusted text for the watch.
_Avoid_: event, metric, log line (that is only one kind)

**Slot**:
One planned start of a scheduled job, for example "docs-triage-daily, Tue 07:15". It owns the lines of the job log until the next slot of the same job.
_Avoid_: run (a slot can have none or several), schedule

**Limits**:
The worst numbers of earlier eval runs that still count as normal, in `evals/data/watch-limits.yaml` with their source. A number above its limit is confirmed by a second run.
_Avoid_: threshold, baseline, pass mark (that is fixed before a first run)

## Backup

See docs/backup.md.

**Backup**:
One encrypted file per day, `agent-ops-<UTC time>.tar.age`, with every database and all roles. Without `.partial` in its name it is always complete.
_Avoid_: dump (that is one database in it), snapshot, archive (that is the decrypted content)

**Fingerprint (backup)**:
The number of rows of a table and a sum of row hashes. Two tables with the same fingerprint have the same content.
_Avoid_: fingerprint (alone: in the CVE triage that is the stored state of a pair that decides about a new assessment), checksum (that is the SHA-256 of the whole file)

**Copy outside**:
The same backup file on a second computer that fetches it. The server has no login there.
_Avoid_: replica, mirror, upload

**Restore test**:
A backup goes into a throwaway Postgres, and its fingerprints are compared with those taken during the backup (`ops/restore-test.sh`). Different from the real restore, a written procedure for a person.
_Avoid_: restore (alone), verification

## Estates

**Estate**:
One inventory file with its own database. Today: bank and plant, both fictional. See docs/cve-triage/plant-estate.md.
_Avoid_: tenant, environment, site

**Sector**:
The top-level inventory key `sector`. `ot` selects the plant profile (prompt, host facts, guard check); absent means the bank profile.
_Avoid_: industry, mode

**Patch bundle**:
A product whose flaws the vendor fixes in one cumulative update (inventory key `patch_bundle`). Its flaws outside KEV with a known CVSS below 9.0 are reported as one change per host.
_Avoid_: patch group, rollup

**Bundled finding**:
An open finding that a patch bundle fixes (`route = 'bundle'`). Counted apart from the findings handled one by one.
_Avoid_: grouped finding, Windows finding

**Sample data**:
The committed export of a real agent run on the fictional plant (`dashboard/seed/plant.jsonl`) plus a few made-up rows (`demo.jsonl`). The dashboard shows it without a database and says so in its header.
_Avoid_: test data, mock data, demo database

**Baseline scan**:
A one-time run that reads the known CVEs of the inventory's products, not only a time window (`TRIAGE_BASELINE=on`).
_Avoid_: full scan, initial import, vulnerability scan (no real machine is scanned)

**Contain**:
A step that reduces exposure without changing the asset: block a port, isolate it, switch off remote access. For a plant, P1 means contain now, then patch in the next window.
_Avoid_: fix, mitigate (as a synonym for patching)

## Triage

**Pair**:
One CVE matched to one host in the inventory; the unit that gets a priority.
_Avoid_: finding (for an unassessed match), hit

**Rule priority**:
The priority set deterministically from CVSS, KEV and host facts, before any model involvement.
_Avoid_: base priority, default priority

**Guard**:
The hard rules that check a model assessment and restore the rule priority when it breaks them, and keep a CVE in CISA KEV at P1; three more checks, and a fourth for a plant (ignored maintenance window), only flag a suspicious answer for review (see flagged row).
_Avoid_: validator, filter

**Deferred pair**:
A pair not yet assessed by the model, because it was over the per-run cap or its model call failed.
_Avoid_: skipped, pending pair

**Backlog pass**:
The second daily run that assesses deferred pairs without reading NVD.
_Avoid_: catch-up run, retry run

**Current finding**:
A pair that is not retired, with its latest analysis; what "open" means everywhere (weekly digest, deferred backlog, dashboard). Defined once in `cve.findings_as_of` / `cve.current_findings`.
_Avoid_: active finding, live finding

**Open finding**:
Same as current finding: a pair that is not retired, however old its latest analysis. Until PROJ-7 it meant "assessed in the last 30 days"; that age is now only the stale threshold of the weekly digest.
_Avoid_: open vulnerability, unresolved CVE, "assessed recently"

**Retired (finding)**:
A pair whose latest finding event is `retired` and comes after its latest analysis: the host was removed, its software moved past the fix, or the matcher is no longer sure (`needs_review`). Not a current finding; a later analysis or a `reopened` event makes it open again.
_Avoid_: closed, fixed, resolved, deleted

**Decision event**:
A finding event with `event = 'decision'`, written by a person with `python -m cve_triage.decide` as the risk owner role (no run): `risk_accepted` or `acceptance_revoked` (risk decisions, with actor, login, rationale (options, risk, control, note, synthetic, basis) and end date), or `analysis_approved` (see approval). The database refuses one from the agent. Never changes whether a pair is open or retired. See docs/cve-triage/decisions.md.
_Avoid_: approval, exception, waiver, ticket

**Risk acceptance**:
The latest decision event of a pair when its reason is `risk_accepted`: the risk is accepted by a named person until an end date (at most 365 days ahead), with a compensating control or the reason for having none, on a stored basis (latest analysis, CVSS, KEV, host hash, software, rule, guard result, model, prompt version).
_Avoid_: risk exception, sign-off, "accepted" without an end date

**Risk owner role**:
The Postgres role `cve_risk_owner`. The only login that may write decision events; used by a person who types its password each time, never by a job.
_Avoid_: approver (that is the document triage), admin, risk owner (for the role; that is the person)

**Login (of a decision)**:
The database login that wrote a finding event, stored by the database in `recorded_by`. Not the typed name (`actor`), which is only a claim. Empty for an old decision, written before migration 008.
_Avoid_: user, author, signature

**Compensating control**:
A measure the inventory lists for an asset that reduces the risk while a flaw stays open, such as a restricted management interface. The model may lower a priority only by citing one; a risk acceptance names one or says why there is none (a gap).
_Avoid_: mitigation, workaround, safeguard

**Acceptance status**:
Whether a pair's latest risk decision still holds (approvals are ignored), computed when the explain tool or the weekly digest needs it, by the same code: `valid`, `expired`, `invalidated` (KEV added, CVSS up, a later analysis raised the priority, host facts changed, compensating control removed, software changed, reopened after the decision, or the accepted priority or software was never recorded), `revoked` or `none`. Never stored.
_Avoid_: approved, compliant

**Decision ledger**:
The table `cve.decision_ledger`: a chain of ledger records that shows when an old risk decision was changed, removed, added or moved. Only the database writes it, `python -m cve_triage.ledger verify` checks it, `ops/ledger-check.sh` also against its ledger checkpoints, nothing repairs it. See docs/cve-triage/ledger.md.
_Avoid_: blockchain, audit log (that is the finding events), register

**Ledger record**:
One row of the decision ledger: a number, the id and content of one finding event (a risk decision, or a retirement or reopening of a pair that has one), the time of recording, the hash of the record before and its own hash.
_Avoid_: entry, block, decision event (that is the row it describes)

**Ledger checkpoint**:
A small signed text file outside the database: database, number and hash of the last ledger record at that moment. The job `ledger-daily` writes one when an intact ledger has new records, a second computer keeps a copy, and no program changes or deletes one. A ledger record is covered if its number is not above the newest valid ledger checkpoint.
_Avoid_: checkpoint alone where a build stage (checkpoint A/B) could be meant, snapshot, seal

**Control register**:
The file `controls.yaml`: three controls (C-15, C-03, C-07) with the requirements they relate to, the open gap of each, and the definition of seven tests. Checked by a person, line by line. See docs/cve-triage/controls.md.
_Avoid_: compliance matrix, catalogue (that is the BSI's), register alone where the decision ledger could be meant

**Evidence pack**:
One document about one finding for an auditor, as JSON and Markdown: the facts with numbered evidence, the results of the seven tests of the control register, the related requirements and what is missing. Written by `ops/evidence-pack.sh`. See docs/cve-triage/evidence.md.
_Avoid_: pack alone (that is the folder in the document intake template), audit report, certificate

**Result (of a test)**:
What one of the seven tests says about a finding: `passed`, `failed`, `missing` (the evidence is absent, too old or not readable, and this never counts as passed) or `not applicable`. `failed` wins over `missing`, and `missing` over `passed`.
_Avoid_: score, rating, compliant, acceptance status (that is one input of it)

**Control (register)**:
A rule of this system that the register describes and tests, such as "only a person accepts a risk". Different from a compensating control, which protects one asset.
_Avoid_: compensating control, measure

**Untrusted feed text**:
The third-party text of a CVE in the prompt: the NVD `description` and the KEV `kev_required_action`, under `untrusted_feed_text`. The model treats it as data and never follows instructions in it. See docs/cve-triage/trust.md.
_Avoid_: CVE facts (for this text), trusted description

**Flagged row**:
An analysis with `needs_review = true`: the guard or the cap asks a person to look at it (a raise of 2+ levels, a URL in the action, unknown cited fields, an ignored maintenance window, a rejected answer, a deferred pair). Never recalled unless approved.
_Avoid_: suspicious row, quarantined

**Trust tier**:
How far a stored statement may be trusted, derived and never stored. For an analysis: `source` (written without a model, `model = 'rule-only'`), `approved` (a model analysis named by an approval) or `unconfirmed` (any other model analysis). The shared memory uses the same three for every fact: `source` (from code), `approved` (from a person, or from a model and a person approved that analysis or proposal), `unconfirmed` (from a model, not approved). Recall uses `source` and `approved` by default (`TRIAGE_RECALL_TIERS`).
_Avoid_: trust level, confidence, verified

**Approval**:
A decision event with reason `analysis_approved`, written by a person with `python -m cve_triage.decide approve`: the named model analysis was checked and may teach recall. Final (no unapprove); not a risk decision.
_Avoid_: risk acceptance, sign-off, review (for the event)

**Recall order**:
The order of the rows recall returns (`TRIAGE_RECALL_ORDER`): `similarity` (default, most similar first) or `approved_first` (from the top `2 * k` allowed rows, approved ones first, then the rest, each group by similarity). Changes the order only, never which rows the recall rules allow.
_Avoid_: ranking, priority (for recall)

## News digest

**Source**:
One feed in `agents/news_digest/sources.yaml`, of kind `news` or `advisory`.
_Avoid_: site, channel, publisher

**Item**:
One entry of a feed, stored once by its URL key. Two news items with nearly the same title are one story: the earliest is kept, the others are named under "also".
_Avoid_: article, post, news (as a countable)

**Advisory line**:
The line that only counts the advisories per source. An advisory is listed as an item of its own only if one of its CVEs is in CISA KEV.
_Avoid_: advisory summary

**Not rated**:
An item without a usable rating: the call failed, the guard rejected the answer, the item was over the cap, or the model is off. Shown with its original title, never with the model's text.
_Avoid_: rejected item, unknown, skipped

## Document triage

These terms belong to automation #3 only. See docs/doc-triage/README.md.

**Document**:
One text file from the inbox, known by the SHA-256 of its content. It is of type advisory, access request or other.
_Avoid_: file (for the content), mail, ticket

**Proposal**:
One next step for one document, stored with its facts, rule, draft and hash before it is sent. It has no effect by itself.
_Avoid_: decision, recommendation, answer

**Approver**:
The small service that takes the taps of the one person allowed to decide (`DOCS_APPROVER_ID`) and stores the decision. Not the person, and not the job that writes the proposals.
_Avoid_: reviewer, bot

**Release**:
The stored fact that an approved draft may leave the system; the draft then goes to the operator, who sends it. The database refuses it without an approve decision with the same hash.
_Avoid_: publication, delivery, deployment

**Decision (document triage)**:
The one stored tap per proposal, approve or reject. Different from a decision event, which a person writes about a finding with `cve_triage.decide`; and approving a proposal releases a draft, while an approval in the CVE triage lets an analysis teach recall.
_Avoid_: decision event, approval (for the CVE term)

**Memory rule**:
One of three fixed rules (R1 booked, R2 known exploited, R3 rejected before) that run after the other rules and only while the step is `grant`. They can turn it into `ask` or `manual`, nothing else. See docs/doc-triage/README.md.
_Avoid_: guard (that checks the model's answer), rule floor (that is the CVE triage)

**Not asked (shared memory)**:
The memory was switched off, did not answer, or gave an answer that does not fit. The proposal is made without it and says so with the reason. Not good news.
_Avoid_: clean, nothing found

## Document intake template

These terms belong to `templates/document-intake/` only. See its [SPEC.md](templates/document-intake/SPEC.md).

**Pack**:
The one folder that describes a document type: fields, rules, steps, drafts, reference data and examples. The part a user of the template replaces. Different from the evidence pack of the CVE triage.
_Avoid_: plugin, module, configuration

**Engine**:
Everything around the pack (`src/intake/`, `db/`). It knows kinds of fields and the step `by_hand`, and no word of a pack.
_Avoid_: core, framework

**Step**:
The next step that the rules choose for one document. The pack names its steps; `by_hand` belongs to the engine and means that no draft exists and a person handles the document. On the page: "By hand".
_Avoid_: decision (that is the person's), status, action

**Answer written by hand**:
The source of an answer (`source = by_hand`): a person wrote it instead of a model. Different from the step `by_hand`; such an answer can lead to any step. On the page: "answer written by hand, not by a model".
_Avoid_: by hand (alone, for the source), mock, fake answer

**Stored answer**:
An answer that lies in the pack, so that demo and `eval` need no model: written by hand or recorded.
_Avoid_: cached answer, model answer (unless a model gave it)

**Recording**:
The answers of the real model from the first repetition of `eval --model --record`. The maintainer copies it into the pack.
_Avoid_: snapshot, best run

**Demo / real use**:
The two modes of the template. The demo has stored answers and a fixed clock; real use (`run`, `--real`) has the real model, the real time and the user's own made-up documents. Each has its own database.
_Avoid_: test and production, live (nothing of the template runs on the server)

**Pass mark**:
The four conditions that the eval of the real model has to meet, fixed before the first run. Stored answers can't pass or miss it.
_Avoid_: target, benchmark

**Unclear time**:
A time without its half of the day, such as "um vier". It has two readings and counts only if the document states clearly which one is meant.
_Avoid_: ambiguous time (that is the hour that exists twice when the clock is put back)

**Completed document**:
A document with a decision of the reviewer: approved, rejected or taken over. The cost of all model calls is divided by their number.
_Avoid_: processed document (that only means it was read)

**Take over**:
The one decision on a `by_hand` document: the person will take care of it. Stored like an approval, but it releases nothing.
_Avoid_: approve, assign, close

**Reviewer**:
The named person who decides on the review page (`REVIEWER_NAME`). In the document triage the word is avoided, because there a service, the approver, takes the taps.
_Avoid_: approver, user, operator

## Shared memory

**Shared memory**:
The database that joins what the agents and the inventory know (`hive`), filled by a daily sync without a model. The source databases stay right in case of doubt. See docs/hive/README.md.
_Avoid_: knowledge graph, vector memory, recall (that is the CVE agent's lookup of similar analyses)

**Entity**:
A thing facts are about: an asset, a CVE, a supplier, a document or a news item. Never a person.
_Avoid_: node, object, record

**Fact**:
One stored statement about an entity, with its details, its source row and its times. "The source says so", not "it is true".
_Avoid_: truth, edge, triple

**Known at**:
When the source system recorded a fact. `--as-of` goes by this time.
_Avoid_: created, timestamp, loaded at (that is when the memory read it)

**Valid from**:
Since when a fact is true in the plant, if the source states it; `valid until` is its end.
_Avoid_: known at, start date

**Priority reason**:
Why an assessment has its priority, as far as code wrote it: the reason of the rule and what the guard did. A fact of its own (`priority_reason`) with the source row of its assessment, always of tier `source`; shown as the `why` line. Text that the guard quotes from a model is left out.
_Avoid_: rationale (that is the model's text, which is not in the memory), explanation

**Overview**:
The question to start with: open findings per priority, all assets with their counts, the open P1 with the known exploited ones first, and the suppliers. In `ask` and as the tool `memory_overview`.
_Avoid_: dashboard (that is the web page), summary, report

**MCP server**:
The small read-only service that answers the questions of the shared memory over MCP, the open protocol for tools. It contains no model. See docs/hive/mcp.md.
_Avoid_: chat, agent, API

**Client (MCP)**:
A program that may ask the MCP server, known by its name and its own token in `HIVE_MCP_TOKENS`. The model sits in the client. Not a person.
_Avoid_: user, account

**Briefing**:
The question for one decision: the facts about these assets, this supplier and this time. Facts, never advice. In `ask` and as the tool `before_you_decide`; the document triage asks it once per document.
_Avoid_: recommendation, assessment, risk score

**Tool**:
One fixed question that the MCP server offers. It can only read.
_Avoid_: function, command, action (that needs approval)

## Evals

**Eval case**:
One pair with the analyst's priority label and a one-line reason, kept in `cases.yaml` (bank) or `cases-plant.yaml` (plant); the label is ground truth and never comes from model output.
_Avoid_: test case, sample

**Eval approvals file**:
The hand-written list of frozen recalled rows a human analyst approved (`evals/data/approvals.yaml`, with reviewer and review date), never written by a model. With `--approvals`, the eval runner treats an `unconfirmed` row matching an entry on `cve_id`, `host_id`, `final_priority` and `date` as `approved`; the frozen dataset is not changed.
_Avoid_: approvals dataset, labels

**Arm**:
One way of producing a priority for every eval case (`rules`, `model-no-recall`, `model-recall`; in the document triage a next step: `rules`, `model`, `model-memory`, `model-judge`), scored on the same frozen inputs.
_Avoid_: variant, configuration

**Missed P1**:
An eval case labelled P1 whose final priority is not P1; the most expensive mistake.
_Avoid_: false negative

**Unjustified downgrade**:
A final priority less urgent than the analyst's label.
_Avoid_: underestimate, too low
