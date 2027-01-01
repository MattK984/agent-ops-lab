# agent-ops-lab

[![CI](https://github.com/MattK984/agent-ops-lab/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/MattK984/agent-ops-lab/actions/workflows/ci.yml)

**AI automations for settings where mistakes are expensive.**

When an AI assistant gets an email wrong, someone rewrites the email. When an AI agent gets it wrong in a power grid, a waterworks or a factory, a production line can stop, the lights can go out, or people can get hurt. In critical infrastructure, a mistake is not acceptable.

But every AI model makes mistakes, and it sounds just as sure when it does. No vendor can promise one that is always right. **So the safety has to come from the system around the model: it must catch a mistake before it does harm.** That is the step from an impressive demo to something you can run in production, and it is what this repo is about:

- **A person decides.** An agent proposes, a named person approves. Without that approval, no action is taken.
- **Fixed rules check the model.** An answer that breaks one is corrected or thrown out.
- **Everything is on record:** what the agent saw, what it answered, and who approved it.
- **It is tested, and it can be stopped.** Every agent has a fixed set of test cases, and one switch stops all scheduled jobs.

The human in the loop is not only good practice. For high-risk AI, which includes safety components in the supply of power, water, gas and heating, the EU AI Act [requires human oversight](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-14): people must be able to understand the system, overrule it and stop it. These rules apply [from December 2, 2027](https://ai-act-service-desk.ec.europa.eu/en/ai-act/eu-ai-act-implementation-timeline). The agents in this lab only advise and control no machine, but I build them with the same idea in mind.

## What this is

This is my working lab: AI agents that run on a schedule on a small server, built with LangGraph, LangSmith and Postgres, with a known cost per case.

The example is a fictional manufacturer, Musterwerk GmbH. Three agents work for it: one rates security flaws in its machines, one reads documents from its suppliers, one follows the security news. A shared memory joins what they know. All data is synthetic or public.

**What you will find here**

1. [The hive mind](#the-hive-mind-one-memory-for-all-agents): the idea behind the shared memory, and [how it works here](#one-shared-memory)
2. [Why this matters](#why-this-matters-for-operators-of-critical-systems): four questions every security review asks
3. The three agents: [CVE triage](#automation-1-cve-triage-agent), [news digest](#automation-2-news-digest) and [document triage with human approval](#automation-3-document-triage-with-human-approval)
4. [Local AI](#local-ai-can-the-model-stay-on-site): can the model stay on site?
5. For builders: [what's in the repo](#whats-here), [the guardrails](#guardrails-the-rules-this-stack-keeps) and [how to run it](#run-it)

## The hive mind: one memory for all agents

In a bee colony, no single bee knows everything, but the colony does. What one bee finds, the others can use.

AI agents in a company usually work the other way round. Each one has its own task and its own data, and what it finds out stays there. Ask about one machine, and you have to ask every agent and put the answer together yourself.

**A hive mind gives all agents one shared memory.** It holds what they found out, and for every fact also where it comes from, when it was known, and whether a person has confirmed it. That last part matters most: without it, one agent's mistake would spread to everyone who asks.

For the plant, this means that one question is enough. "What do we know about the press line controller?" returns its open security flaws, the supplier who asked for access, and who approved it. Today people ask the memory, through a chat or a coding assistant. The next step is that the agents ask it too, before they judge.

[![The loop: agents work in their own systems, code copies their facts into the shared memory, people and a coding assistant ask it, a named person decides, and the decision becomes a fact too](docs/hive/images/concept-loop.svg)](docs/hive/concept.md)

- **[The main ideas, in pictures](docs/hive/concept.md):** why agents need a shared memory, and what keeps it trustworthy
- **[Case study](docs/hive/case-study.md):** ten questions in a chat, 9 answered right for $0.02 in total, and what the miss taught me
- **[What it can do, in short](#one-shared-memory)** · [how it is built](docs/hive/README.md) · [MCP server](docs/hive/mcp.md)

> **What runs, December 2026** (one small server, synthetic data)
>
> | | What it does | State |
> |---|---|---|
> | [CVE triage](#automation-1-cve-triage-agent) | Rates new vulnerabilities for each machine, alerts on Telegram, has a [dashboard](#dashboard) | Daily |
> | [News digest](#automation-2-news-digest) | One message on OT security and industrial AI every Monday | Collecting since Dec 23 |
> | [Document triage](#automation-3-document-triage-with-human-approval) | Proposes the next step for supplier documents; a person approves | Since Dec 23 |
> | [Shared memory](#one-shared-memory) | Joins the three with the plant's inventory, answers a chat and a coding assistant | Since Dec 24 |
>
> Each model job has a fixed eval set, and every pull request runs automated checks. Also tested: [can the model stay on site?](docs/local-ai/README.md)
>
> In this repo the systemd timers ship switched off (`AGENT_OPS_SCHEDULE=off`), so a clone sends nothing until you turn them on.

## Why this matters for operators of critical systems

Most AI automations in plants and critical infrastructure don't fail at the demo. They fail at the security and safety review, often right at the OT firewall, because nobody can answer four questions:

1. **Who approved this action?** Every write, send or change needs a named human step, or a documented reason why it doesn't.
2. **What exactly happened?** Inputs, model calls, tool calls and outputs must be reconstructable after the fact.
3. **How do we know it still works?** A fixed eval set, re-run on every change, beats "it looked fine last week".
4. **What does it cost per case?** Not per token: per completed task, so it can be compared with the manual process.

This repo is where I build the patterns that answer those questions, on infrastructure I run myself. They are the same questions IEC 62443 and NIS2 ask of an OT operator, and the same ones DORA asks of a bank.

## One shared memory

**On the server since Dec 24, 2026.** Each automation knows only its own part. A daily job joins them with the plant's inventory, so one question gets one answer: which findings are open on this asset, which supplier wrote about it, who got remote access and when.

- **Every line shows its source and how far to trust it:** from code, from a person or approved by one, or from a model and unconfirmed.
- **No model and no embeddings.** Plain Postgres; code decides what belongs together.
- **It can answer for a past point in time:** what did we know when we decided?
- **It can only add facts,** and it can't write to the agents' databases. After each run, its priorities are compared with the CVE agent's findings; a difference fails the run.
- **No technician's name, no Telegram id, no rejected model output.**
- **Says why:** every open P1 and P2 shown comes with the reason of the rule and what the guard did. If the model changed the priority, the answer says so.
- **Used by two clients:** since Dec 24, 2026 an [MCP server](docs/hive/mcp.md) offers six read-only questions to a coding assistant and a chat (Open WebUI with Claude Haiku 5.5), with a token per client. The server stays private, but questions and answers go to the model provider.

Try it on the sample data, without a database: `cd hive && uv run python tests/sample_hive.py`, or through the MCP server with `tests/sample_mcp.py`. The ideas behind it: [hive mind](docs/hive/concept.md). Questions, setup and limits: [shared memory](docs/hive/README.md).

## Automation #1: CVE triage agent

**The demo runs on a plant.** Musterwerk GmbH is a fictional manufacturer with 15 assets, from PLC to MES:

| Purdue level | Assets |
|---|---|
| 1 control | Three PLCs (press line, packaging, utilities with boiler), an industrial switch |
| 2 supervision | SCADA server, engineering workstation |
| 3 site operations | OPC gateway, core switch, virtualisation host, backup server, tape library |
| 3.5 OT DMZ | OT firewall, remote access server for service partners, historian |
| 4 business | MES |

What is different in a plant, and how the agent handles it:

- **PLC flaws need the hardware model.** NVD files them as "this firmware on this model". The inventory lists the model, so a flaw of a controller you don't own is ruled out and one on yours is assessed.
- **Contain first, patch in the window.** A line can't stop for every patch. P1 means contain now (block the port, isolate, switch off remote access), then patch in the next maintenance window. An action that ignores the window is flagged for review.
- **One update is one change.** Hundreds of Windows flaws are fixed by one cumulative update, so they are reported as one patch bundle per host. Known exploited and CVSS 9.0+ flaws are still assessed one by one.

### Results from the first plant run (Dec 2026)

- **Baseline scan of all known CVEs of the plant's products:** 1,171 affected (CVE, host) pairs. 176 went to the model for $0.10, 97 stayed rule-only (CVSS < 7, not in KEV), 898 became two lines: one Windows update per server.
- **The model is stricter than the rules:** 63 P1 instead of 38, mostly on the OT firewall, the remote access server and the core switch.
- **Guard:** 1,165 passed, 4 corrected, 2 rejected. 9 pairs were flagged for review, 6 of them because the action ignored the maintenance window.
- **Eval on 8 analyst-labelled plant cases:** no missed P1 and no unjustified downgrade in two runs of 3 repetitions each; the rules alone miss 1 P1. Agreement is 0.79 and 0.75, and every disagreement is one level too strict ([evals](docs/cve-triage/evals.md#plant-baseline-2026-12-22)).
- **Footprint:** peak 553 of 768 MiB for the scan. A daily run right after it took 18 seconds.

A second fictional estate, a bank, is the frozen eval estate behind the results below. Details: [plant estate](docs/cve-triage/plant-estate.md).

The agent pulls new and modified CVEs from the NVD API, matches them **deterministically** against a synthetic asset inventory (CPE + version ranges + hardware model), lets an LLM assess the priority per affected host in context, checks that assessment with hard rules, and stores every analysis with its evidence in Postgres/pgvector so later decisions stay consistent and auditable. Output: a markdown digest grouped by priority and host.

```mermaid
flowchart LR
  A[fetch_nvd → normalize → match_inventory → persist<br/>deterministic] --> S[select<br/>affected, new or changed]
  S --> RC[recall<br/>pgvector top-k]
  RC --> AS[assess<br/>LLM, structured output]
  AS --> G[guard<br/>deterministic]
  G --> P[persist_analyses<br/>append-only]
  P --> D[digest]
```

The split matters: **code decides *whether* a machine is affected; the model only helps decide *how urgent* it is.** The guard stops it from inventing findings or lowering a priority without a documented compensating control. A CVE in CISA KEV (known exploited) always stays P1. A rejected answer never reaches the operator: alerts and digests show the rule priority and "model output rejected"; the raw answer is kept in the evidence for audit.

### How the four questions are answered today

| Question | In this agent |
|---|---|
| Who approved it? | The agent takes no actions: it writes analyses and digests on the host and sends notifications to the operator's own Telegram chat in a fixed format, with no effect on other systems. Notifications need no approval; actions do. The [document triage](#automation-3-document-triage-with-human-approval) has that approval step: a named person taps, the database refuses a release without it, and `doc_triage.audit` prints who approved what, and when. Priorities can only be lowered one level, and only by citing a compensating control listed for that host; otherwise the guard restores the rule priority. A CVE in CISA KEV is never lowered |
| What happened? | Every run, match and analysis is in Postgres with model, prompt version, guard result and evidence. `cve.analyses` is append-only twice: no UPDATE/DELETE grant for the agent role **and** a trigger. Every run is traced in LangSmith |
| Does it still work? | Offline test suite plus Postgres tests as owner and as the least-privilege role. Hand-check of proposed cases agreed 6/6. Two fixed eval sets (bank: 22 analyst-labelled cases plus 4 synthetic injection and recall-trust cases; plant: 8 analyst-labelled cases) with an offline harness that scores the rule priority and the model, with and without recall, on the same frozen inputs ([evals](docs/cve-triage/evals.md)); CI runs the lint, typecheck, offline, Postgres and shell suites on every pull request and push to `main`, and of the eval only checks the `rules` arm against its pinned v1 numbers (the model arms are run by hand; the arm that runs in production also runs every week in the [watch](docs/watch.md), against committed limits) |
| What does it cost? | Tokens per run are stored on `cve.runs`; with a price set in `.env`, cost in USD too. Hard cap of 40 model calls per run, most urgent first |

### What leaves the host

| Destination | What it receives |
|---|---|
| NVD | The query only (time window, paging, API key); no host data in a daily run. A baseline scan also sends the inventory's product names (vendor and product, no versions, no host ids) |
| Model provider (Anthropic or OpenAI, one at a time) | One pair per call: host id, role, zone, criticality, data class, owner, compensating controls, patch window; for a plant also Purdue level, security zone, conduit, safety impact and vendor approval; the affected software with its installed version; the rule priority and its reason; CVE facts, with the NVD description and KEV required action marked as untrusted feed text; recalled analyses of the trust tiers `source` and `approved` ([trust](docs/cve-triage/trust.md)) |
| LangSmith (EU endpoint by default) | When tracing is on: the same prompts and outputs, plus the inputs and outputs of each graph step (matches, selected pairs with their host facts, analyses, run digest) and run metadata, including the estate's name and sector. When an eval runs (by hand, or every Monday in the weekly watch), whatever the tracing setting: the eval datasets `cve-triage-eval-v1` and `cve-triage-plant-eval-v1` (frozen model inputs and analyst labels) and each eval experiment with its outputs and scores |
| Telegram | P1 rows and run counts, the run digest and weekly digest files (with the estate's name; the weekly one also lists risk acceptances that need a new decision, without the names and texts of the decisions), failure alerts, the weekly watch report with its file (blocked hosts included) |

Nothing goes to GitHub: the watch report only carries a link that opens a filled-in issue in the reader's browser, and there is no GitHub token on the server.

The news digest sends public feed text only: [what leaves the host](docs/news-digest/README.md#what-leaves-the-host). The document triage sends the full text of each new document: [what leaves the host](docs/doc-triage/README.md#what-leaves-the-host).

- Both inventories are synthetic. With a real inventory, the host fields above are what would be sent.
- Recalled analyses are earlier results for similar cases and can name other hosts.
- Pairs that never go to the model provider (rule priority only) still appear in the LangSmith trace.
- Embeddings are computed locally; the database stays on the host.
- The manual CPE check (`cve_triage.verify_cpes`) sends the inventory's CPE strings to NVD, without host ids. It is not part of a scheduled job.
- Residency and retention at Anthropic or OpenAI: check the provider's terms.

### Delivery

After the daily run, a P1 alert goes to the operator's Telegram chat when there are new or changed P1s; every Monday at 07:00 Europe/Berlin the weekly digest follows, and at 08:00 the [weekly watch report](docs/watch.md): "nothing to do", or what went wrong in the unattended jobs. All are stored before they are sent, so a failed send is resent later. The kill switch `AGENT_OPS_SCHEDULE` stops all scheduled jobs. Triggers, contents, recoverable delivery and exit codes: [scheduling](docs/cve-triage/scheduling.md).

### Results from the first real runs (bank estate, Nov 2026)

- **7-day replay:** 7,043 CVEs → 231 affected (CVE, host) pairs. 40 went to the model, 79 stayed rule-only (CVSS < 7, not in KEV), 112 were deferred by the cap and picked up on the next run. Guard: 231 passed, 0 corrected, 0 rejected. About 105k input / 23k output tokens.
- **Repeat of the same window:** 119 pairs recognised as unchanged and not re-assessed; the deferred ones were assessed.
- **What the guard caught:** a provider rate-limit (HTTP 429) broke two model answers; the guard rejected both, kept the rule priority and flagged them for review instead of guessing.
- **Footprint:** peak 410 of 768 MiB for the agent container on a 4 GB VPS that also runs other workloads; a daily run takes about a minute.
- **Model is switchable** (Claude Haiku 5.5 by default, an OpenAI model as alternative) with the same prompt, schema and guard; every row records which model assessed it, so the eval set can score both.

**Evals:** 22 analyst-labelled cases plus 4 synthetic ones (v2: prompt injection, recall trust), three arms (`rules`, `model-no-recall`, `model-recall`), deterministic metrics such as missed P1s and cost per correct case: [evals](docs/cve-triage/evals.md); first results: [evals → Results](docs/cve-triage/evals.md#results). A plant set with 8 analyst-labelled cases uses the same harness (`--set plant`).

### Dashboard

A small read-only page shows what to contain now, where it sits in the plant and how each finding got its priority.

![Overview page: 65 findings to contain now, the open findings by priority, and the first six with their next step](docs/cve-triage/images/dashboard-overview.png)

| Where it sits: assets by Purdue level | Why it is P1: rule, model, guard, result |
|---|---|
| [![Assets page: the plant's 15 assets by Purdue level, with the findings of the OT firewall open](docs/cve-triage/images/dashboard-assets.png)](docs/cve-triage/images/dashboard-assets.png) | [![Finding page: CVE-2025-22226 on the virtualisation host, with the steps that led to P1](docs/cve-triage/images/dashboard-finding.png)](docs/cve-triage/images/dashboard-finding.png) |

_Screenshots of the dashboard on the sample data: a real agent run on the fictional plant, plus a few made-up rows such as the Telegram message. Click a small one to enlarge it._

- **It can't change anything:** it uses its own database role that can only read, and refuses to start with one that can write.
- **It shows no rejected model output** and treats all database text as untrusted.
- **It has no login,** so it listens on a private network address only, is started by hand and stops by itself.

Try it on the sample data, without a database: `cd dashboard && npm ci --ignore-scripts && DASHBOARD_DATA=sample npm run dev`. Operation, role and limits: [dashboard](docs/cve-triage/dashboard.md).

Details: [plant estate](docs/cve-triage/plant-estate.md) · [product brief](docs/cve-triage/product-brief.md) · [checkpoint A runbook](docs/cve-triage/checkpoint-a.md) · [checkpoint B runbook](docs/cve-triage/checkpoint-b.md) · [scheduling](docs/cve-triage/scheduling.md) · [evals](docs/cve-triage/evals.md) · [current findings](docs/cve-triage/current-state.md) · [risk decisions and "why is this still open?"](docs/cve-triage/decisions.md) · [evidence pack for one finding](docs/cve-triage/evidence.md) ([sample](docs/cve-triage/sample-evidence-pack.md)) · [trust tiers and prompt injection](docs/cve-triage/trust.md) · [dashboard](docs/cve-triage/dashboard.md).

## Automation #2: news digest

One Telegram message on Monday morning: at most 8 items on OT security and industrial AI, each with one sentence on what it means for a plant and a link to the source. It follows the same rules as the CVE agent:

- **Seven fixed feeds, read every day without a model.** Some hold only a few days of news.
- **Code decides facts.** An advisory is listed only if one of its CVEs is in CISA KEV; all others are one counting line. At most 3 items per source.
- **The model rates one news item at a time, the guard checks every answer.** An invented number, CVE id or link means the answer is never shown; the item appears under "Not rated" with its original title.
- **The message says what is missing:** items not rated, items that did not fit, sources not reached.
- **Own database, own role, own small container.** It can't touch the CVE data.
- **A fixed eval** of 22 labelled cases with a pass mark set before the first run. The model made 86 % correct decisions, just enough to pass; a fixed word list made 73 % ([evals](docs/news-digest/evals.md#results)).

What it does, setup and limits: [news digest](docs/news-digest/README.md).

## Automation #3: document triage with human approval

Suppliers send security notices and ask for remote access. A job reads these documents every weekday morning and proposes one next step for each: ticket, grant, ask, decline or no action. The operator gets one Telegram message per document with the facts, the rule and a finished draft, and taps **Approve** or **Reject**.

- **The model only reads.** Every fact comes with the passage it was taken from, and code checks that the passage exists. Code chooses the next step and writes the draft, so a manipulated document can't approve itself.
- **The program that proposes cannot approve.** Two programs, two database roles. A release without a matching approval is refused by the database itself.
- **One decision per proposal,** by one named person, for exactly the text they saw, within 7 days.
- **Nothing is sent to a supplier.** The operator gets the approved draft and sends it.
- **It asks the shared memory before it proposes** (since Dec 25, 2026): is a known exploited flaw open on the asset, is it already booked, was this supplier turned down before? Three fixed rules can only make a proposal more careful, and the operator sees the facts with their source ([how it works](docs/doc-triage/README.md#what-the-shared-memory-knows)).
- **The kill switch stops the approver too.**
- **A fixed eval** of 16 made-up documents, two of them with instructions for the model, and a pass mark set before the first run ([evals](docs/doc-triage/evals.md)). The first run failed; after a fix the second passed with 15 of 16, on the same documents ([results](docs/doc-triage/evals.md#results)). 12 more cases show what the shared memory adds: 8 right without it, 12 with it. A second model that judged for itself sent every request it saw to a person ([results](docs/doc-triage/evals.md#third-run-2026-12-25-with-the-shared-memory-passed)).

What it does, rules, setup and limits: [document triage](docs/doc-triage/README.md).

## Local AI: can the model stay on site?

In a plant, the data often may not leave. So the triage cases also ran with Qwen 3.5 9B on a 16 GB laptop, next to the cloud model:

| Plant cases, 3 passes (24 answers) | Missed P1 (of 12) | Unjustified downgrades | Agreement with the analyst | Median time per case |
|---|---|---|---|---|
| Rules only | 3 | 6 | 15/24 | 0 s |
| Claude Haiku 5.5 (cloud) | 0 | 0 | 19/24 | 3.0 s |
| Qwen 3.5 9B (local) | 0 | 1 | 16/24 | 17.9 s |

- **It narrowly failed the pass mark,** which allowed no unjustified downgrade.
- **The guard made the difference:** the local model rated two P1 cases too low, once each, and the guard set both back to P1.
- **It is a test, not a production option yet.** The daily job uses the cloud model and refuses the local one.

The same model also answers questions about private notes, fully offline: 8 of 10 right. Numbers, limits and setup: [case study](docs/local-ai/README.md).

## What's here

| Path | What it is |
|---|---|
| `compose.yaml` | The `agent-ops` Compose project: Postgres 17 + pgvector for state, audit log and agent memory; the `cve-triage`, `news-digest` and `doc-triage` job containers (profile `jobs`); `cve-decide`, the command with which a person accepts a risk (profile `decide`); the `hive` and `hive-ask` containers of the shared memory (profile `jobs`) and its `hive-mcp` service (profile `mcp`, on `127.0.0.1` only); the `doc-approver` service (profile `approver`); own network and volume; memory/CPU limits on every container; no public ports. The `dashboard` container (profile `dashboard`) is started by hand on a private address |
| `.env.example` | Every setting the stack reads. Copy to `.env`, which is never committed |
| `db/init/001_cve_memory.sql` | Schema `cve`: runs, CVE cache, deterministic matches, append-only analyses with embeddings, digests |
| `db/migrations/002_cve_agent_role.sql` | Least-privilege role `cve_agent`: SELECT/INSERT, UPDATE only on run bookkeeping, no DELETE/TRUNCATE/DDL |
| `db/migrations/003_weekly_digests.sql` | Table `cve.weekly_digests`: every weekly digest with its stats; the agent role may insert and set `delivered_at` only |
| `db/migrations/004_notifications.sql` | Table `cve.notifications`: every P1 alert, weekly digest and watch report, stored before it is sent, with its delivery state (pending, sent, given up) |
| `db/migrations/005_finding_state.sql` | Current-finding state: append-only `cve.finding_events` (retired / reopened pairs), `cve.findings_as_of(as_of)` and the view `cve.current_findings`; the agent role may insert and read events only ([current-state.md](docs/cve-triage/current-state.md)) |
| `db/migrations/006_decisions.sql` | Risk-acceptance decisions: `decision` events in `cve.finding_events` (actor, rationale, end date; never change open/retired), named checks that keep event kinds apart, the view `cve.current_decisions` ([decisions.md](docs/cve-triage/decisions.md)) |
| `db/migrations/007_trust_tiers.sql` | Trust tiers and approvals: the decision reason `analysis_approved`, `cve.current_decisions` reads risk decisions only, the view `cve.analysis_tiers` (source / approved / unconfirmed) that recall filters on ([trust.md](docs/cve-triage/trust.md)) |
| `db/migrations/008_risk_owner.sql` | Only a person can accept a risk: the role `cve_risk_owner` for decisions, the agent role loses the right to write them, the login of every event in `recorded_by`, a check on complete acceptances ([decisions.md](docs/cve-triage/decisions.md)) |
| `db/migrations/009_watch_reports.sql` | Table `cve.watch_reports`: every weekly watch report with its numbers; the agent role may insert and set `delivered_at` only. `cve.notifications` accepts the kind `watch` ([watch.md](docs/watch.md)) |
| `db/migrations/010_decision_ledger.sql` | Changes to old risk decisions become visible: append-only `cve.decision_ledger`, a chain of hashes that only a trigger writes, in the transaction of the decision; `python -m cve_triage.ledger verify` checks it ([ledger.md](docs/cve-triage/ledger.md)) |
| `db/roles/dashboard_reader.sql` | Read-only role of the dashboard: SELECT on the columns the pages need. Not a migration; applied with `ops/dashboard.sh grant` |
| `dashboard/` | The read-only dashboard: Next.js app, SQL in `src/db/`, sample data in `seed/`, container files ([dashboard.md](docs/cve-triage/dashboard.md)) |
| `agents/cve_triage/` | The agent: Python package (uv), Dockerfile, tests. Matcher, rule floor + guard (`priority.py`), assessment (`assess.py`), local embeddings (`memory.py`), digest |
| `agents/news_digest/` | The news digest: Python package (uv), Dockerfile, tests, the feed list `sources.yaml`, eval cases in `src/news_digest/evals/data/` |
| `db/news/` | Schema `news` and the role `news_agent`, for their own database. Applied with `ops/create-news-db.sh` |
| `agents/doc_triage/` | The document triage: Python package (uv), Dockerfile, tests, eval cases in `src/doc_triage/evals/data/`. One image for the job and the approver |
| `db/docs/`, `db/roles/docs_findings_reader.sql` | Schema `docs` with its two roles, for their own database, and a read-only role for the plant's findings. Applied with `ops/create-docs-db.sh` |
| `hive/` | The shared memory: Python package (uv), Dockerfile, tests, the supplier list `suppliers.yaml`. One image for the sync, the questions and the MCP server |
| `db/hive/`, `db/roles/hive_source_reader_*.sql` | Schema `hive` with its two roles, for their own database, and a read-only role for the three source databases. Applied with `ops/create-hive-db.sh` |
| `agents/cve_triage/inventory/plant-estate.yaml` | Synthetic plant (OT) estate of a fictional manufacturer, the lead demo: 15 assets with CPEs, hardware models, Purdue level, security zone, conduit, safety impact, compensating controls and patch window ([plant-estate.md](docs/cve-triage/plant-estate.md)) |
| `agents/cve_triage/inventory/bank-estate.yaml` | Synthetic IT estate of a fictional bank (8 hosts). It is the frozen estate behind the first eval set |
| `ops/` | systemd timer + generic job unit, `run-job.sh` (allow-listed jobs, kill switch, host-wide lock), `backup.sh` (the daily encrypted backup), `fetch-backups.sh` (the copy of backups and signed ledger checkpoints outside, for a second computer; launchd template in `ops/launchd/`), `restore-test.sh` (proves that a backup can be restored), `ledger-check.sh` (checks the decision ledger of every estate every day and signs its end), `evidence-pack.sh` (writes the evidence pack of one finding, by hand), `watch-signals.sh` (what the host knows about the past week, for the weekly watch), `schedule.sh on/off/status`, `create-estate-db.sh` (one database per estate), `create-news-db.sh` (database and role of the news digest), `create-docs-db.sh` (database and roles of the document triage), `create-hive-db.sh` (database and roles of the shared memory), `doc-approver.sh` (start, stop and check its approver), `hive-mcp.sh` (the same for the MCP server of the shared memory), `dashboard.sh` (start, stop and check the dashboard), offline tests |
| `agents/cve_triage/src/cve_triage/evals/` | Offline eval harness: labelled cases (`data/cases.yaml`, `data/cases-plant.yaml`), `freeze`, `sync`, `run`, and the weekly run of the watch with its limits (`data/watch-limits.yaml`) |
| `docs/cve-triage/` | Plant estate, product brief, setup, checkpoint A and B runbooks, scheduling, evals, current findings, decisions, decision ledger, control register, evidence pack, trust, dashboard |
| `docs/watch.md` | Weekly watch report: what it checks, limits, settings, the issue link, what it can't see |
| `docs/backup.md` | Daily backup: what is saved and what is not, set-up, restore test, the real restore step by step, limits |
| `docs/news-digest/` | News digest: what it does, setup, limits, evals |
| `docs/doc-triage/` | Document triage: what it does, rules, roles, setup, limits, evals |
| `docs/hive/` | Shared memory: the main ideas, a case study, what it stores, questions, roles, setup, limits; the MCP server |
| `templates/document-intake/` | A [template for others](templates/document-intake/README.md): a document comes in, code checks what was read, a person approves. `./intake.sh demo` runs it on 16 made-up documents without a key and needs only Docker; `./intake.sh run` reads your own made-up documents with a model. The first eval of the model missed its pass mark, the second one after a fix passed, and on 12 documents that it had never seen it missed again (8.0 of 12, then 9.7 and 10.7 of 12 on new ones, each after more changes; [results](templates/document-intake/README.md#results), [spec](templates/document-intake/SPEC.md)). It has its own Compose project and never runs on the server |
| `docs/local-ai/` | Case study: a 9B model on a laptop, as the triage model and as an assistant for private notes |
| `CODING_STANDARDS.md` | Judgement rules for people and coding agents working on this repo |
| `GLOSSARY.md` | The project's terms (P1 alert, notification, action, pair, open finding …) and the words to avoid |
| `docs/agents/` | How coding agents use the issue tracker, triage labels and domain docs |

## Guardrails (the rules this stack keeps)

- **Isolation.** Own Compose project, network, volumes and secrets. It shares a host with other workloads and must never touch them.
- **No public surface.** Nothing listens on a public address. The dashboard binds to the Tailscale address only, and only while it is started; the MCP server listens on `127.0.0.1` of the server and wants a token. Admin access via SSH/Tailscale only.
- **Resource limits on every container.** A looping agent hits its own ceiling, not the host's.
- **Least privilege.** `.env` is `chmod 600`. Agents connect with their own database role, not the owner; all agents refuse to start without it or when the role could own or change the schema. No exchange, brokerage or payment keys in this stack, ever.
- **Only a person accepts a risk.** The database refuses such a decision from the CVE agent. A person decides with a login of its own, `cve_risk_owner`, and types its password every time ([decisions](docs/cve-triage/decisions.md)). If somebody changes an old decision as the database owner, a chain of hashes shows it. Its end is signed every day with a key that no container has, and a second computer keeps a copy of each signature ([ledger](docs/cve-triage/ledger.md), with its limits). For an auditor, one command writes an [evidence pack](docs/cve-triage/evidence.md) for a finding that also names what is missing.
- **Deterministic before probabilistic.** Code decides facts (is this host affected?); the model only judges, and a guard checks the judgement.
- **Append-only audit.** Analyses, news ratings, proposals, decisions, releases and the facts of the shared memory are never updated or deleted; a re-assessment is a new row.
- **Human approval before actions.** An action (writing to another system, contacting a third party) needs a person's approval. In the document triage a draft is released only after a named person's tap, and that person sends it. Notifications to the operator's own chat, in a fixed format and with no effect on other systems, are not actions and need no approval.
- **Kill switch.** Scheduled jobs run only when `AGENT_OPS_SCHEDULE=on`, one at a time. `ops/schedule.sh off` also stops the approver of the document triage and the MCP server of the shared memory.
- **A backup every day, and a restore that has been run.** At 05:45, before the first job, the server writes one encrypted file with all databases. It knows only the public key; a second computer fetches the file, and the server has no login there. A restore test compares every table ([backup](docs/backup.md)). With the schedule off there is no backup.
- **Everything traced.** LangSmith tracing on from the first hello-world graph.
- **Synthetic or public data only** in this repo. Personal config and real data stay private.

## Run it

Requires Docker with the Compose plugin, plus an NVD API key, a LangSmith key and an Anthropic (or OpenAI) key for the agent.

```bash
git clone https://github.com/MattK984/agent-ops-lab.git
cd agent-ops-lab
cp .env.example .env && chmod 600 .env
# set POSTGRES_PASSWORD and the API keys in .env, then give the agent role its own password
# (hex survives shell sourcing; Compose refuses to run while CVE_AGENT_USER/PASSWORD are unset):
sed -i.bak "s/^CVE_AGENT_PASSWORD=.*/CVE_AGENT_PASSWORD=$(openssl rand -hex 24)/" .env && rm .env.bak   # GNU + BSD sed
docker compose up -d
docker compose ps                        # postgres should show (healthy)
```

On a fresh volume the `cve` schema is created automatically. Then apply migrations 002 to 010 (agent role, weekly digests, notifications, finding state, decisions, trust tiers, risk owner, watch reports, decision ledger) and run the agent once; it refuses to start as the owner or as any role that could alter the audit tables:

```bash
# migrations 002 -> 010 as the owner: least-privilege role from CVE_AGENT_USER / CVE_AGENT_PASSWORD,
# weekly digests, notifications, finding state, decisions, trust tiers, risk owner, watch reports,
# decision ledger. For a new database only: do not run 002 to 006 again once it holds decisions (docs/cve-triage/decisions.md)
AU=$(grep '^CVE_AGENT_USER=' .env | cut -d= -f2-); AP=$(grep '^CVE_AGENT_PASSWORD=' .env | cut -d= -f2-)
for f in db/migrations/002_cve_agent_role.sql db/migrations/003_weekly_digests.sql db/migrations/004_notifications.sql db/migrations/005_finding_state.sql db/migrations/006_decisions.sql db/migrations/007_trust_tiers.sql db/migrations/008_risk_owner.sql db/migrations/009_watch_reports.sql db/migrations/010_decision_ledger.sql; do
  docker compose exec -T postgres sh -c \
    'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v agent_user="$1" -v agent_pw="$2"' _ "$AU" "$AP" < "$f"
done; unset AP
docker compose build cve-triage
docker compose run --rm cve-triage       # prints the JSON summary, then the digest
```

`.env.example` selects the plant, so this runs the lead demo on the main database. A normal run reads only the last days; for the known CVEs of all plant products run one baseline scan (it takes longer and uses more model calls): `docker compose run --rm -e TRIAGE_BASELINE=on cve-triage`. To run the bank as well, give it its own database first with `ops/create-estate-db.sh`, then set `CVE_INVENTORY` and `CVE_DB`: [plant estate](docs/cve-triage/plant-estate.md#one-database-per-estate).

The news digest, the document triage and the shared memory are optional and set up separately: [news digest](docs/news-digest/README.md#setup-on-the-server), [document triage](docs/doc-triage/README.md#setup-on-the-server), [shared memory](docs/hive/README.md#setup-on-the-server).

Scheduling on a Linux host with systemd: [docs/cve-triage/scheduling.md](docs/cve-triage/scheduling.md).

## Development

Run the checks from `agents/cve_triage`, `agents/news_digest`, `agents/doc_triage` and `hive` before a pull request:

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q
```

- Postgres tests are skipped unless `TEST_DATABASE_URL` points at a throwaway database with the init script and migrations 002–010 applied (some of them also need `psql`). For the news digest it is `TEST_NEWS_DATABASE_URL`, with the files in `db/news/` applied. The document triage needs two databases ([development](docs/doc-triage/README.md#development)), the shared memory four ([development](docs/hive/README.md#development)).
- `bash ops/tests/test_run_job.sh` runs on Linux only (it needs `flock`); on macOS, run it in a Linux container or on the VPS.
- `ops/tests/check_backup.sh` runs the real round trip of the backup. It needs Docker and `age`, and works on a copy with its own project, never on the real stack.
- CI runs lint, typecheck, the offline tests, the Postgres tests (pgvector service container, all of them, including the role tests of `cve_agent` and `cve_risk_owner`) and the shell suite on every pull request and push to `main`. The dashboard has its own workflow: lint, types, tests, build, its Postgres tests and its script.
- Dashboard, from `dashboard/`: `npm run lint && npm run typecheck && npm test`; its script: `bash ops/tests/test_dashboard.sh`.
- House rules: [CODING_STANDARDS.md](CODING_STANDARDS.md).

## Roadmap

| Cycle | Dates | Ships | State |
|---|---|---|---|
| 2.1 | Nov 23 – Dec 1, 2026 | Stack, tracing and the CVE triage agent with scheduled Telegram delivery | Done |
| 2.2 | Dec 1 – 12 | Software factory: spec → agent-built PR → acceptance → human merge | Done |
| 2.3 | Dec 14 – 27 | Eval set + CI; also risk decisions, trust tiers and prompt-injection checks | Shipped |
| 2.4 | Dec 28 – Jan 10, 2027 | [News digest](#automation-2-news-digest) (done early, Dec 2026) + local assistant (assistant, [case study](docs/local-ai/README.md) and the [CVE dashboard](#dashboard) done early, Dec 2026) | In progress |
| 2.5 | Jan 11 – Jan 24 | [Document triage with a human approval gate](#automation-3-document-triage-with-human-approval) (live since Dec 2026) · synthetic plant (OT) estate as the lead demo for CVE triage (plant estate done early, Dec 2026) | In progress |
| 2.6 | Jan 25 – Feb 7 | Skeleton of the [document intake template](templates/document-intake/README.md) for industry and OT (done early, Dec 2026) | Shipped |
| 2.7 | Feb 8 – Feb 21 | [Template](templates/document-intake/README.md) v0.1 end to end (built early, Dec 2026; the first eval missed the pass mark, the second one passed, three sets of 12 unseen documents missed it, with 8.0, 9.7 and 10.7 of 12) | In progress |

## Stack

LangGraph (Python) · LangSmith · Next.js (TypeScript) · Postgres 17 + pgvector · fastembed (local embeddings) · Ollama (local model tests) · Docker Compose · systemd timers · a single small VPS behind Tailscale.

## About

Built by [Matthias Knauth](https://www.linkedin.com/in/pm-matthias-knauth): on-prem LLM and agent systems for industrial and KRITIS operators, after 20+ years in banking, trading and digital assets. Personal work from public sources, no employer or client material.

Licence: [MIT](LICENSE).
