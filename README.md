# agent-ops-lab

**AI automations for settings where mistakes are expensive.**

A working lab for running LangGraph agents in production on a small, shared server: human approval before actions, an audit trail, evals and tracing in LangSmith, and a known cost per completed task. Built in the open, on synthetic or public data only.

> Status: **Automation #1 (CVE triage) runs end to end on the VPS.** Deterministic matching, LLM assessment, guard, append-only memory and digest are live and traced; a daily systemd timer is committed and off by default. Next: automatic digest delivery, then the eval set (see [Roadmap](#roadmap)).

## Why this matters for a bank

Most AI automations in regulated firms don't fail at the demo. They fail at the risk review, because nobody can answer four questions:

1. **Who approved this action?** Every write, send or payment needs a named human step, or a documented reason why it doesn't.
2. **What exactly happened?** Inputs, model calls, tool calls and outputs must be reconstructable after the fact.
3. **How do we know it still works?** A fixed eval set, re-run on every change, beats "it looked fine last week".
4. **What does it cost per case?** Not per token: per completed task, so it can be compared with the manual process.

This repo is where I build the patterns that answer those questions, on infrastructure I run myself.

## Automation #1: CVE triage agent

Pulls new and modified CVEs from the NVD API, matches them **deterministically** against a synthetic bank inventory (CPE + version ranges), lets an LLM assess the priority per affected host in context, checks that assessment with hard rules, and stores every analysis with its evidence in Postgres/pgvector so later decisions stay consistent and auditable. Output: a markdown digest grouped by priority and host.

```mermaid
flowchart LR
  A[fetch_nvd → normalize → match_inventory → persist<br/>deterministic] --> S[select<br/>affected, new or changed]
  S --> RC[recall<br/>pgvector top-k]
  RC --> AS[assess<br/>LLM, structured output]
  AS --> G[guard<br/>deterministic]
  G --> P[persist_analyses<br/>append-only]
  P --> D[digest]
```

The split matters: **code decides *whether* a machine is affected; the model only helps decide *how urgent* it is.** The guard stops it from inventing findings or lowering a priority without a documented compensating control. A rejected answer never reaches the operator: alerts and digests show the rule priority and "model output rejected"; the raw answer is kept in the evidence for audit.

### How the four questions are answered today

| Question | In this agent |
|---|---|
| Who approved it? | The agent only writes analyses and a digest, no external side effects. Priorities can only be lowered one level, and only by citing a compensating control listed for that host; otherwise the guard restores the rule priority |
| What happened? | Every run, match and analysis is in Postgres with model, prompt version, guard result and evidence. `cve.analyses` is append-only twice: no UPDATE/DELETE grant for the agent role **and** a trigger. Every run is traced in LangSmith |
| Does it still work? | Offline test suite plus Postgres tests as owner and as the least-privilege role. Hand-check of proposed cases agreed 6/6. Fixed eval set (≥15 cases) follows in cycle 2.3 |
| What does it cost? | Tokens per run are stored on `cve.runs`; with a price set in `.env`, cost in USD too. Hard cap of 40 model calls per run, most urgent first |

### Results from the first real runs (Nov 2026)

- **7-day replay:** 7,043 CVEs → 231 affected (CVE, host) pairs. 40 went to the model, 79 stayed rule-only (CVSS < 7, not in KEV), 112 were deferred by the cap and picked up on the next run. Guard: 231 passed, 0 corrected, 0 rejected. About 105k input / 23k output tokens.
- **Repeat of the same window:** 119 pairs recognised as unchanged and not re-assessed; the deferred ones were assessed.
- **What the guard caught:** a provider rate-limit (HTTP 429) broke two model answers; the guard rejected both, kept the rule priority and flagged them for review instead of guessing.
- **Footprint:** peak 410 of 768 MiB for the agent container on a 4 GB VPS that also runs other workloads; a daily run takes about a minute.
- **Model is switchable** (Claude Haiku 5.5 by default, an OpenAI model as alternative) with the same prompt, schema and guard; every row records which model assessed it, so the eval set can score both.

Details: [product brief](docs/cve-triage/product-brief.md) · [checkpoint A runbook](docs/cve-triage/checkpoint-a.md) · [checkpoint B runbook](docs/cve-triage/checkpoint-b.md) · [scheduling](docs/cve-triage/scheduling.md).

## What's here

| Path | What it is |
|---|---|
| `compose.yaml` | The `agent-ops` Compose project: Postgres 17 + pgvector for state, audit log and agent memory; the `cve-triage` job container (profile `jobs`); own network and volume; memory/CPU limits on every container; no published ports |
| `.env.example` | Every setting the stack reads. Copy to `.env`, which is never committed |
| `db/init/001_cve_memory.sql` | Schema `cve`: runs, CVE cache, deterministic matches, append-only analyses with embeddings, digests |
| `db/migrations/002_cve_agent_role.sql` | Least-privilege role `cve_agent`: SELECT/INSERT, UPDATE only on run bookkeeping, no DELETE/TRUNCATE/DDL |
| `agents/cve_triage/` | The agent: Python package (uv), Dockerfile, tests. Matcher, rule floor + guard (`priority.py`), assessment (`assess.py`), local embeddings (`memory.py`), digest |
| `agents/cve_triage/inventory/bank-estate.yaml` | Synthetic IT estate of a fictional bank (8 hosts with CPEs, zones, criticality, compensating controls) |
| `ops/` | systemd timer + generic job unit, `run-job.sh` (allow-listed jobs, kill switch, host-wide lock), `schedule.sh on/off/status`, offline tests |
| `docs/cve-triage/` | Product brief, setup, checkpoint A and B runbooks, scheduling |

## Guardrails (the rules this stack keeps)

- **Isolation.** Own Compose project, network, volumes and secrets. It shares a host with other workloads and must never touch them.
- **No public surface.** No published ports. Admin access via SSH/Tailscale only.
- **Resource limits on every container.** A looping agent hits its own ceiling, not the host's.
- **Least privilege.** `.env` is `chmod 600`. Agents connect with their own database role, not the owner; the CVE agent refuses to start without it or when the role could own or change the schema. No exchange, brokerage or payment keys in this stack, ever.
- **Deterministic before probabilistic.** Code decides facts (is this host affected?); the model only judges, and a guard checks the judgement.
- **Append-only audit.** Analyses are never updated or deleted; a re-assessment is a new row.
- **Human approval before side effects.** Agents draft; a person approves anything that leaves the system (enforced in the graph from cycle 2.4 on).
- **Kill switch.** Scheduled jobs run only when `AGENT_OPS_SCHEDULE=on`; one agent container at a time.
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

On a fresh volume the `cve` schema is created automatically. Then create the agent role and run the agent once; it refuses to start as the owner or as any role that could alter the audit tables:

```bash
# least-privilege role from CVE_AGENT_USER / CVE_AGENT_PASSWORD (idempotent; re-running rotates the password)
AU=$(grep '^CVE_AGENT_USER=' .env | cut -d= -f2-); AP=$(grep '^CVE_AGENT_PASSWORD=' .env | cut -d= -f2-)
for f in db/migrations/002_cve_agent_role.sql db/migrations/003_weekly_digests.sql; do
  docker compose exec -T postgres sh -c \
    'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v agent_user="$1" -v agent_pw="$2"' _ "$AU" "$AP" < "$f"
done; unset AP
docker compose build cve-triage
docker compose run --rm cve-triage       # prints the JSON summary, then the digest
```

Scheduling on a Linux host with systemd: [docs/cve-triage/scheduling.md](docs/cve-triage/scheduling.md).

## Roadmap

| Cycle | Dates | Ships | State |
|---|---|---|---|
| 2.1 | Nov 23 – Dec 6, 2026 | Stack + repo · LangSmith tracing · **CVE triage agent** (NVD → inventory match → assessment → pgvector memory) delivering a digest | Agent done; scheduled delivery in progress |
| 2.2 | Dec 7 – Dec 20 | Automation #2: research/news digest | |
| 2.3 | Dec 21 – Jan 3 | Eval set (≥15 cases) for the CVE triage agent | |
| 2.4 | Jan 4 – Jan 17 | Automation #3: inbox/document triage with a human approval gate | |
| 2.5 | Jan 18 – Jan 31 | Spec + architecture for a regulated document-intake template | |
| 2.6 | Feb 1 – Feb 14, 2027 | Template v0.1 end to end: intake → extraction → approval → audit log | |

## Stack

LangGraph (Python) · LangSmith · Postgres 17 + pgvector · fastembed (local embeddings) · Docker Compose · systemd timers · a single small VPS behind Tailscale.

## About

Built by [Matthias Knauth](https://www.linkedin.com/in/pm-matthias-knauth): 20+ years in banking, trading and digital assets; now building on-prem LLM and agent systems for regulated operators. Personal work from public sources, no employer or client material.

Licence: [MIT](LICENSE).
