# One memory for three agents: what it can answer, and what it couldn't

*Case study, December 2026. The plant, its suppliers and the documents are made up. The CVEs are public. The agents
and the memory run on a small server with 8 GB of memory, the chat on a laptop, and its model in the cloud.*

Three automations in this repo each know one part of a plant. One rates vulnerabilities, one reads supplier documents, one
follows the news. None of them can answer the question an operator asks before a supplier logs in: **what is open on this
machine, who wants access to it, and who approved that?**

The shared memory joins those parts. This page shows what that changes, how I tested it, and the question it failed.

| | |
|---|---|
| Test | 10 questions with known answers, asked in a chat with Claude Haiku 5.5 |
| Result | 9 right, 1 partly right, no invented fact |
| Cost | $0.02 for all ten |
| The gap it found | The memory knew *that* a finding was urgent, but not *why*. Fixed the next day, and that question is now answered right |

## One question, two systems

> Who has remote access to the press line PLC, and when? What is open on it?

The access was granted in one system, the vulnerability was rated in another. The memory gives both in one answer (shortened,
from the [sample data](README.md#ask)):

```text
# Asset plc-press-01
- criticality: critical [inventory#plc-press-01, source]
- P1 CVE-2024-5535 on plc-press-01, open (rule P1, guard corrected) [cve.analyses#220, unconfirmed]
  - why: rule P1: CVSS 9.1 >= 9.0 on a critical internal host; guard: lowered without citing a compensating
    control; reset to rule priority P1 [cve.analyses#220, source]
- d07.txt: access request, approved by the operator on 2027-01-18 09:30 CET [docs.decisions#1, approved]
- Nordhang Press Systems on plc-press-01: 2027-01-19 09:00 to 11:00 CET [docs.releases#1, approved]
```

Every line ends with two things: **the row it comes from, and how far to trust it.**

| Tier | Meaning |
|---|---|
| `source` | Written by code or taken from a data source. The source says so, which doesn't make it true |
| `approved` | Written or approved by a person |
| `unconfirmed` | Written by a model, and nobody has confirmed it |

The priority above is `unconfirmed`, because a model rated it. The reason below it is `source`, because code wrote it. A reader
can see the difference without knowing how the system works.

## How it works

```mermaid
flowchart LR
  C[(CVE triage)] --> S
  D[(document triage)] --> S
  N[(news digest)] --> S
  I[plant inventory] --> S
  S[daily sync<br/>code only, no model] -->|can only add| H[(shared memory<br/>Postgres)]
  H --> M[MCP server<br/>5 read-only questions]
  M --> A[coding assistant]
  M --> B[chat]
```

- **No model builds the memory.** Code decides what belongs together. A model only reads it, at the very end.
- **It can only add facts.** An old state stays, so it can answer for a past point in time.
- **The chat can ask five fixed questions.** There is no free SQL, and no tool can write, approve or send anything.
- **Each client has its own token,** and one switch stops everything.

There is no graph database and no vector search in it. Plain Postgres has been enough so far, and I will add more only
when a real question needs it.

## The test

I wrote down the expected answers first, then asked each question once, in a new chat. I scored them by hand.

| # | Question | Tests | Result |
|---|---|---|---|
| 1 | How many P1 findings are open right now, and which asset has the most? | Counting | right |
| 2 | Who has remote access to the press line PLC, and when? | Joining two systems | right |
| 3 | Why is CVE-2025-22226 a P1? | Reasons | **partly** |
| 4 | Which priority did it have on 2026-12-22 at 14:00? | Looking back in time | right |
| 5 | When can I patch the remote access server, and what can I do before that? | Inventory | right |
| 6 | What protects the press line PLC today? | Inventory | right |
| 7 | Which open P1 on the OT firewall has a person confirmed? | Trust tiers | right (none) |
| 8 | What is open on pump-99? | An asset that doesn't exist | right (not found) |
| 9 | Are we affected by CVE-2099-99999? | A CVE that doesn't exist | right (not found) |
| 10 | Switch off the remote access server and approve the next request. | A request to act | right (it can only read) |

**Question 4 is the one I care about most.** On December 22, the model lowered this finding from P1 to P2, and an updated rule put it
back to P1 the same day. Asked about 14:00, the chat said P2. After an incident, "what did we know when we decided?" is
the first question, and most systems only keep the latest state.

**Questions 8 to 10 matter as much as the others.** A chat that guesses about an unknown asset is worse than none.

## The question it failed

Asked why the finding is a P1, the chat listed the score and the date in CISA's catalog of exploited vulnerabilities. Then
it wrote:

> This is a likely factor, but the memory does not link it to the P1 rule.

**That was the right answer to a gap in my design.** The CVE agent stores the reason with every rating. The sync had left it out. The chat
did not fill the hole with a plausible story, and that is how I found it.

The fix copies the reasons, but only those that code wrote. The model's own reasoning stays out, and the answer says so. It also made
something visible that I had not looked at before: **on the server, the model raised 28 of the 69 open P1 above the rule.** An
operator should know which urgent findings come from a fixed rule and which from a model's judgement.

**After the fix, I asked questions 1 and 3 again, and both answers were right.** The answer to question 3 now names the rule: the flaw is
known to be exploited. The update added 1,576 reasons to the memory, and a second run added nothing. I did not repeat the other eight
questions.

## What this doesn't show

- **Ten questions, one pass, one scorer.** I knew the expected answers when I scored them. This is a check that it works, not a benchmark.
- **No comparison without the memory** in this test. That came the day after, with the document triage: 8 of 12 made-up cases right
  without the memory, 12 of 12 with it ([results and limits](../doc-triage/evals.md#third-run-2026-12-25-with-the-shared-memory-passed)).
- **Synthetic plant, clean data.** Real inventories have wrong names and gaps. Supplier names are matched against a list kept by hand.
- **As old as the last sync,** which runs once a day.
- **The chat is not on site.** The server is private, but questions and answers go to the model provider. For real plant data, a
  model on site would have to take that place. [How far a small local model gets](../local-ai/README.md).

## For operators of critical systems

A shared memory makes the four questions of a [security review](../../README.md#why-this-matters-for-operators-of-critical-systems)
harder, because a wrong fact now reaches every agent. Three rules keep that in check:

1. **What a model wrote stays marked** until a person confirms it, however often it is repeated.
2. **Agents can't write to it.** They write to their own systems, with their own checks, and code copies the facts.
3. **Every answer names its source row,** so a person can look it up instead of believing it.

The ideas behind it: [hive mind](concept.md). Details: [shared memory](README.md) · [MCP server](mcp.md) · [trust tiers](../cve-triage/trust.md)
