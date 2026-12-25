# The hive mind: one memory for all agents

An agent usually knows its own task and nothing else. It does the same work twice, contradicts the agent next to it, and when it
is replaced, what it learned is gone.

**The idea: agents come and go, the memory stays.** It holds what is known, where that came from, when it was known, and who
confirmed it. People and agents ask the same memory and get the same answer.

"Hive mind" is my name for it. The market says "context layer" or "context graph". This page explains the ideas behind the
[shared memory](README.md) in this repo, which runs on a small server with a fictional plant.

![The loop: agents work in their own systems, code copies their facts into the shared memory, people and a coding assistant ask it, a named person decides, and the decision becomes a fact too. The first agent that asks the memory before it proposes is the document triage.](images/concept-loop.svg)

## Idea 1: join what is known

Before a supplier logs in to a machine, an operator wants to know what is open on it, who asked for access and who approved it. Usually
that is spread over several systems.

![Before: vulnerabilities, documents, inventory and news each hold a part. With the shared memory: one answer about the press line PLC, with source and trust on every line.](images/concept-one-answer.svg)

The agents keep their own databases, and those stay the systems of record. The memory holds single facts, each with a pointer to
the row it came from. Code decides what belongs together, using exact ids and a supplier list kept by hand. No model guesses whether
two names mean the same company.

## Idea 2: say how far to trust it

A shared memory has one big risk: **a wrong answer from one agent becomes the truth for all of them.** So every fact has
a trust tier, and what a model wrote is never mixed up with what a person confirmed.

![Code and data feeds give the tier source. A model gives the tier unconfirmed. Only a named person turns that into approved. Repeating a fact changes nothing.](images/concept-trust.svg)

`source` doesn't mean "true". It means that a data source or a fixed rule says so, and you can look it up.

## Idea 3: remember what was known, and when

Most systems keep only the latest state. After an incident, the question is a different one: **what did we know when we decided?**

![On December 22 a model lowered a finding to P2 at 13:02. At 17:27 a stricter rule was in place and it was rated P1. Asked about 14:00, the memory says P2. Asked about now, it says P1.](images/concept-time.svg)

The memory only adds facts and never overwrites them. That is why it can still show the old state, together with the reason that
applied then.

## Idea 4: keep the why, not only the result

"P1" is a result. "P1 because it is known to be exploited, and the model was not allowed to lower it" is something you can check,
discuss and reuse. The memory stores the reason that code wrote for each priority, and the decisions of people: who accepted a
risk, until when, who approved an access.

I learned this one the hard way. The first version left the reasons out, and
[a test with ten questions found it](case-study.md#the-question-it-failed).

## Idea 5: reading is easy, writing is not

Many clients may ask. Nobody writes to the memory directly, and no agent can approve its own work.

| | Who | How |
|---|---|---|
| **Ask** | A chat, a coding assistant, the document triage | [Six fixed questions](mcp.md), read-only, with a token per client |
| **Add facts** | A daily job without a model | Copies from the agents' databases, then checks itself against the source |
| **Confirm** | A named person | In the agent's own system, for example with a tap in Telegram |

If a model is tricked by a manipulated document, it can still give a bad answer. It can't turn that answer into a confirmed fact.

## What works today, and what doesn't yet

| Part | State |
|---|---|
| Shared memory over three automations and the plant inventory | Runs since Dec 24, 2026 |
| Trust tiers, looking back in time, reasons | Built |
| Questions from a chat and a coding assistant | Runs since Dec 24, 2026 ([test: 9 of 10 right](case-study.md#the-test)) |
| Agents ask the shared memory before they judge | Built for the [document triage](../doc-triage/README.md#what-the-shared-memory-knows). On 12 made-up cases it was right 8 times without the memory and 12 times with it ([results and limits](../doc-triage/evals.md#third-run-2026-12-25-with-the-shared-memory-passed)) |
| Knowledge by voice: a spoken shift note, unconfirmed until a person approves it | Planned |
| A graph database | Only if a real question needs it. So far plain Postgres has been enough |

**One result that keeps me honest:** in an earlier test, the CVE agent got analyses approved by a person as its preferred examples. That
made no measurable difference on 26 cases ([numbers](../cve-triage/evals.md#approved-first-recall-2026-12-18)). In my
test, the shared memory helped a person find answers. In the document triage it stopped four made-up requests that
would have been granted without it. How often that happens with real requests is still open.

## Where to go next

- **See it answer:** [case study](case-study.md) with ten questions, the results and one miss
- **Try it without a database:** `cd hive && uv run python tests/sample_hive.py`
- **How it is built:** [shared memory](README.md) · [MCP server](mcp.md) · [trust tiers](../cve-triage/trust.md)
