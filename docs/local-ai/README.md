# Local AI: what a 9B model on a laptop can and can't do

*Case study, December 2026. Everything here ran on one 16 GB Apple M1 laptop. The triage cases are public
CVEs on a synthetic estate.*

In a plant, the first question about an AI system is often where the data goes. If the answer has to be
"nowhere", the model must run on site. This page tests how far a small local model gets with two jobs:

| | Job 1: CVE triage | Job 2: assistant for private notes |
|---|---|---|
| Task | Rate how urgent a vulnerability is on a given host | Answer questions from a folder of notes, with sources |
| Result | No missed P1 on a bank or a plant estate. Passed the bank test, narrowly failed the plant test | 8 of 10 questions right, 1 partly, 1 missed |
| Speed | 18 to 20 s per case (median) | 21 s per answer (median) |
| Model cost per call | $0 | $0 |

**In short:** the local model is useful for both jobs, but only with something checking its answers. On the
plant it twice rated a P1 too low, and a fixed rule in code set it back. It was also 6 to 7 times slower than
the cloud model.

## The setup

One runtime, [Ollama](https://ollama.com), serves the same model to both jobs: `qwen3.5:9b` at 4-bit, with
thinking switched off and an 8k context.

```mermaid
flowchart LR
  O[Ollama on the laptop<br/>qwen3.5:9b, 4-bit]
  E[CVE triage eval<br/>frozen cases] --> O
  W[Open WebUI<br/>127.0.0.1 only] --> O
  N[Notes folder] --> M[nomic-embed-text<br/>via Ollama] --> W
```

While it answers, the chat model takes 5.7 GB and the embedding model 0.3 GB. That leaves about 20% of the
laptop's memory free.

## Job 1: CVE triage

The [CVE triage agent](../../README.md#automation-1-cve-triage-agent) uses a cloud model, Claude Haiku 5.5. The
question was whether a local model could take over that step.

### How the test works

- **A person decides the labels.** Every case has a correct priority from P1 (most urgent) to P4. An AI
  assistant proposed labels with reasons, and I reviewed and confirmed each one before the runs. The tested
  models' answers were not used as labels.
- **The inputs are frozen.** Every arm sees exactly the same facts for each case.
- **Plain code does the scoring.** No second model judges the first, so the same answer always gets the same
  score.
- **The pass mark was set before each run:** no missed P1, no more unjustified downgrades than Haiku, and at
  most 10% unusable answers.

One leak had to be closed first. The agent looks up its own earlier analyses of similar cases ("recall").
Without a safeguard, it would have found its earlier answer to the very case being tested. The freeze step now
leaves those out.

There are two test sets: 8 cases on a fictional plant (PLCs, SCADA, an OT firewall, remote access) and 22 cases
on a fictional bank. After the model answers, the *guard* checks it: a piece of code that only accepts a lower
priority if the answer names a protective measure listed for that host.

### The plant: narrowly failed

8 cases, 3 passes, so 24 answers per arm. 12 of them should be P1. The rules always give the same answer, so
their single pass is counted three times.

| Arm | Missed P1 (of 12) | Unjustified downgrades | Agreement with the analyst | Unusable answers | Cost | Median time per case |
|---|---|---|---|---|---|---|
| Rules only | 3 | 6 | 15/24 | 0 | $0 | 0 s |
| Haiku 5.5 with recall | 0 | 0 | 19/24 | 0 | $0.014 | 3.0 s |
| **Qwen 3.5 9B local, with recall** | **0** | **1** | **16/24** | **0** | **$0** | **17.9 s** |

The mark allowed no downgrade, because Haiku had none. The local model had one, so it did not pass.

1. **The guard prevented two missed P1s.** On two of the four P1 cases, the local model wanted a lower priority
   in one of three passes. The guard set both back to P1. Without it, the table would show 2 missed P1s
   instead of 0.
2. **The guard can't fix everything.** A flaw that lets one packet stop the packaging line should be P2. The
   rules say P3, and in one pass it stayed at P3 with the local model. The guard only stops the model from
   going below the rules, so nothing caught this one. Haiku raised it every time.
3. **It is too strict elsewhere.** The other seven disagreements were all more urgent than my label. A backup
   server flaw that needs a domain user was rated too high in all three passes, as it was by Haiku.
4. **It found the case the rules miss.** Code execution on the remote access server was raised to P1 in all
   three passes.

### The bank: passed

22 cases, 1 pass. 8 of them should be P1.

| Arm | Missed P1 (of 8) | Unjustified downgrades | Agreement with the analyst | Unusable answers | Cost | Median time per case |
|---|---|---|---|---|---|---|
| Rules only | 4 | 5 | 16/22 | 0 | $0 | 0 s |
| Haiku 5.5, no recall | 4 | 4 | 15/22 | 0 | $0.011 | 2.8 s |
| Haiku 5.5 with recall | 1 | 2 | 15/22 | 0 | $0.012 | 2.7 s |
| **Qwen 3.5 9B local, with recall** | **0** | **1** | **15/22** | **1** | **$0** | **20.2 s** |

1. **Recall made the difference.** Without its earlier analyses, Haiku missed as many P1s as the rules did.
   With them it missed one.
2. **The one unusable answer caused the one downgrade.** The local model chose the right priority, but its
   answer didn't fit the required format. The agent then fell back to the rule priority, which was one level
   too low.

### What this doesn't show

The sets are small, and one case can move a column. On an extended bank set, the same Haiku setup missed 4 P1s
in one experiment and 6 in the next (78 answers each), so differences this small can be chance, in both
directions. Haiku stays in production, and the triage job refuses the local provider.

Full method and numbers: [plant run](../cve-triage/evals.md#plant-local-model-2026-12-22),
[bank run](../cve-triage/evals.md#v1-four-way-comparison-2026-12-12).

## Job 2: an assistant for private notes

The second job is a chat over a folder of my own notes, in [Open WebUI](https://openwebui.com). The notes stay
private, so this page describes the results without quoting them.

| Check | Result |
|---|---|
| Works offline | Yes. With Wi-Fi off, it answered and named its source files |
| Sends data out | None seen. 352 snapshots over about 12 minutes, 2,630 connection entries, all of them inside the laptop |
| Answers correctly | 10 questions with known answers: 8 right, 1 partly right, 1 missed |
| Speed | 16 to 25 s per answer, median 21 s |

**How far the network check goes.** It listed the connections of Ollama and Open WebUI every 2 seconds, mostly
with Wi-Fi on. A connection shorter than that could slip through, and the browser was not logged. A plant would
enforce this at the firewall instead of sampling it.

**The two weak answers:**

- **An invented reason.** One answer had the facts right, then added a cause that is in none of the notes. It
  read as confidently as the rest and carried a source tag. A cited source does not prove the sentence before it.
- **A language gap.** One answer was only in a German note, and the question was in English. The embedding model
  is built for English and didn't find the note. For mixed German and English documents, a multilingual
  embedding model such as `bge-m3` is the next thing to try.

## Where a 9B model is good enough

| Good enough | Not good enough |
|---|---|
| Batch work where 20 s per case is fine | Large backlogs: the 176 model calls of the agent's first plant scan would take close to an hour |
| Judging within limits that code enforces | Deciding alone: it twice wanted to lower a P1 |
| Looking things up when the reader opens the source | Explaining *why* something happened, without a check |
| English text with an English embedding model | Mixed-language documents with that same model |

## What stays local, and what doesn't

- **The assistant:** model, embeddings, notes and chat history are all on the laptop.
- **The triage eval: only the model call is local.** Cases, answers and scores still go to LangSmith, the
  evaluation service, as in every other arm. That is fine for public CVEs and a synthetic estate. With real
  asset data, evaluation and tracing would have to run on site too.

Moving the model on site is one part of data sovereignty. Traces, logs, update checks and telemetry need the
same attention.

## What it costs

There is no price per call. The cloud model is cheap too, at about one cent per test run, so **cost is not
the reason to go local here**. The reason is where the data may go. The price is speed, hardware and setup
time. I did not measure power use.

Three settings cost the most time, in case they save you some:

- **Tool definitions filled the context.** Open WebUI 0.14.3 sent 32 built-in tool definitions with each chat,
  roughly 11,000 tokens against an 8k context. Fix: set Function Calling to "Legacy" and switch Builtin Tools off.
  Switching the tools off alone also stopped the notes from reaching the model.
- **Different context sizes force reloads.** When two clients asked for different sizes, Ollama reloaded the
  model, which took about 100 s. Fix: set the size once, in Ollama.
- **`think` must be the boolean `false`.** The text "false" left thinking on: 2,449 tokens and 110 s for one
  answer.

## Why Ollama on a laptop

- **Not the server.** The agent's server has 8 GB of memory, shared with other workloads. The loaded model alone
  needs 5.7 GB.
- **Not QVAC.** Tether's local AI toolkit uses an engine from the same llama.cpp family, so I expected no speed
  gain. It is also younger and can fetch models from peers, which is hard to square with a strict outbound
  allowlist. I assessed it on paper and did not benchmark it.

## For operators of critical systems

A local model answers "where does the data go?". It doesn't answer the
[other questions](../../README.md#why-this-matters-for-operators-of-critical-systems) a security review asks:
who approved the action, what happened, and does it still work. Those answers came from the parts around the
model: the rules, the guard, the audit trail and the eval set. They are also what made it possible to swap the
model and measure the difference. The same holds for a bank under DORA.
