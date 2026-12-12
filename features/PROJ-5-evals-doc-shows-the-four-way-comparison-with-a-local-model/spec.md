# PROJ-5: Evals doc shows the four-way comparison with a local model
Source: issue #13 (written with /grill-with-docs + /to-spec)

## Problem Statement

The results log in the evals document holds one entry, the v1 baseline, and announces two more runs: `model-no-recall` and a local model. Both runs are done, but a reader cannot see them. The document also says nothing about the `ollama` provider from PROJ-4: not that it exists, not how to run the local arm, and not where the cases go when it is used.

## Solution

One docs-only ticket, one pull request, one document (`docs/cve-triage/evals.md`):

1. A new entry at the top of the results log with all four arms in one table, the bar the local model had to meet, and the findings.
2. Four small updates in the same document, so that it matches the `ollama` provider: the baseline's "Next:" line, the provider bullet under "Arms", a "Local model" paragraph under "Run", and one sentence under "What leaves the host".

Text only. No code, test, data or image changes.

## User Stories

1. As a hiring manager or prospective client, I want the rules, the model without recall, the model with recall and a local model in one table, so that I can compare them at a glance.
2. As a hiring manager or prospective client, I want the findings in plain sentences under the table, so that I understand them without a LangSmith account.
3. As a risk reviewer, I want to see what recall contributes on its own, so that I know whether the model or the earlier analyses catch the escalations.
4. As a risk reviewer, I want the bar for the local model stated next to its results, so that I can see it was set before the run.
5. As a risk reviewer, I want missed P1s read before agreement, so that the most expensive mistake is not hidden behind an average.
6. As a risk reviewer, I want raises reported as well as misses, so that the extra alert noise is visible.
7. As a risk reviewer, I want the schema failure described with its cause and the guard's reaction, so that I know what happens when a model gives an unusable answer.
8. As a risk reviewer, I want the limits of one repetition on 22 cases stated, so that I do not read the result as a general claim.
9. As a risk reviewer, I want to read that the production agent's model is unchanged, so that I do not take an eval run for a production decision.
10. As a security reviewer, I want to know where the cases go with the local provider and that the LangSmith upload still happens, so that I do not assume that nothing leaves the host.
11. As the maintainer, I want the command for the local arm in the document, so that I can repeat the run months later.
12. As the maintainer, I want to know where the `OLLAMA_*` settings are and why concurrency is 1, so that I can adapt the run to another machine.
13. As the maintainer, I want to know that `ollama` needs no API key and is refused by the triage job, so that I do not try to schedule it.
14. As the maintainer, I want the repeated rows marked as the same experiments as the baseline, so that I do not count them as new runs.
15. As the maintainer, I want the baseline's "Next:" line to point to the new entry, so that the log has no open promise that is already kept.
16. As the budget owner, I want cost and latency of the local arm next to the API arms, so that I can weigh price against speed.

## Implementation Decisions

**Boundaries**

- Only `docs/cve-triage/evals.md` changes, plus the factory's own feature files. The README stays as it is: its link text already says "first results" and "Results", not "baseline".
- The numbers below are final and come from the maintainer's runs. Copy them. Do not re-run experiments, recompute or re-round numbers, or add numbers that are not in this issue.
- Use the glossary terms (*eval case*, *arm*, *missed P1*, *unjustified downgrade*, *guard*, *rule priority*). Metric definitions stay where they are and are not repeated.

**1. New entry in "Results", above the v1 baseline** (the log is newest first)

Heading: `### v1 four-way comparison, 2026-12-12`

Metadata line, same style as the baseline entry:

> Dataset tag `v1-2026-12-12` (22 cases: P1 8 · P2 12 · P3 1 · P4 1) · prompt `assess-v2` · 1 repetition per arm

Table, same columns as the baseline table, in this row order:

| Arm | Model | Missed P1 | Unjustified downgrades | Agreement | Schema failures | Total cost | Cost per correct case | p50 latency |
|---|---|---|---|---|---|---|---|---|
| `rules` | none | 4 | 5 | 0.73 (16/22) | 0 | $0 | $0 | 0 s |
| `model-no-recall` | Claude Haiku 5.5 | 4 | 4 | 0.68 (15/22) | 0 | $0.0109 | $0.0007 | 2.8 s |
| `model-recall` | Claude Haiku 5.5 | 1 | 2 | 0.68 (15/22) | 0 | $0.0124 | $0.0008 | 2.7 s |
| `model-recall` | Qwen 3.5 9B (local, Ollama) | 0 | 1 | 0.68 (15/22) | 1 (4.5%) | $0 | $0 | 20.2 s |

Directly under the table, a short note: the `rules` and Haiku `model-recall` rows are the same experiments as the baseline entry, repeated so that the four arms sit in one table. The Haiku arms ran in the agent's container; the local arm ran on a 16 GB Apple M1 laptop (Ollama, model `qwen3.5:9b` at 4-bit, thinking off, 22 cases in about 8 minutes).

Then a short paragraph with the pre-committed bar: before the run, the local model had to meet three conditions to count as good enough on this set: 0 missed P1s, no more unjustified downgrades than Haiku with recall, and schema failures at or below 10%. It meets all three (0, 1 against 2, 4.5%).

Findings, numbered, in the tone of the baseline entry and introduced the same way, as observations from one run of 22 cases and not as general claims:

1. **Recall is what catches the escalations.** Without recall Haiku misses 4 P1s, as many as the rules; with recall it misses 1. The model alone does not close the gap; the earlier analyses do.
2. **The local model with recall misses no P1 and makes the fewest downgrades (1).** Its agreement is the same as Haiku's (15/22). Of its 7 disagreements, 6 are more urgent than the analyst, so it raises a little more than Haiku (5 of 7). For a P1 alert a miss costs more than a raise, so `missed_p1_count` is read first, but more raises mean more alert noise.
3. **One schema failure, and it cost the one downgrade.** On CVE-2024-46669 / fw-edge-01 the local model wanted P2, the analyst's label, but its answer did not fit the `Assessment` schema (a parsing error, not a timeout). The guard fell back to the rule's P3, as it does for any unusable answer. The fallback is predictable, but only as good as the rule. Note that `schema_failure` also counts API errors and timeouts; this run had none.
4. **Cost and speed.** The local arm costs nothing per call but is about 7× slower (p50 20 s against 2.7 s). That is fine for an offline eval or a nightly batch of this size; it is not a reason to change the production model.
5. **What this does not show.** One repetition on 22 cases: a single case moves the P1 column. The production agent keeps using Claude Haiku 5.5 in its container; the `ollama` provider is for local eval runs only and the triage job refuses it.

Closing line:

> Next: repeat runs (`--repetitions`) to see how stable the local model's answers are, and add cases where the arms disagree.

**2. Baseline entry**

Its "Next:" line becomes `Next: done in the four-way comparison above.` Nothing else in the baseline entry changes.

**3. "Arms", last bullet (a new provider is added in one place)**

Add one sentence: `ollama` (a local model served by Ollama) was added this way; it needs no API key, is for local eval runs only, and the triage job refuses it.

**4. "Run", a short "Local model" paragraph after the "To compare models …" paragraph**

It says that the local arm runs on the developer's machine, not in the container, from `agents/cve_triage`, with Ollama running and the model pulled, and with `LANGSMITH_API_KEY` and `LANGSMITH_ENDPOINT` set in the shell. Then the command:

```bash
TRIAGE_LLM_PROVIDER=ollama TRIAGE_PRICE_IN_PER_MTOK=0 TRIAGE_PRICE_OUT_PER_MTOK=0 \
  uv run python -m cve_triage.evals.run --arm model-recall --dataset-tag v1-2026-12-12 \
  --max-concurrency 1 --git-commit "$(git rev-parse HEAD)"
```

Then one line: the `OLLAMA_*` settings and their defaults are in `.env.example`; `--max-concurrency 1` because Ollama serves one request at a time on a 16 GB machine.

**5. "What leaves the host"**

Add one sentence: with `TRIAGE_LLM_PROVIDER=ollama` the cases go to the Ollama server at `OLLAMA_BASE_URL` (by default on the same machine) instead of a model provider; the experiment upload to LangSmith is the same as for the other arms.

## Testing Decisions

A good check here is one a reader could do: the numbers match this issue, the command matches the runner's options, and the text describes what the code does. No new tests and no new seam, because no behaviour changes. The existing four checks (ruff, ruff format, mypy, pytest) only have to stay green.

Prior art: the docs-only ticket #7, which added the results log and was accepted the same way.

### Acceptance

In the pull request:

- [ ] 1. The diff touches only `docs/cve-triage/evals.md` and the factory's own feature files.
- [ ] 2. The new entry stands above the v1 baseline, with exactly the heading, metadata line and table above.
- [ ] 3. Every number in the entry equals this issue, and no other measurements are added.
- [ ] 4. The note on the repeated rows, the pre-committed bar, all five findings and the "Next:" line are there, and the findings are introduced as observations from one run of 22 cases.
- [ ] 5. In the baseline entry only the "Next:" line changes, and it points to the new entry.
- [ ] 6. "Arms", "Run" and "What leaves the host" have the additions above; nothing else in the document changes.
- [ ] 7. Every option, environment variable and feedback key named in the new text exists in the code with that exact spelling.
- [ ] 8. No screenshots, LangSmith URLs, organisation ids or server hostnames.
- [ ] 9. All four checks are green.

By the maintainer (not for the factory):

- [ ] 10. Before the merge: no denylisted names, checked locally.

## Out of Scope

- Any change to code, tests, eval cases, frozen inputs, the dataset or the glossary.
- Any other document, including the README.
- Running or re-running experiments, including the repeat runs named in the "Next:" line.
- Screenshots or images.
- A change of the production model or provider.
- CI.

## Further Notes

- Follows #10 (the `ollama` provider) and #7 (the results log). Both are closed, so nothing blocks this ticket.
- The eval cases are public CVEs on the synthetic Musterbank estate, so the results can be published.
- No ADR exists for this area, so there is no conflict to flag.


