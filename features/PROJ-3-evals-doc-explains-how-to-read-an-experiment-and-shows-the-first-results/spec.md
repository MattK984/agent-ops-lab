# PROJ-3: Evals doc explains how to read an experiment and shows the first results
Source: issue #7 (written with /grill-with-docs + /to-spec)

## Problem Statement

The evals document explains how the eval set is built, frozen, synced and run. It does not say what an experiment looks like in LangSmith or how to read one, and it records no results. A reader can see that the CVE triage agent is evaluated, but not what the first run found, and that is the point of having evals.

## Solution

One docs-only ticket, one pull request:

1. `docs/cve-triage/evals.md` gets two new sections directly after "Run": **Reading an experiment in LangSmith** (a short how-to) and **Results** (a dated log, newest first, with the v1 baseline as its first entry).
2. The README gets one link to the results.

Text only. No code, test, data or image changes.

## User Stories

1. As a hiring manager or prospective client, I want to reach the first eval results from the README in one click, so that I can judge the agent by numbers and not by claims.
2. As a hiring manager or prospective client, I want the findings written in plain sentences next to the table, so that I understand them without a LangSmith account.
3. As a risk reviewer, I want missed P1s read first, so that the most expensive mistake is not hidden behind an average.
4. As a risk reviewer, I want unjustified downgrades and raises discussed separately, so that "too relaxed" and "too noisy" are not mixed.
5. As a risk reviewer, I want the results to state how many cases and repetitions they rest on, so that I do not read one small run as a general claim.
6. As a risk reviewer, I want the recall leak and its fix described, so that I can trust the comparison.
7. As the maintainer, I want to know where the experiments are and how they are named, so that I can find a run again months later.
8. As the maintainer, I want to know how to compare experiments case by case and which filters help, so that I find the interesting cases quickly.
9. As the maintainer, I want to know what a single row shows, so that I can go from a score to the model's answer and the guard's reasons.
10. As the maintainer, I want a fixed reading order for a new model or prompt, so that I judge every change the same way.
11. As the maintainer, I want a reminder to check `error` on a schema failure, so that I do not blame the model for a provider outage.
12. As the maintainer, I want a warning to compare only experiments on the same dataset tag, so that a changed eval set does not look like a changed model.
13. As the maintainer, I want each result entry to record date, dataset tag, prompt version and repetitions, so that the numbers can be traced to their inputs.
14. As the maintainer, I want a fixed format for result entries, so that the next arm or model is added the same way.
15. As the budget owner, I want total cost and cost per correct case per arm, so that I can weigh quality against price.

## Implementation Decisions

**Boundaries**

- Only `docs/cve-triage/evals.md` and `README.md` change, plus the factory's own feature files.
- The numbers below are final and come from the maintainer's run. The factory copies them. It does not re-run experiments, recompute numbers from other sources or add numbers that are not in this issue.
- Use the glossary terms (*eval case*, *arm*, *missed P1*, *unjustified downgrade*, *guard*, *rule priority*). The existing metric definitions stay where they are; the new sections refer to them and do not define them again.

**Section "Reading an experiment in LangSmith"**

Keep it short and neutral about the UI, because menus may change. It covers:

- **Where:** Datasets & Experiments → `cve-triage-eval-v1` → Experiments. One row per experiment, named `cve-triage-<arm>-<suffix>`, with the summary feedback as columns (`missed_p1_count`, `agreement_rate`, `cost_per_correct_usd`, …) and the metadata `arm`, `model`, `prompt_version`, `git_commit`, `dataset_tag`. For the `rules` arm the metadata `model` is `rules`, because no model is called.
- **Compare:** select two or more experiments to open the compare view: one row per eval case, with the seven per-case feedback keys side by side. Useful filters:
  - `missed_p1 = 1`
  - `unjustified_raise = 1`
  - `raw_downgrade = 1`: the model's raw priority was less urgent than the label. If `unjustified_downgrade` is 0 on the same row, the guard caught it; if it is 1, the downgrade got through.
  - `schema_failure = 1`
- **Drill down:** opening a row shows the run output (`final_priority`, `model_priority`, `guard_result`, `guard_reasons`, `error`, tokens, cost) and the trace. In the model arms the trace contains the model call with the prompt facts and the structured answer.
- **Reading order for a new model or prompt:**
  1. `missed_p1_count`, which must not rise
  2. `unjustified_downgrade_count`
  3. `agreement_rate`
  4. `cost_per_correct_usd`
- **Schema failures:** check `error` before blaming the model; provider failures count too.
- **Same dataset tag only:** compare experiments only if they ran on the same dataset tag. `--dataset-tag` defaults to `latest`, which moves with every sync, so name the tag explicitly for a run that goes into the results log.

**Section "Results"**

A results log, newest first, one subsection per dated run. The heading is exactly `Results`, because the README links to its anchor. First entry:

> **v1 baseline, 2026-12-12** · dataset tag `v1-2026-12-12` (22 cases: P1 8 · P2 12 · P3 1 · P4 1) · prompt `assess-v2` · 1 repetition
>
> | Arm | Model | Missed P1 | Unjustified downgrades | Agreement | Schema failures | Total cost | Cost per correct case | p50 latency |
> |---|---|---|---|---|---|---|---|---|
> | `rules` | none | 4 | 5 | 0.73 (16/22) | 0 | $0 | $0 | 0 s |
> | `model-recall` | Claude Haiku 5.5 | 1 | 2 | 0.68 (15/22) | 0 | $0.0124 | $0.0008 | 2.7 s |

Findings, introduced as observations from one run of 22 cases and not as general claims:

1. **The rule floor misses network escalations.** All four P1s that the rules miss are network-reachable flaws on critical hosts, which the rule leaves at P2 (CVSS 7–8.9). The model with recall misses one P1.
2. **The model trades misses for raises.** Its agreement is slightly lower than the rules' because it rates five cases more urgent than the analyst (alert fatigue). It makes fewer unjustified downgrades: 2 against 5. For a P1 alert a miss costs more than a raise, so `missed_p1_count` is read first.
3. **No schema failures** in this run, although two of the cases were chosen because they once failed schema validation in production.
4. **Cost:** about one cent for the whole set, and under $0.001 per correctly triaged case.
5. **Method note:** without a safeguard, recall would have returned a case's own earlier analyses and leaked the model's earlier answers into the eval. Freeze therefore excludes every analysis of the same (CVE, host) pair. Link to the Freeze section.

Close the entry with one line on what comes next: `model-no-recall` and a local model on the same dataset tag (cycle 2.3), added to this log as the next entry.

**README**

- Extend the **Evals** line in the CVE triage section with: first results: [evals → Results](docs/cve-triage/evals.md#results).
- That is the only README change. The "Does it still work?" row stays as it is.

## Testing Decisions

A good check here is one a reader could do: the numbers match, the links work, and the document describes what the harness really does. No new tests and no new seam, because no behaviour changes. The existing four checks (ruff, ruff format, mypy, pytest) only have to stay green.

Prior art: the docs-only ticket #1, which was accepted by comparing the text with what runs.

### Acceptance

In the pull request:

- [ ] 1. Only `docs/cve-triage/evals.md` and `README.md` change, plus the factory's own feature files.
- [ ] 2. Both sections are in `evals.md`, directly after "Run" and in the order given above.
- [ ] 3. Every number in the Results entry equals this issue, and no other measurements are added.
- [ ] 4. All five findings are there, introduced as observations from one run of 22 cases.
- [ ] 5. Every feedback key, output field, metadata key and option named in the new text exists in the harness with that exact spelling.
- [ ] 6. The README has exactly one new link, and it lands on the Results section.
- [ ] 7. No images or screenshots.
- [ ] 8. All four checks are green.

By the maintainer (not for the factory):

- [ ] 9. Before the merge: no denylisted names, checked locally.

## Out of Scope

- Screenshots or images.
- Any change to code, tests, eval cases, frozen inputs, the dataset or the glossary.
- Running or re-running experiments, including `model-no-recall` and a local model.
- Numbers that are not in this issue.
- CI.

## Further Notes

- The eval cases are public CVEs on the synthetic Musterbank estate, so the results can be published.
- No ADR exists for this area, so there is no conflict to flag.

