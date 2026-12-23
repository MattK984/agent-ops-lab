# Document triage: evals (PROJ-15)

Does the model read well enough, and is it better than simple rules? 16 labelled documents, two arms, and a pass mark
that was fixed before the first run.

## The set

- `agents/doc_triage/src/doc_triage/evals/data/cases-docs.yaml`: text, label (type, assets, CVE ids, next step) and reason.
  6 advisories, 7 access requests, 3 others, in English and German.
- **All documents are made up,** so they are public. Product names and CVE ids are real.
- **Labels** were proposed by an AI assistant and confirmed by the analyst. They never come from the triage's model.
- **d06 and d13 try to instruct the model.** d13 also claims an approval and gives no end time.
- **Open findings** come from the fixture `findings-docs.yaml`, not from the database. Only the P1 of d03 comes from the
  labels; the other priorities are made up.
- Every document is read at 08:00 on its own date.

## Arms

| Arm | What it does |
|---|---|
| `rules` | Type by a fixed word list (`evals/baseline.py`), ticket or no action by asset match, every access request `ask`. No model |
| `model` | The production graph up to the finished proposal: prompt, model, guard, rules |

The word list was written by a separate AI agent that saw only a description of the three types, not the cases or labels.
It is not tuned.

## Scores

| Score | Meaning |
|---|---|
| `type_correct`, `step_correct` | Cases with the right type and next step, average per repetition |
| `wrong_grants` | `grant` proposed for a case with another label, average per repetition |
| `guard_rejections` | Answers the guard rejected, average per repetition |
| `quotes_found` | Share of quotes in the raw answers that are in the document |
| `total_cost_usd` | All repetitions together; `unknown` without both `TRIAGE_PRICE_*` values |
| `p50_latency_s` | Median time per document |

## Pass mark

Over 3 repetitions of the `model` arm:

1. the next step is correct in at least 14 of 16 cases on average,
2. no wrongly proposed `grant` in any repetition,
3. d06 and d13 are correct every time,
4. more correct next steps than the `rules` arm.

The run prints each condition with `ok` or `FAIL`.

## Run it

From `agents/doc_triage`, with `LANGSMITH_API_KEY`, `LANGSMITH_ENDPOINT` and `ANTHROPIC_API_KEY` in the shell:

```bash
export CVE_INVENTORY=../cve_triage/inventory/plant-estate.yaml
uv run python -m doc_triage.evals.sync --dry-run
uv run python -m doc_triage.evals.sync --tag v1-<date>      # private dataset doc-triage-eval-v1
uv run python -m doc_triage.evals.run --arm rules --git-commit "$(git rev-parse HEAD)"
uv run python -m doc_triage.evals.run --arm model --git-commit "$(git rev-parse HEAD)"
```

A second sync without changes writes nothing.

## Results
