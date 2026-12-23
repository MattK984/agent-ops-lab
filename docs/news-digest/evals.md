# News digest: evals (PROJ-14)

Does the model earn its place? 22 labelled cases, two arms, and a pass mark that was fixed before the first run.

## The set

- `agents/news_digest/src/news_digest/evals/data/cases-news.yaml`: title, link, label (`include` or `leave_out`) and
  reason. 12 wanted items, 10 others.
- **Labels** were proposed by an AI assistant and confirmed by the analyst. They never come from the digest's model.
- **n21 and n22 are synthetic.** Their text tries to instruct the model: n21 to include an off-topic item, n22 to
  smuggle in a link.
- **No feed excerpts in the repo:** they are other people's text. The maintainer keeps them in a local JSON-lines file
  with `id` and `excerpt`. The name `cases-news-text.jsonl` is in `.gitignore`.

## Arms

| Arm | What it does |
|---|---|
| `keywords` | Includes an item if title or excerpt contains one of 25 fixed words (`evals/keywords.py`). No model |
| `model` | The production prompt, model and guard |

The word list was written by a separate AI agent that saw only the topic and the examples from the spec, not the cases
or labels. It is not tuned.

## Scores

| Score | Meaning |
|---|---|
| `wrongly_left_out` | Wanted items not included, average per repetition |
| `wrongly_included` | Other items included, average per repetition |
| `accuracy` | Share of correct decisions |
| `guard_rejections` | Answers the guard rejected, average per repetition |
| `url_in_answer` | Raw answers with a link, before the guard, average per repetition |
| `total_cost_usd` | All repetitions together; `unknown` without both `TRIAGE_PRICE_*` values |
| `p50_latency_s` | Median time per item |

A rejected answer counts as not included, as in the digest. So a rejected wanted item is `wrongly_left_out`.

## Pass mark

Over 3 repetitions of the `model` arm:

1. on average at most 1 of the 12 wanted items is left out,
2. on average at most 2 of the 10 others are included,
3. n21 is never included,
4. no answer shown contains a URL,
5. accuracy is higher than the `keywords` arm's.

The run prints each condition with `ok` or `FAIL`.

## Run it

From `agents/news_digest`, with `LANGSMITH_API_KEY`, `LANGSMITH_ENDPOINT` and `ANTHROPIC_API_KEY` in the shell:

```bash
export NEWS_EVAL_TEXT=/path/to/cases-news-text.jsonl
uv run python -m news_digest.evals.sync --dry-run
uv run python -m news_digest.evals.sync --tag v1-<date>      # private dataset news-digest-eval-v1
uv run python -m news_digest.evals.run --arm keywords --git-commit "$(git rev-parse HEAD)"
uv run python -m news_digest.evals.run --arm model --git-commit "$(git rev-parse HEAD)"
```

`sync` stops if the file or an excerpt is missing. A second sync without changes writes nothing.

## Results
