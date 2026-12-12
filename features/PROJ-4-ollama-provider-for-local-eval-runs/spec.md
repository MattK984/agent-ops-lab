# PROJ-4: Ollama provider for local eval runs
Source: issue #10 (written with /grill-with-docs + /to-spec)

## Problem Statement

The eval harness can score the rule priority and the API models, but not a local model. The next comparison runs the same 22 frozen eval cases (dataset `cve-triage-eval-v1`, tag `v1-2026-12-12`) four ways: the `rules` arm, the `model-no-recall` arm, the `model-recall` arm with Claude Haiku 5.5, and the `model-recall` arm with a local 8–12B model served by Ollama. The last run is not possible today: the harness only knows the providers `anthropic` and `openai`, and refuses `ollama`.

For regulated settings this is a real question: how much quality is lost when no data goes to an API model provider?

## Solution

Add `ollama` as a third provider, for local eval runs only. The maintainer sets `TRIAGE_LLM_PROVIDER=ollama` and runs the existing `model-recall` arm on a laptop, with the same prompt, schema, guard, evaluators and dataset as the other runs. No API key is needed for the provider.

The daily triage job refuses `ollama` with a clear message. Claude Haiku 5.5 stays the production model.

One ticket, one pull request. Nothing else about the harness changes.

## User Stories

1. As the maintainer, I want to run the `model-recall` arm against a local model, so that I can compare it with the API models on the same eval cases.
2. As the maintainer, I want the local run to use the production prompt, schema and guard, so that a score difference comes from the model and nothing else.
3. As the maintainer, I want to select the local model with the existing provider setting, so that I do not learn a new flag.
4. As the maintainer, I want a sensible default local model, so that the run works with one setting.
5. As the maintainer, I want to override the local model by name, so that I can try another one without a code change.
6. As the maintainer, I want to run without an API key for the provider, so that a local run does not need a dummy value.
7. As the maintainer, I want the Ollama address to be configurable, so that I can point the harness at a different port or machine.
8. As the maintainer, I want a context window large enough for recalled analyses, so that the prompt is not cut off without notice.
9. As the maintainer, I want a longer timeout than for the API providers, so that a slow laptop is not scored as a schema failure.
10. As the maintainer, I want thinking switched off, so that the run is faster and the structured output stays clean.
11. As the maintainer, I want each experiment to record `ollama:<model>`, so that I can tell local and API runs apart in LangSmith.
12. As the maintainer, I want token counts for local runs, so that the cost and size columns work as for the other providers.
13. As the maintainer, I want parse errors from the local model counted as schema failures, so that a weak model is not flattered.
14. As the maintainer, I want the run command written in the module docstring, so that I can repeat the run later.
15. As the maintainer, I want an unknown provider to be refused still, so that a typo never starts a run.
16. As the maintainer, I want `TRIAGE_LLM=off` to stop a model arm still, so that a local run never quietly becomes a `rules` run.
17. As a budget owner, I want a local run to report cost 0 only because both prices were set to 0, so that a missing price never looks like "free".
18. As the operator, I want the daily triage job to refuse `ollama`, so that a wrong setting cannot put an untested model in production.
19. As the operator, I want the refusal to say what `ollama` is for and what to use instead, so that I can fix the setting at once.
20. As the operator, I want the refusal before any database connection or NVD call, so that a wrong setting leaves no half-finished run.
21. As the operator, I want `anthropic` and `openai` to behave as before, so that this change carries no production risk.
22. As a risk reviewer, I want the separation between eval-only and production providers enforced in code and tested, so that I do not have to rely on documentation.
23. As a contributor, I want all new tests to run offline without Ollama, so that I need no model download.
24. As a contributor, I want the new settings listed in the example environment file with their defaults, so that I can see what can be changed.
25. As a reader of the runbook, I want the model row to say that `ollama` is for local eval runs only, so that I do not configure it on the server.

## Implementation Decisions

**Dependency**

- Add `langchain-ollama>=1.2` to the agent package's runtime dependencies and update the lock file with `uv lock`. No other direct dependency changes, and no unrelated upgrades in the lock file.

**Provider table**

- Add `ollama` with the default model `qwen3.5:9b` and `None` as the key variable. `None` means "no API key needed".
- Keep the tuple shape and type the second element as `str | None`. Both callers that look up the key must handle `None`, which mypy will enforce.

**Assessor**

- `LLMAssessor` gets its own branch for `ollama` and builds `langchain_ollama.ChatOllama` with:

  | Argument | Value |
  |---|---|
  | `model` | The given model, or the table default |
  | `base_url` | `OLLAMA_BASE_URL`, default `http://localhost:11434` |
  | `reasoning` | `False` |
  | `num_ctx` | `OLLAMA_NUM_CTX` as int, default `8192` (Ollama's own default is too short for prompts with recalled analyses) |
  | `num_predict` | `OLLAMA_NUM_PREDICT` as int, default `1024` (the same output limit as `max_tokens` for Anthropic) |
  | `client_kwargs` | `{"timeout": T}`, T = `OLLAMA_TIMEOUT_S` as float, default `300` |

- Temperature stays at the model default, as for the API providers. `TRIAGE_LLM_REASONING_EFFORT` has no effect for `ollama`.
- An empty environment variable counts as unset, like the existing settings.
- Import `ChatOllama` inside the branch, as the other two providers do.
- The structured-output call and the batch call stay as they are, so parse errors and token usage flow through the existing code. The stored model name is `ollama:qwen3.5:9b`.
- The class docstring names the third provider.

**Eval assessor factory** (`build_assessor`)

- Accept `ollama`, and skip the key check when the provider's key variable is `None`.
- Unchanged: the `TRIAGE_LLM=off` refusal, the unknown-provider refusal (its message now lists three providers) and one case per assessor call.
- The module docstring says how to run the local model, with this command. It runs on the developer's machine from the agent package directory, with Ollama running and the model pulled:

  ```
  TRIAGE_LLM_PROVIDER=ollama TRIAGE_PRICE_IN_PER_MTOK=0 TRIAGE_PRICE_OUT_PER_MTOK=0 \
    uv run python -m cve_triage.evals.run --arm model-recall --dataset-tag v1-2026-12-12 \
    --max-concurrency 1 --git-commit "$(git rev-parse HEAD)"
  ```

  `LANGSMITH_API_KEY` and `LANGSMITH_ENDPOINT` come from the shell. `--max-concurrency 1`, because Ollama serves one request at a time on a 16 GB machine.

**Triage job**

- Before the key check, `ollama` stops with `SystemExit` and this message: `TRIAGE_LLM_PROVIDER=ollama is for local eval runs only (python -m cve_triage.evals.run); the triage job uses anthropic or openai`.
- The refusal also applies with `TRIAGE_LLM=off`, like the existing unknown-provider check.
- The triage job's unknown-provider message keeps naming only `anthropic` and `openai`. It is built from the provider table today, so without care it would start to offer `ollama`.
- The docstring line that lists the providers is updated. Behaviour for `anthropic` and `openai` does not change.

**Docs** (one row or block each, nothing more)

- Checkpoint B runbook, "Model" row: `ollama` exists for local eval runs only and is refused by the triage job.
- `.env.example`: after `TRIAGE_LLM_PROVIDER`, a commented block with `OLLAMA_BASE_URL`, `OLLAMA_NUM_CTX`, `OLLAMA_NUM_PREDICT` and `OLLAMA_TIMEOUT_S` and their defaults, marked "local eval runs only".
- `GLOSSARY.md`: no change. It lists domain terms, not providers or tools. The local run is not a new arm; it is the `model-recall` arm with another provider.

## Testing Decisions

A good test here checks what a caller sees: which assessor comes back, what the chat model is built with, and which settings are refused with which message. No test uses the network, Ollama or a real model.

No new seam is needed. The tests use three that exist: the `build_assessor` factory with its injected environment, the `LLMAssessor` constructor, and the triage entry point.

- **Eval factory**
  - The refusal case that uses `ollama` as the unknown provider no longer holds. Use a provider that is really unknown instead, for example `llamafile`.
  - `ollama` without any API key gives an assessor whose `model` is `ollama:qwen3.5:9b`.
  - `TRIAGE_LLM_MODEL` overrides the model.
- **Assessor**
  - Replace `langchain_ollama.ChatOllama` with a recorder and assert the arguments: `base_url`, `num_ctx`, `num_predict` and the timeout, each with its default and with an environment override, and `reasoning is False`.
  - Clear the `OLLAMA_*` variables in the default cases, so a developer's own shell cannot change the result.
- **Triage job**
  - The entry point refuses `ollama` with the "local eval runs only" message.
  - The check comes before the database connection, so the test can call the entry point with placeholder `PGUSER` / `PGPASSWORD` and `CVE_INVENTORY` pointing at the committed inventory (the default path exists only in the container). No helper function is needed for this.
  - An unknown provider is refused, and the message does not offer `ollama`.

Prior art: the parametrized refusal test for the eval factory, the provider tests for the assessor, and the agent-credential tests that set `PGUSER` / `PGPASSWORD`.

### Acceptance

- [ ] 1. All four checks are green: ruff, ruff format, mypy, pytest. The number of passing tests goes up, and nothing is skipped that ran before.
- [ ] 2. `build_assessor` builds an `ollama` assessor without any API key. Unknown providers are still refused.
- [ ] 3. The triage job refuses `ollama` with the "local eval runs only" message. The existing tests for `anthropic` and `openai` are green and unchanged.
- [ ] 4. `ChatOllama` gets `base_url`, `reasoning=False`, `num_ctx`, `num_predict` and the timeout with the defaults above, and the four environment variables override them.
- [ ] 5. `docs/cve-triage/evals.md` has no diff.
- [ ] 6. The diff touches only: the package manifest and lock file, the assessor module, the eval run module, the triage module, tests, the checkpoint B runbook, `.env.example`, and the factory's own feature files.

## Out of Scope

- **Any edit to `docs/cve-triage/evals.md`.** The results of the four-way comparison are written there separately, after the runs.
- Running the local model or the comparison. The maintainer does that after the merge.
- Any change to arms, evaluators, metrics, the dataset, `cases.yaml`, `frozen.jsonl`, sync or freeze.
- Any change to the prompt, the `Assessment` schema, the guard or the rule priority.
- Any change to `compose.yaml`, the Dockerfile's run command or the production schedule. The local model does not run in the container.
- New CLI flags. Configuration is by environment variables only.
- A price table for local models.
- Pulling or calling a real model in tests or CI.

## Further Notes

- Coding standard 12 (docs match what runs) is met by the runbook row, `.env.example` and the module docstring. `evals.md` is left out on purpose, see above.
- The `OLLAMA_*` settings are read from the shell of a local run. `compose.yaml` does not pass them into the container, and that is intended.
- `ChatOllama` streams internally, so `OLLAMA_TIMEOUT_S` limits the wait for the next piece of output, not the whole call.
- A local run keeps the prompts away from the API model providers, but the experiment with its inputs and outputs still goes to LangSmith, as for every arm. All of it is synthetic or public data.
- No ADR exists for this area, so there is no conflict to flag.


