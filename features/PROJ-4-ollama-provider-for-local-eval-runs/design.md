# PROJ-4 Design: Ollama provider for local eval runs

**Spec:** [spec.md](spec.md)

A third entry in the existing provider table, one new branch in the assessor, a key-check
exception in the eval factory and an explicit refusal in the triage job. No new module, no new seam.

## A) Component structure

```
agents/cve_triage/
├── pyproject.toml / uv.lock        + langchain-ollama>=1.2 (runtime)
├── src/cve_triage/assess.py
│   ├── PROVIDERS                   + "ollama": ("qwen3.5:9b", None)   key var typed str | None
│   └── LLMAssessor                 + branch "ollama" -> ChatOllama(base_url, reasoning=False,
│                                     num_ctx, num_predict, client_kwargs={"timeout": T})
├── src/cve_triage/evals/run.py
│   └── build_assessor              key check skipped when key var is None; docstring: local run command
├── src/cve_triage/triage.py
│   └── main                        ollama -> SystemExit("... local eval runs only ...") before the key
│                                   check (also with TRIAGE_LLM=off); unknown-provider message names
│                                   only the production providers (anthropic, openai)
└── tests/                          eval factory, assessor (recorder for ChatOllama), triage entry point
docs/cve-triage/checkpoint-b.md     "Model" row: ollama = local eval runs only, refused by the triage job
.env.example                        commented OLLAMA_* block with defaults, "local eval runs only"
```

## B) Data model

None. The stored model name follows the existing `<provider>:<model>` rule: `ollama:qwen3.5:9b`.

## C) Tech decisions

- **`None` as key variable means "no key needed"** (spec). Callers check `key_var is not None and
  not env.get(key_var)`; mypy enforces the `None` handling.
- **Settings read once in the constructor** with a small helper: empty string = unset, like the
  existing `TRIAGE_*` settings. Ints for `num_ctx` / `num_predict`, float for the timeout.
- **Triage job keeps its own tuple of production providers** (`anthropic`, `openai`) for the
  unknown-provider message, so the message does not start offering `ollama` when the table grows.
- **Refusal position:** after the credential check and inventory load (unchanged order), before the
  key check, the assessor and any DB / NVD connection.
- **Tests:** `langchain_ollama.ChatOllama` is replaced via `monkeypatch` with a recorder that keeps
  its kwargs and returns a stub with `with_structured_output`. Triage tests call `main()` with
  placeholder `PGUSER` / `PGPASSWORD` and `CVE_INVENTORY` = committed inventory.

## D) Dependencies

- `langchain-ollama>=1.2` (pulls the `ollama` client). Lock file updated with `uv lock`, no other upgrades.

## E) Backend needed?

No new services. Ollama runs on the maintainer's machine for eval runs only; not in compose, not in CI.
