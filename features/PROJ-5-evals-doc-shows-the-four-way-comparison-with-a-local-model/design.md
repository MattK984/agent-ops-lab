# PROJ-5 Design: Evals doc shows the four-way comparison with a local model

**Spec:** [spec.md](spec.md)

Docs-only. Nothing runs differently; one Markdown file gains text. Every name in the new text is
taken from the code as it is today (`agents/cve_triage/src/cve_triage/`, `.env.example`).

## A) Component structure

```
docs/cve-triage/evals.md
├── The eval set                                    (unchanged)
├── Arms                                            (+ one sentence on `ollama` in the last bullet)
├── Metrics / Freeze / Sync                         (unchanged)
├── Run                                             (+ "Local model" paragraph, command, OLLAMA_* line,
│                                                      after "To compare models …")
├── Reading an experiment in LangSmith              (unchanged)
├── Results
│   ├── v1 four-way comparison, 2026-12-12          (NEW, on top: metadata line, 4-row table, note on
│   │                                                  repeated rows, pre-committed bar, five findings, Next)
│   └── v1 baseline, 2026-12-12                     (only "Next:" → "done in the four-way comparison above.")
├── What leaves the host                            (+ one sentence on Ollama / OLLAMA_BASE_URL)
└── Adding an eval case                             (unchanged)
```

## B) Data model

None. Heading, metadata line, table and numbers are copied verbatim from the spec; nothing is
recomputed or re-rounded.

## C) Tech decisions

- **Names checked against the code:** `--arm`, `--dataset-tag`, `--max-concurrency`, `--repetitions`,
  `--git-commit` (`evals/run.py`); `TRIAGE_LLM_PROVIDER`, `TRIAGE_PRICE_IN_PER_MTOK`,
  `TRIAGE_PRICE_OUT_PER_MTOK`, `LANGSMITH_API_KEY`, `LANGSMITH_ENDPOINT`, `OLLAMA_BASE_URL` and the
  other `OLLAMA_*` settings (`assess.py`, `.env.example`); `missed_p1_count`, `schema_failure`
  (`evals/metrics.py`); `Assessment` (`assess.py`); the triage job's refusal of `ollama` (`triage.py`).
- **Local command uses `uv run` from `agents/cve_triage`, not `docker compose`:** the local arm runs on
  the developer's machine next to Ollama; the command is the one in the `run.py` docstring and the spec.
- **Findings intro reuses the baseline's sentence** ("These are observations from one run of 22 cases,
  not general claims"), so both entries read the same way.

## D) Dependencies

- No new packages.

## E) Backend needed?

No. Text only.

## Decision Log

- **Note and bar as plain paragraphs between table and findings:** | **Alternative:** extra findings | **Trade-off:** the spec orders them that way and keeps exactly five findings. (2026-12-12)
