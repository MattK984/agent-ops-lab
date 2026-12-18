# PROJ-10 Design: Approved-first recall and an eval of human approvals

**Spec:** [spec.md](spec.md)

Recall gets a second, optional order: approved analyses first, then the other allowed rows, each
group still by similarity. Production keeps today's order. The eval runner can read a hand-written
list of human approvals and apply it to the frozen recall in memory, so the effect of approvals can
be measured without touching the live database or the frozen dataset.

## A) Component structure

```
agents/cve_triage/src/cve_triage/
├── trust.py                 recall order names, default, TRIAGE_RECALL_ORDER, parse_order(),
│                            order_recall() (approved first, stable, cut to k)
├── db.py                    Store.recall(order=…) on the protocol and both stores:
│                            similarity → unchanged query (LIMIT k)
│                            approved_first → same query with LIMIT 2*k, then order_recall()
├── triage.py                reads TRIAGE_RECALL_ORDER at start (next to the tiers), passes it to
│                            recall, records it in the LangSmith trace metadata of the run
└── evals/
    ├── data/approvals.yaml  NEW  29 analyst approvals (Appendix A), header with reviewer + date
    └── run.py               --approvals PATH; model-recall reads tiers + order from env;
                             target: approvals → filter_recall(tiers) → order_recall(order, len)
                             four new experiment metadata keys

docs/cve-triage/{trust,scheduling,evals}.md, GLOSSARY.md   recall order, approvals file, results
tests/                        test_recall_order.py (new, offline), test_trust_pg.py (Postgres case)
```

## B) Data model

No schema change, no migration. The order is a setting, not data.

- **Recall order:** `similarity` (default) or `approved_first`. Name is trimmed and case-insensitive.
- **Eval approvals file:** YAML with `reviewed_by`, `reviewed_on` and a list `approvals` of
  `{cve_id, host_id, final_priority, date}`. A frozen recalled row matches an entry only when all four
  keys are equal and its tier is `unconfirmed`; `source` rows are never changed.
- **Run record:** `cve.runs` has no settings column, and the spec forbids a new one. The run's
  LangSmith trace metadata (already `{"db_run_id": …}`) gains `recall_order`. `evidence.recalled`
  is unchanged (it already carries `tier`).

## C) Technical decisions

- **One rule, two stores.** `order_recall` lives in `trust.py`, next to `filter_recall`. Postgres
  keeps every filter in SQL and only widens the `LIMIT` to `2 * k`; the reordering then runs in
  Python on at most `2 * k` rows. The in-memory store does the same after its filter and sort, so
  both stores give identical results for the same data.
- **Default path untouched.** Under `similarity` the SQL and parameters are byte-for-byte today's.
- **Fail early.** `parse_order` raises `ValueError` like `parse_tiers`; `triage.main` turns it into
  `SystemExit` in the same `try` block, before credentials, inventory, DB, NVD or model.
- **Eval mirrors production.** `model_target` takes `tiers`, `order` and an approvals key set.
  Approvals are applied to the candidate's own copy of the recalled rows (`rebuild_candidate`
  copies each row), so the frozen inputs and the LangSmith dataset stay unchanged. `k` in the eval
  is `len(rows)`: the frozen top 3 is kept whole and only reordered.
- **Unmatched entries** are counted against all frozen lines (`load_frozen()`) when `main` starts,
  and reported as one warning line on stderr; no error.
- **Metadata:** `run_experiment` takes an optional `extra_metadata` dict; `main` passes
  `recall_tiers` (comma list), `recall_order`, `approvals_file` (file name or `none`) and
  `approvals_count`. A rules or no-recall run records the same keys (they describe the settings).

## D) Dependencies

None new. `pyyaml` is already used by the eval cases loader.

## E) Risks

- Postgres tests cannot run in the factory container (no Postgres); CI runs them with 0 skipped.
- The eval can only reorder inside the frozen top 3, while live recall looks at the top 6. Stated in
  evals.md as a known limit.
