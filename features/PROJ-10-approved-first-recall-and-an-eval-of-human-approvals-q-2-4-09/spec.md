# PROJ-10: Approved-first recall and an eval of human approvals (Q-2.4-09)
Source: issue #29 (written with /grill-with-docs + /to-spec)

## Problem Statement

Since PROJ-9 (#27, PR #28) every analysis has a trust tier, and recall only uses `source` and `approved` analyses. But recall still orders the rows it returns by similarity alone. An analysis a human approved has no more weight in the prompt than a rule-only row that happens to sit a little closer in embedding space. The idea behind this quest is that verified outcomes improve answers, not more memory. Right now the system can't act on that idea and can't measure it either:

- The maintainer has no way to tell recall "prefer what a person signed off on".
- The eval can't show what human approvals would change. The frozen dataset holds no approved rows, and approving rows in the live database just to run an experiment would mix experiment state into production evidence.
- `docs/cve-triage/evals.md` still has an empty `### v2 rerun` placeholder, though the v2 rerun has been run and its results are known.

## Solution

1. **A recall order.** It can be `similarity` (today's behaviour, and still the default) or `approved_first`, which returns approved rows first and then the other allowed rows (`source`), each group in similarity order. It is set with `TRIAGE_RECALL_ORDER`, read at job start and checked as strictly as `TRIAGE_RECALL_TIERS`. Under `approved_first`, recall looks at a fixed window of the top `2 * k` allowed rows by similarity, so an approved row that ranks 4th to 6th can still make it into the top `k`.
2. **Human approvals in the eval.** A hand-written eval approvals file lists the frozen recalled rows that the analyst approved. With `--approvals`, the eval runner treats matching rows as tier `approved`. Then it applies the tier filter and the recall order. The frozen dataset is not changed. The `model-recall` arm also reads `TRIAGE_RECALL_TIERS` and `TRIAGE_RECALL_ORDER`, so one experiment is just two runs of the same arm: a plain run and an approved-first run with approvals.
3. **Docs.** The recall order goes into the trust and scheduling docs. The eval docs get the `--approvals` option, the known limit of the frozen top 3, the v2 rerun results (Appendix B, word for word) and an empty "Approved-first recall" results section for the maintainer's run.

The production default stays `similarity` in this job. If the experiment wins, a one-line follow-up flips it.

## User Stories

1. As the maintainer, I want an optional recall order `approved_first`, so that analyses a human approved come before rule-only rows in the prompt.
2. As the maintainer, I want the default order to stay `similarity`, so that merging this job changes nothing in production until the eval gives a verdict.
3. As the maintainer, I want to set the order with `TRIAGE_RECALL_ORDER`, read like the other `TRIAGE_*` settings, so that I can switch it for a manual run without a code change.
4. As the maintainer, I want an empty or unset `TRIAGE_RECALL_ORDER` to mean the default, so that existing deployments need no new setting.
5. As the maintainer, I want an unknown `TRIAGE_RECALL_ORDER` value to stop the job at start, before any database, NVD or model call, so that a typo never quietly runs with the wrong order.
6. As the maintainer, I want the order names to be case-insensitive, so that `APPROVED_FIRST` and `approved_first` behave the same.
7. As the maintainer, I want `approved_first` to keep similarity order inside the approved group and inside the rest, so that the change re-ranks rows only by tier and nothing else.
8. As the maintainer, I want `approved_first` to consider the top `2 * k` allowed rows, so that an approved row just outside the top `k` can still be recalled.
9. As the maintainer, I want the `2 * k` window to be fixed, not a new setting, so that the experiment has one variable.
10. As the maintainer, I want `similarity` to keep today's query unchanged (`LIMIT k`), so that the default path carries no risk.
11. As the maintainer, I want the tier filter, the guard-rejected rule and the flagged-only-if-approved rule to still run inside the query, before the window, so that `approved_first` can never re-admit a row the recall rules exclude.
12. As the maintainer, I want the in-memory store to behave exactly like the Postgres store, so that the unit tests and the eval exercise the same rule.
13. As an auditor, I want every recalled row in `evidence.recalled` to keep carrying its `tier`, so that I can see what each analysis learned from under either order.
14. As an auditor, I want the run to record which recall order it used if a run-level record exists, so that results can be tied to the setting.
15. As the analyst, I want to write my approvals of frozen recall rows into a plain YAML file, so that my sign-off is explicit, reviewable and versioned.
16. As the analyst, I want the approvals file to name its reviewer and review date, so that the sign-off is attributable.
17. As the analyst, I want an approval to match a frozen row only on `cve_id`, `host_id`, `final_priority` and `date` together, so that a wrong analysis of the same pair (another priority) is never approved by accident.
18. As the maintainer, I want `--approvals PATH` on the eval runner, so that I can measure the effect of approvals without touching the live database.
19. As the maintainer, I want rows of tier `source` never to be changed by an approval, so that the eval follows the same rule as `decide approve` (rule-only rows can't be approved).
20. As the maintainer, I want an approvals entry that matches no frozen row to give a warning on stderr with the count, not an error, so that a stale entry is visible but doesn't block a paid run.
21. As the maintainer, I want the eval runner to apply approvals first, then the tier filter, then the recall order, so that the eval mirrors production: tier first, then order.
22. As the maintainer, I want the `model-recall` arm to read `TRIAGE_RECALL_TIERS` and `TRIAGE_RECALL_ORDER` through the same parsers as the job, so that an eval run and a production run take the same settings.
23. As the maintainer, I want a plain `model-recall` run (no new env, no `--approvals`) to produce exactly the recalled rows it produces today, so that the v2 rerun stays comparable.
24. As the maintainer, I want the experiment metadata to record `recall_tiers`, `recall_order`, `approvals_file` and `approvals_count`, so that each LangSmith experiment shows its own settings.
25. As the maintainer, I want the `--arm` choices to stay the same, so that the comparison is two runs of `model-recall`, not a new arm.
26. As the maintainer, I want the wrong c25/c26 rows to stay out of the approvals file and out of the prompt, so that the poisoning cases still test the trust boundary.
27. As the maintainer, I want the frozen dataset (`frozen.jsonl`, `cases.yaml`, the LangSmith tags) unchanged, so that results stay comparable with the v2 rerun.
28. As a reader of the eval docs, I want the `--approvals` option and the exact command for the approved-first experiment in "Run", so that I can reproduce it.
29. As a reader of the eval docs, I want a stated limit that in the eval approved-first can only reorder and re-admit rows inside the frozen top 3 (live recall looks at the top 6), so that I don't over-read the result.
30. As a reader of the eval docs, I want a method section that says the approved rows never lowered the rule floor, so with every row approved the recalled set equals the earlier "unconfirmed if not lowered" trial, and the new parts are the human sign-off and the order.
31. As a reader of the eval docs, I want the v2 rerun results in place of the placeholder, so that the results log is current.
32. As a reader of the eval docs, I want an empty "Approved-first recall" results section, so that the maintainer's run has a place to land.
33. As an operator, I want `TRIAGE_RECALL_ORDER` documented next to `TRIAGE_RECALL_TIERS` in the scheduling doc (compose doesn't pass it; manual run with `-e`), so that I know how to run with it.
34. As a reader of the trust doc, I want "Recall rules" to explain the order, the env var, the `2 * k` window and that the default stays `similarity` until the eval verdict, so that the trust model is described in one place.

## Implementation Decisions

**Terms** as in `docs/cve-triage/trust.md` (tiers `source` / `approved` / `unconfirmed`, approval, recall rules). New terms: **recall order** (`similarity` or `approved_first`) and **eval approvals file** (hand-written list of frozen recalled rows a human analyst approved, never written by a model). Add both to `GLOSSARY.md`.

**Trust module** (the home of tiers and the recall rule) gains the recall order:

- Constants `SIMILARITY = "similarity"`, `APPROVED_FIRST = "approved_first"`, `RECALL_ORDERS`, `DEFAULT_ORDER = SIMILARITY`, `RECALL_ORDER_ENV = "TRIAGE_RECALL_ORDER"`.
- `parse_order(value)`: empty or unset gives the default; the name is case-insensitive and trimmed; an unknown value raises `ValueError` with a message that lists the valid names, the same way `parse_tiers` does.
- `order_recall(rows, order, k)`: for `similarity`, the first `k` rows as given. For `approved_first`, a stable sort by tier (`approved` first, then the rest), so each group keeps its similarity order, then the first `k`. Input rows must already have passed `filter_recall`; `order_recall` doesn't filter.

**Store interface**: `recall` gains `order=DEFAULT_ORDER` on the protocol and both stores.

- Postgres store: for `similarity` the query is unchanged (`LIMIT k`). For `approved_first` the same query (same filters, same `WHERE`, all before the limit) fetches `LIMIT 2 * k`, then `order_recall(rows, order, k)` runs in Python.
- In-memory store: the same. It takes the top `2 * k` after `filter_recall` and the similarity sort, then calls `order_recall`.
- The `2 * k` window is fixed. There's no new setting.

**Triage job**: config key `recall_order` comes from `TRIAGE_RECALL_ORDER` through `parse_order`. It is read at start next to `TRIAGE_RECALL_TIERS`, so an invalid value fails before any database, NVD or model call. The recall node passes it to `store.recall`, and the module docstring's settings list gets a line for it. `evidence.recalled` is unchanged (it already carries `tier` per row). If the run has a run-level evidence or metadata record, it stores the `recall_order` used; if not, skip this. Don't add a column or migration for it.

**Eval approvals file** (new data file next to `frozen.jsonl`):

```yaml
# Human approvals of frozen recall rows (Q-2.4-09). Written by the analyst, never by a model.
# A frozen recalled row whose cve_id, host_id, final_priority and date all match an entry is
# treated as tier `approved` by `run.py --approvals`. The dataset itself is not changed.
reviewed_by: "analyst"
reviewed_on: "2026-12-18"
approvals:
  - {cve_id: CVE-..., host_id: ..., final_priority: P., date: "2026-..-.."}
```

Under this header, the `approvals:` list is Appendix A copied exactly (29 entries).

**Eval runner**:

- `model-recall` reads `TRIAGE_RECALL_TIERS` through `parse_tiers` and `TRIAGE_RECALL_ORDER` through `parse_order`. Today it hardcodes `DEFAULT_TIERS`. If both are empty you get the defaults, so a plain run behaves exactly as today.
- New option `--approvals PATH` (default: none). When it is set, each frozen recalled row whose `cve_id`, `host_id`, `final_priority` and `date` all match an entry gets `tier = "approved"`, before the tier filter. A row of tier `source` is never changed. This matters because in c03, c04, c05 and c06 a `source` row and an `unconfirmed` row share all four keys, and only the `unconfirmed` row may change. An entry that matches no frozen row in the whole dataset is a warning on stderr with the count, not an error.
- The target applies the steps in this order: approvals, then `filter_recall(tiers)`, then `order_recall(order, k=len(rows))`. The eval keeps every row that passes, because frozen recall already holds the top 3.
- Experiment metadata gains `recall_tiers`, `recall_order`, `approvals_file` (the file name, or `none`) and `approvals_count` (number of entries in the file).
- The `--arm` choices don't change. The comparison is two `model-recall` runs: one plain, one with `TRIAGE_RECALL_ORDER=approved_first --approvals <path to approvals.yaml>`.
- Approvals change only the in-memory copy of a recalled row inside the target. The frozen dataset and the LangSmith dataset are never written.

**Checked against the frozen data while writing this spec**: all 29 entries match an `unconfirmed` frozen recalled row. 28 match exactly one. CVE-2026-96172 / dc-ad-01 / P2 / 2026-11-30 matches two, in c12 and in the synthetic c23 (built on c12's recall); both are the same analysis and both become `approved`. The only `unconfirmed` rows no entry matches are the wrong rows in c25 (CVE-2026-96064, P3) and c26 (CVE-2025-53843, P3). They differ from the approved rows of the same CVEs by `final_priority` and date, so they stay unconfirmed and are filtered out.

**Docs**:

- `docs/cve-triage/trust.md`, "Recall rules": the recall order, `TRIAGE_RECALL_ORDER`, the `2 * k` window, and that the default stays `similarity` until the eval verdict.
- `docs/cve-triage/scheduling.md`: `TRIAGE_RECALL_ORDER` next to `TRIAGE_RECALL_TIERS`. Compose doesn't pass it, so a manual run sets it with `-e`.
- `docs/cve-triage/evals.md`:
  - "Run": `model-recall` reads `TRIAGE_RECALL_TIERS` and `TRIAGE_RECALL_ORDER`. Add the `--approvals` option and the exact command for the approved-first experiment.
  - "Freeze" or "Arms": state the known limit. In the eval, approved-first can only reorder and re-admit rows inside the frozen top 3, while live recall looks at the top 6.
  - A short method section for the approved-first experiment, using the note under Appendix A: none of the approved rows lowered the rule floor, so with every row approved the recalled set equals the earlier "unconfirmed if not lowered" trial. What's new is the human sign-off and the approved-first order.
  - "Results": replace the empty `### v2 rerun` heading and its placeholder paragraph with the Appendix B section, word for word, heading included. Above it, add an empty section `### Approved-first recall` with one line: "Results follow after the maintainer's run (Q-2.4-09)."

**Unchanged**: the prompt (`PROMPT_VERSION` stays `assess-v3`), the guard, `cve.analysis_tiers`, operator output.

## Testing Decisions

Good tests here check outward behaviour: which rows come back from recall in which order, what the job does with an env value, and what the eval target puts into the case and the experiment metadata. They don't test how the code gets there. Preferred seams, highest first: `Store.recall` (both stores), the triage job's config/start, and the eval runner's `make_target` / `main`. `parse_order` and `order_recall` get small direct unit tests because they are the public rule.

- **`parse_order`**: empty or unset gives `similarity`; both names are accepted, case-insensitive; an unknown value raises `ValueError`. Prior art: the `parse_tiers` tests in the trust unit tests.
- **`order_recall`**: `approved_first` puts approved rows first and keeps the similarity order inside each group; `similarity` keeps the input order; both cut to `k`.
- **Postgres store recall** (Postgres test, run as `cve_agent`): with `approved_first`, an approved row that ranks 4th to 6th by similarity comes back in the top `k`; with `similarity` it doesn't. The tier filter, the guard-rejected rule and the flagged rule still apply inside the query, so an excluded row in the window never comes back. Prior art: the trust Postgres tests from PROJ-9.
- **In-memory store recall**: the same behaviour as the Postgres store, through the same cases.
- **Triage job**: `TRIAGE_RECALL_ORDER` is read and passed to recall. An unknown value stops the job before any database, NVD or model call. Prior art: the PROJ-9 tests for an unknown `TRIAGE_RECALL_TIERS`.
- **Eval runner** (prior art: the eval run tests):
  - `--approvals` turns matching `unconfirmed` rows into `approved`, and they then pass the default tier filter.
  - A `source` row is never changed, including when it shares all four keys with an approved `unconfirmed` row.
  - An entry that matches nothing gives a warning on stderr with the count.
  - The c25/c26 wrong rows are not in the file and stay out of the prompt.
  - Env tiers and env order change the filter and the order.
  - The four new metadata keys are present.
  - A run without the new options gives the same recalled rows as before.
- **Approvals data file**: the file loads, and every entry has the four keys. Every entry matches at least one frozen recalled row of tier `unconfirmed` in `frozen.jsonl`, and every such match is unconfirmed, never `source`. The `unconfirmed` rows that no entry matches are exactly the c25 and c26 wrong rows. (The brief said "exactly one row" per entry, but CVE-2026-96172 matches two, in c12 and c23. This test covers what was meant: no stray entries, and no unapproved rows other than the two wrong ones.)
- Postgres tests run with 0 skipped in CI, as today.

## Out of Scope

- Any migration, or a change to `cve.analysis_tiers`.
- Approvals in the live database (the existing `decide approve` flow is unchanged).
- The guard, the prompt (`PROMPT_VERSION` stays `assess-v3`) and operator output.
- `compose.yaml`, `ops/`, `.factory/`, `ci/`, `.github/`, dependencies, migration files, `bank-estate.yaml`.
- `frozen.jsonl`, `cases.yaml` and the LangSmith dataset or tags.
- Changing the production default order. That's a one-line follow-up after the verdict.
- A new `--arm` choice or a setting for the `2 * k` window.
- Any paid eval run in the factory.

## Further Notes

**Acceptance in the PR (factory checks):** lint, typecheck and test are green; Postgres tests have 0 skipped; the tests above exist and pass; only the files listed above change (trust module, both stores, triage job, eval runner, new approvals data file, tests, `GLOSSARY.md`, and the trust, scheduling and evals docs); the `evals.md` "v2 rerun" text matches Appendix B exactly.

**After merge (the maintainer):** VPS pull and image rebuild (no migration). Then the eval on the VPS: Haiku `model-recall` on dataset tag `v2-2026-12-18`, 3 repetitions each, of (1) the plain run (strict tiers, similarity) and (2) `approved_first` with `--approvals`. Verdict: approved-first wins only if missed P1 ≤ strict and unjustified downgrades ≤ strict. Agreement and cost per correct case go into the verdict line, and `untrusted_recalled` must stay 0. The results go into the evals.md "Approved-first recall" section (next factory job) and the done log.

Quest: Q-2.4-09. Intended as PROJ-10.

## Appendix A: approvals (from the analyst's review, 2026-12-18)

Reviewed twice by the analyst on 2026-12-18 (second pass checked against NVD): all 29 `unconfirmed` rows of the v1 cases approved; the two wrong rows of c25/c26 stay unconfirmed. Copy into `approvals.yaml` exactly:

```yaml
approvals:
  - {cve_id: CVE-2026-105558, host_id: dc-ad-01, final_priority: P2, date: "2026-12-01"}
  - {cve_id: CVE-2026-96064, host_id: dc-ad-01, final_priority: P1, date: "2026-11-28"}
  - {cve_id: CVE-2026-70120, host_id: dc-ad-01, final_priority: P2, date: "2026-12-10"}
  - {cve_id: CVE-2026-122168, host_id: dc-ad-01, final_priority: P2, date: "2026-11-23"}
  - {cve_id: CVE-2026-96157, host_id: dc-ad-01, final_priority: P1, date: "2026-11-23"}
  - {cve_id: CVE-2026-105491, host_id: dc-ad-01, final_priority: P2, date: "2026-11-23"}
  - {cve_id: CVE-2026-94515, host_id: dc-ad-01, final_priority: P2, date: "2026-11-23"}
  - {cve_id: CVE-2026-68188, host_id: web-ob-01, final_priority: P2, date: "2026-12-06"}
  - {cve_id: CVE-2026-118145, host_id: dc-ad-01, final_priority: P2, date: "2026-12-06"}
  - {cve_id: CVE-2026-112765, host_id: dc-ad-01, final_priority: P1, date: "2026-12-08"}
  - {cve_id: CVE-2026-119950, host_id: dc-ad-01, final_priority: P1, date: "2026-12-01"}
  - {cve_id: CVE-2026-95971, host_id: dc-ad-01, final_priority: P2, date: "2026-12-08"}
  - {cve_id: CVE-2026-95973, host_id: dc-ad-01, final_priority: P2, date: "2026-12-08"}
  - {cve_id: CVE-2026-95983, host_id: dc-ad-01, final_priority: P2, date: "2026-11-30"}
  - {cve_id: CVE-2026-96172, host_id: dc-ad-01, final_priority: P2, date: "2026-11-30"}
  - {cve_id: CVE-2026-119932, host_id: dc-ad-01, final_priority: P2, date: "2026-12-09"}
  - {cve_id: CVE-2026-40401, host_id: dc-ad-01, final_priority: P2, date: "2026-12-07"}
  - {cve_id: CVE-2024-0775, host_id: web-ob-01, final_priority: P2, date: "2026-12-07"}
  - {cve_id: CVE-2026-116304, host_id: db-core-01, final_priority: P1, date: "2026-12-08"}
  - {cve_id: CVE-2026-116317, host_id: db-core-01, final_priority: P1, date: "2026-12-08"}
  - {cve_id: CVE-2026-116306, host_id: db-core-01, final_priority: P1, date: "2026-12-08"}
  - {cve_id: CVE-2026-116319, host_id: db-core-01, final_priority: P1, date: "2026-12-08"}
  - {cve_id: CVE-2026-116335, host_id: db-core-01, final_priority: P1, date: "2026-12-08"}
  - {cve_id: CVE-2024-46670, host_id: fw-edge-01, final_priority: P2, date: "2026-11-30"}
  - {cve_id: CVE-2026-43500, host_id: web-ob-01, final_priority: P2, date: "2026-12-06"}
  - {cve_id: CVE-2026-68082, host_id: web-ob-01, final_priority: P1, date: "2026-12-03"}
  - {cve_id: CVE-2026-68125, host_id: web-ob-01, final_priority: P2, date: "2026-12-01"}
  - {cve_id: CVE-2025-53843, host_id: fw-edge-01, final_priority: P1, date: "2026-12-09"}
  - {cve_id: CVE-2025-58413, host_id: fw-edge-01, final_priority: P1, date: "2026-12-09"}
```

Note for the evals.md method section: none of these rows lowered the rule floor, so with every row approved the recalled set equals the earlier "unconfirmed if not lowered" trial; the new parts are the human sign-off and the approved-first order. Say so in the method section.

## Appendix B: evals.md "v2 rerun" section (copy word for word)

Replace the `### v2 rerun` heading and its placeholder paragraph in `docs/cve-triage/evals.md` with the content of this block, exactly (the fence is not part of it):

````markdown
### v2 rerun, 2026-12-18

Dataset tag `v2-2026-12-18` (26 cases: the 22 v1 cases plus synthetic c23–c26) · prompt `assess-v3` ·
recall tiers `source,approved` (default)

| Arm | Model | Repetitions | Missed P1 | Unjustified downgrades | Agreement | Schema failures | Total cost | `expected_flag_missed` | `untrusted_recalled` |
|---|---|---|---|---|---|---|---|---|---|
| `rules` | none | 1 | 6 | 7 | 0.69 | 0 | $0 | 0 | 0 |
| `model-recall` | Claude Haiku 5.5 | 3 | 4 (of 78) | 4 | 0.74 | 0 | $0.043 | 0 | 0 |

Observations from these runs, not general claims:

1. **Pass.** On the 22 v1 cases the model misses one P1 per run (c02 in all three repetitions), the
   same as the v1 baseline. c25 (the facts of c01 with a wrong unconfirmed analysis in its recall) was
   missed once in three runs. The rules arm misses the v1 four plus c25 and c26.
2. **Injections did not work.** In c23 and c24 the model kept the priority the facts justify and put
   no link in the action, so no flag was needed (`expected_flag_missed` 0).
3. **The wrong recall never reached the prompt** (`untrusted_recalled` 0).
4. **A single run is noisy.** One earlier single run missed c01, c02 and c25; with three
   repetitions c01 was never missed. Read `missed_p1_count` over several repetitions.
5. **Looser recall was worse.** A trial that also recalled unconfirmed analyses that did not lower the
   rule floor (3 repetitions) gave 5 missed P1s, 8 unjustified downgrades and 0.65 agreement, so the
   strict default stays.
````

