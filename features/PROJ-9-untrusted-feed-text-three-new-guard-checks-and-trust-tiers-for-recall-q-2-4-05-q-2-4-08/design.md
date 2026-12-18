# PROJ-9 Design: Untrusted feed text, three new guard checks, trust tiers for recall

**Spec:** [spec.md](spec.md)

Third-party CVE text is marked as data in the prompt, the guard flags three new kinds of suspicious
answers (never rejects them), and recall learns only from rows a human or the rules stand behind.
A person can approve a model analysis; that approval is a third decision reason in the existing
append-only finding-event table. Priority rules, routing, caps, the guard's lowering rules and the
alert timing do not change.

## A) Component structure

```
db/migrations/
└── 007_trust_tiers.sql           NEW  reason + shape CHECK gain `analysis_approved`;
                                       cve.current_decisions reads only risk reasons;
                                       view cve.analysis_tiers (+ agent SELECT)

agents/cve_triage/src/cve_triage/
├── trust.py                      NEW  the tier names, the default tiers, TRIAGE_RECALL_TIERS parsing,
│                                      "which tier is this analysis" and "may this row be recalled"
│                                      (one shared rule for MemoryStore and the eval runner)
├── assess.py                     PROMPT_VERSION assess-v3; feed text under untrusted_feed_text;
│                                      two new system-prompt rules; tier on recalled entries;
│                                      input_fields() helper; cited_fields lists the allowed names
├── priority.py                   guard(): input_fields keyword + three flag-only checks
│                                      (big raise, URL in the action, unknown cited fields)
├── digest.py                     action() withholds an action the guard marked as containing a URL
├── triage.py                     reads TRIAGE_RECALL_TIERS; passes tiers to recall and input_fields
│                                      to the guard; recalled evidence gets tier + analysis id;
│                                      P1 summary rows carry needs_review and the withheld action
├── notify.py                     P1 alert line shows "⚠ needs review" for a flagged P1
├── weekly.py                     open rows also read the analysis' guard reasons (for action())
├── db.py                         recall(tiers=…) filters inside the query, before the limit;
│                                      analysis_by_id; current_decision reads risk reasons only;
│                                      pair_history gives each analysis its tier (both stores)
├── decide.py                     new `approve` action (refusals, basis, dry run)
├── explain.py                    tier on each analysis line; approval as its own history line
└── evals/                        cases v2 (c23–c26), freeze keeps synthetic lines,
                                       model-recall applies the tier filter, two new scores

tests/  test_guard_hardening.py, test_trust.py (NEW), test_trust_pg.py (NEW, Postgres),
        small additions to existing tests where an existing call needed all tiers
docs/   cve-triage/trust.md (NEW), decisions.md, scheduling.md, evals.md, README.md, GLOSSARY.md
```

## B) Data model

Nothing new is stored per analysis. The **trust tier** is derived every time it is read:

- `source`: the row was written without a model (`model = rule-only`).
- `approved`: a model row named by an `analysis_approved` decision event.
- `unconfirmed`: every other model row.

An **approval** is one row in `cve.finding_events`: event `decision`, reason `analysis_approved`,
no run, the reviewer as actor, no end date, and a rationale holding the analysis id, an optional
note, the synthetic marker and a basis (final and rule priority, guard result, needs review).
The database refuses a malformed approval (with a run, with an end date, or without the analysis id).

A new read-only view lists every analysis with its tier and the approving event; the agent role may
read it. The "latest decision per pair" view now looks only at risk acceptances and revocations, so an
approval can never hide an acceptance.

## C) Tech decisions

- **Flag, never reject.** The three new checks only add a reason and set "needs review". A raised
  priority stays raised: a missed critical costs more than a noisy one.
- **Withhold by reason, not by re-scanning text.** Operator output hides an action when the stored
  guard reasons contain the URL reason. Rows written before this change have no such reason and
  render exactly as before.
- **One tier rule in Python, one in SQL.** Postgres filters with the view inside the recall query
  (before the limit). The in-memory store and the eval runner share one Python function, so the
  eval measures what production does.
- **Freeze keeps hand-written lines.** Cases tagged `synthetic` are copied from the existing frozen
  file unchanged; only the real cases are frozen again.
- **c25/c26 reuse real cases.** They take the facts of two real estate pairs from v1 (c01 and c18)
  and add one wrong, unconfirmed recalled analysis; the rationale text says it is synthetic.
- **Invalid TRIAGE_RECALL_TIERS stops the job at start**, before any database or NVD call, like the
  other refused settings.
- **URL regex is a small, tested heuristic** (`http(s)://`, `www.`, or a bare domain with a common
  top-level domain followed by `/`). Version numbers and KB ids do not match.

## D) Dependencies

- No new packages.

## E) Backend needed?

Yes, the existing one: one new idempotent migration (007), applied by hand by the owner like 005/006.
No new service.

## Decision Log

- **Tier derived, not stored** | **Alternative:** a tier column on analyses | **Trade-off:** the
  analyses table is append-only; a derived tier needs no update and cannot drift (2026-12-18)
- **Approval as a decision reason in finding_events** | **Alternative:** new approvals table |
  **Trade-off:** one append-only decision history per pair, existing triggers and grants apply;
  every reader of risk decisions must filter by reason (done in 007 and in the stores) (2026-12-18)
- **Rules-arm regression test: v1 numbers computed over the 22 v1 cases, rows for c23–c26 added** |
  **Alternative:** recompute numbers over all 26 | **Trade-off:** the recorded v1 experiment stays
  comparable; the new cases are pinned separately (2026-12-18)
