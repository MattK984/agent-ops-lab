"""CVE triage agent (Q-2.1-04), checkpoints A + B.

    reconcile -> fetch_nvd -> normalize -> match_inventory -> merge -> persist -> select -> recall
              -> assess -> guard -> persist_analyses -> summarize -> digest
    (no matches / nothing new: straight to summarize -> digest)

Current-finding state (Q-2.3-06, reconcile.py): `reconcile` re-matches every known pair against
the inventory (no NVD, no model call) and decides retirements, reopenings and host-fact changes;
`merge` combines its matches with the NVD window's and writes the run's finding events in one
transaction, before persist/select.

Checkpoint A (deterministic): window since the last successful run, NVD fetch with a
pre-filter, normalise, CPE/version match, store runs/CVEs/matches.

Checkpoint B:
- select: affected (CVE, host) pairs that are new or whose (result, CVSS, KEV, host facts) changed
  since the last analysis; route llm / rule-only / cap / bundle (see assess.py)
- recall: local embedding of each case, top-k similar earlier analyses from pgvector, only of the
  trust tiers in TRIAGE_RECALL_TIERS (default source,approved; see trust.py), in the order
  TRIAGE_RECALL_ORDER (default similarity; approved_first puts approved rows first, PROJ-10)
- assess: TRIAGE_LLM_PROVIDER anthropic (default claude-haiku-5-5) or openai (default gpt-6-luna),
  TRIAGE_LLM_MODEL overrides the model; structured output (ollama is refused: local eval runs only)
- guard: deterministic checks (priority.py); the rule floor wins on any doubt
- persist_analyses: append-only rows in cve.analyses, with embedding and evidence
- digest: markdown in cve.digests (and on stdout)
- delivery (Q-2.1-05): TRIAGE_NOTIFY=p1 sends a Telegram alert when the run has new P1s (notify.py)
- deferred pass (Q-2.1-05): TRIAGE_DEFERRED_CAP > 0 assesses that many backlog pairs after the run
  (KEV, CVSS, oldest first), as its own run with a zero-width window; open pairs only, and a pair
  that is no longer affected is retired on the way and the cap filled from the next ones

Estates (PROJ-11): CVE_INVENTORY picks the inventory, its `sector` the profile (prompt, schema, guard
check). The job stops before any NVD or model call if the database belongs to another estate.
TRIAGE_BASELINE=on also reads the known CVEs of the inventory's products once (baseline.py).

    python -m cve_triage.triage            # or: docker compose run --rm cve-triage
"""

from __future__ import annotations

import json
import os
import uuid
from collections import Counter
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any, TypedDict, cast

from langgraph.graph import END, START, StateGraph

from cve_triage import nvd, reconcile
from cve_triage.assess import (
    BUNDLE,
    CAP,
    LLM,
    OT,
    Assessor,
    Candidate,
    Outcome,
    input_fields,
    profile_for,
    prompt_facts,
    select_candidates,
)
from cve_triage.baseline import (
    BASELINE_ENV,
    BaselineFetcher,
    parse_baseline,
)
from cve_triage.db import Store
from cve_triage.digest import action, estate_name, render
from cve_triage.matcher import AFFECTED, NEEDS_REVIEW, Inventory, MatchResult, match_cve
from cve_triage.memory import Embedder, case_text
from cve_triage.normalize import NormalizedCve, normalize
from cve_triage.priority import guard as run_guard
from cve_triage.trust import (
    DEFAULT_ORDER,
    DEFAULT_TIERS,
    RECALL_ORDER_ENV,
    RECALL_TIERS_ENV,
    parse_order,
    parse_tiers,
)

DEFAULT_INVENTORY = "/app/inventory/bank-estate.yaml"
# The providers the daily job may use; the rest of assess.PROVIDERS is for local eval runs only
PRODUCTION_PROVIDERS = ("anthropic", "openai")
OVERLAP = timedelta(
    minutes=15
)  # re-read the tail of the last window; upserts are idempotent

PageFetcher = Callable[[datetime, datetime], Iterator[list[dict[str, Any]]]]


class State(TypedDict, total=False):
    run_id: int
    window_start: str
    window_end: str
    fetched: int
    candidates: list[
        dict[str, Any]
    ]  # raw NVD records that passed the pre-filter (cleared after persist)
    candidate_count: int
    normalized: list[NormalizedCve]
    matches: list[MatchResult]
    stored_cves: int
    stored_matches: int
    summary: dict[str, Any]
    # checkpoint B
    trace_id: str
    assess_candidates: list[Candidate]
    assess_stats: dict[str, int]
    outcomes: dict[str, Outcome]  # "cve|host" -> model outcome (llm route only)
    analyses: list[dict[str, Any]]  # rows written to cve.analyses (embedding stripped)
    stored_analyses: int
    digest: str
    # deferred pass (Q-2.1-05 step 4)
    backlog: dict[str, int]
    # current-finding state (PROJ-7)
    reconcile_plan: reconcile.Plan
    reconcile: dict[str, Any]  # counts for the summary
    software_changed: list[tuple[str, str]]  # assess again, same fingerprint (PROJ-22)
    stored_events: int


class Settings(TypedDict, total=False):
    min_cvss: float  # TRIAGE_LLM_MIN_CVSS, default 7.0
    cap: int  # TRIAGE_LLM_CAP, default 40
    recall_k: int  # TRIAGE_RECALL_K, default 3
    recall_tiers: tuple[
        str, ...
    ]  # TRIAGE_RECALL_TIERS, default source,approved (PROJ-9)
    recall_order: str  # TRIAGE_RECALL_ORDER, default similarity (PROJ-10)
    price_in: float | None  # USD per million input tokens (TRIAGE_PRICE_IN_PER_MTOK)
    price_out: float | None  # USD per million output tokens (TRIAGE_PRICE_OUT_PER_MTOK)


SOURCE_NVD, SOURCE_DEFERRED = "nvd", "deferred"

DEFAULT_SETTINGS: Settings = {
    "min_cvss": 7.0,
    "cap": 40,
    "recall_k": 3,
    "recall_tiers": DEFAULT_TIERS,
    "recall_order": DEFAULT_ORDER,
    "price_in": None,
    "price_out": None,
}


def _k(cve_id: str, host_id: str) -> str:
    return f"{cve_id}|{host_id}"


def _parse_ts(value: str) -> datetime:
    ts = datetime.fromisoformat(value)
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


def compute_window(
    store: Store,
    now: datetime | None = None,
    backfill_days: int = 7,
    start_override: str | None = None,
    end_override: str | None = None,
) -> tuple[datetime, datetime]:
    end = (
        _parse_ts(end_override)
        if end_override
        else (now or datetime.now(UTC)).replace(microsecond=0)
    )
    if start_override:
        start = _parse_ts(start_override)
    else:
        last = store.last_ok_window_end()
        start = (last - OVERLAP) if last else end - timedelta(days=backfill_days)
    if start >= end:
        raise ValueError(f"empty window: {start.isoformat()} >= {end.isoformat()}")
    return start.astimezone(UTC), end.astimezone(UTC)


def build_graph(
    store: Store,
    inventory: Inventory,
    fetch_pages: PageFetcher = nvd.iter_modified,
    assessor: Assessor | None = None,
    embedder: Embedder | None = None,
    settings: Settings | None = None,
    source: str = SOURCE_NVD,
    deferred_cap: int = 0,
):
    """source "nvd": fetch the window from NVD (the daily run).
    source "deferred": no NVD call; take the first `deferred_cap` pairs of the deferred backlog
    (KEV, CVSS, age), re-match them against the current inventory and assess them."""
    cfg: Settings = {**DEFAULT_SETTINGS, **(settings or {})}
    model_name = getattr(assessor, "model", None) or "none"
    profile = profile_for(inventory.sector)
    embeddings: dict[
        str, list[float]
    ] = {}  # kept out of graph state, so traces stay small

    def fetch_nvd(state: State) -> State:
        fetched = 0
        keep: list[dict[str, Any]] = []
        for page in fetch_pages(
            datetime.fromisoformat(state["window_start"]),
            datetime.fromisoformat(state["window_end"]),
        ):
            fetched += len(page)
            keep.extend(r for r in page if inventory.is_candidate(r))
        return {"fetched": fetched, "candidates": keep, "candidate_count": len(keep)}

    def reconcile_node(state: State) -> State:
        return {"reconcile_plan": reconcile.plan(store, inventory)}

    def merge(state: State) -> State:
        p = state.get("reconcile_plan") or reconcile.Plan()
        m = reconcile.merge(p, state["matches"], state["normalized"], inventory)
        return {
            "matches": m.matches,
            "normalized": m.normalized,
            "reconcile": m.counts,
            "software_changed": m.software_changed,
            "stored_events": store.save_finding_events(state["run_id"], m.events),
            "reconcile_plan": reconcile.Plan(),  # decided and written; keep state small
        }

    def load_deferred(state: State) -> State:
        backlog = store.deferred_backlog()
        hosts = {h.id for h in inventory.hosts}
        matched: dict[str, tuple[NormalizedCve, list[MatchResult]]] = {}
        wanted: set[tuple[str, str]] = set()
        raws: dict[str, dict[str, Any]] = {}
        retire: list[dict[str, Any]] = []
        # walk in backlog order; re-match each pair against today's inventory. A pair that is no
        # longer affected is retired and does not use a cap slot.
        for r in backlog:
            if len(wanted) >= deferred_cap:
                break
            c, h = r["cve_id"], r["host_id"]
            if c not in matched:
                n = normalize(r["raw"])
                matched[c] = (n, match_cve(n, inventory))
            results = [m for m in matched[c][1] if m.host_id == h]
            reason = reconcile.no_longer_affected(results, h in hosts)
            if reason is not None:
                retire.append(
                    reconcile.retire_event(
                        c, h, reason, results, inventory, source="backlog"
                    )
                )
                continue
            wanted.add((c, h))
            raws[c] = r["raw"]
        stored_events = store.save_finding_events(state["run_id"], retire)
        return {
            "fetched": 0,
            "candidates": list(raws.values()),
            "candidate_count": len(raws),
            "normalized": [matched[c][0] for c in raws],
            "matches": [
                m
                for c in raws
                for m in matched[c][1]
                if (m.cve_id, m.host_id) in wanted
            ],
            "stored_events": stored_events,
            "backlog": {
                "before": len(backlog),
                "picked": len(wanted),
                "retired": len(retire),
            },
        }

    def normalize_node(state: State) -> State:
        return {"normalized": [normalize(r) for r in state["candidates"]]}

    def match_inventory(state: State) -> State:
        out: list[MatchResult] = []
        for cve in state["normalized"]:
            out.extend(match_cve(cve, inventory))
        return {"matches": out}

    def route_matches(state: State) -> str:
        return "persist" if state["matches"] else "summarize"

    def persist(state: State) -> State:
        matched_ids = {m.cve_id for m in state["matches"]}
        raw_by_id = {r["id"]: r for r in state["candidates"]}
        # CVEs that came from reconcile are already stored (their record is what was re-matched)
        cves = [
            (n, raw_by_id[n.cve_id])
            for n in state["normalized"]
            if n.cve_id in matched_ids and n.cve_id in raw_by_id
        ]
        return {
            "stored_cves": store.save_cves(cves),
            "stored_matches": store.save_matches(state["run_id"], state["matches"]),
            "candidates": [],  # raw NVD JSON is stored now; drop it from state (memory, trace size)
        }

    # ------------------------------------------------------------ checkpoint B

    def select(state: State) -> State:
        by_id = {n.cve_id: n for n in state["normalized"]}
        keys = sorted(
            {(m.cve_id, m.host_id) for m in state["matches"] if m.result == AFFECTED}
        )
        previous = store.latest_fingerprints(keys)
        cands, stats = select_candidates(
            state["matches"],
            by_id,
            inventory,
            previous,
            min_cvss=cfg["min_cvss"],
            cap=cfg["cap"],
            llm_enabled=assessor is not None,
            reassess=set(state.get("software_changed", [])),
        )
        return {"assess_candidates": cands, "assess_stats": stats}

    def route_selected(state: State) -> str:
        return "recall" if state["assess_candidates"] else "summarize"

    def recall(state: State) -> State:
        cands = state["assess_candidates"]
        # Bundled rows get no embedding: they are never recalled, and hundreds of near-identical
        # vectors would fill the vector index's candidate list, which is filtered only afterwards
        embed = [c for c in cands if c.route != BUNDLE]
        if embedder is None or not embed:
            return {}
        vectors = embedder([case_text(c) for c in embed])
        for c, v in zip(embed, vectors):
            embeddings[_k(*c.key)] = v
            if c.route == LLM:
                c.recalled = store.recall(
                    v,
                    cfg["recall_k"],
                    state["run_id"],
                    tiers=cfg["recall_tiers"],
                    order=cfg["recall_order"],
                )
        return {"assess_candidates": cands}

    def assess(state: State) -> State:
        todo = [c for c in state["assess_candidates"] if c.route == LLM]
        if not todo or assessor is None:
            return {"outcomes": {}}
        return {"outcomes": {_k(*c.key): o for c, o in zip(todo, assessor(todo))}}

    def guard_node(state: State) -> State:
        rows = []
        for c in state["assess_candidates"]:
            controls = list(c.host.get("compensating_controls") or [])
            base_evidence = {
                "fingerprint": c.fingerprint,
                "previous_fingerprint": c.previous,
                "route": c.route,
                "cpes": c.cpes,
                "rule_reason": c.rule_reason,
                "cvss": c.cve.get("cvss_score"),
                "kev": c.cve.get("kev_added"),
                "recalled": [
                    {
                        "analysis_id": r.get("analysis_id"),
                        "tier": r.get("tier"),
                        "cve_id": r["cve_id"],
                        "host_id": r["host_id"],
                        "final_priority": r["final_priority"],
                        "similarity": r.get("similarity"),
                    }
                    for r in c.recalled
                ],
            }
            if c.route == LLM:
                o = state["outcomes"].get(_k(*c.key)) or Outcome(None, "no outcome")
                a = o.assessment
                g = run_guard(
                    cve_id=c.cve_id,
                    host_id=c.host_id,
                    rule=c.rule_priority,
                    controls=controls,
                    output=a,
                    error=o.error,
                    allowed_cve_ids={r["cve_id"] for r in c.recalled},
                    input_fields=input_fields(prompt_facts(c)),
                    ot=profile is OT,
                    patch_window=c.host.get("patch_window"),
                    kev=bool(c.cve.get("kev_added")),
                )
                rationale = (
                    (a.rationale.strip() if a and g.result != "rejected" else "")
                    or f"Rule priority kept: {c.rule_reason}. Model output rejected by guard."
                )
                rejected = g.result == "rejected"
                evidence = {
                    **base_evidence,
                    "model_priority": a.priority if a else None,
                    "cited_fields": a.cited_fields if a else [],
                    "compensating_control": a.compensating_control if a else None,
                    "guard_reasons": g.reasons,
                    "model_error": o.error,
                    "tokens": {"input": o.input_tokens, "output": o.output_tokens},
                }
                if rejected and a is not None:
                    # Q-2.1-08: a rejected answer is kept for audit only, never in the columns
                    # that operator output (alert, daily and weekly digest) reads
                    evidence["rejected_output"] = {
                        "cve_id": a.cve_id,
                        "host_id": a.host_id,
                        "priority": a.priority,
                        "rationale": a.rationale,
                        "recommended_action": a.recommended_action,
                    }
                rows.append(
                    {
                        "final_priority": g.final_priority,
                        "guard_result": g.result,
                        "needs_review": g.needs_review,
                        "rationale": rationale,
                        "recommended_action": None
                        if rejected or a is None
                        else a.recommended_action,
                        "model": model_name,
                        "evidence": evidence,
                        "_c": c,
                    }
                )
            else:
                why = (
                    f"fixed by the {c.patch_bundle}"
                    if c.route == BUNDLE
                    else (
                        "over the LLM cap for this run"
                        if assessor is not None
                        else "LLM disabled"
                    )
                    if c.route == CAP
                    else f"below the LLM threshold (CVSS < {cfg['min_cvss']}, not KEV)"
                )
                evidence = {**base_evidence, "guard_reasons": [f"rule-only: {why}"]}
                if c.route == BUNDLE:
                    evidence["patch_bundle"] = c.patch_bundle
                if c.route == CAP:
                    # deferred: the fingerprint never equals a real one, so the pair is assessed
                    # by the model the next time it appears (new NVD version or a window replay)
                    evidence["fingerprint"] = {**c.fingerprint, "deferred": True}
                rows.append(
                    {
                        "final_priority": c.rule_priority,
                        "guard_result": "passed",
                        "needs_review": c.route == CAP,
                        "rationale": f"Rule priority: {c.rule_reason}. Not sent to the model: {why}.",
                        "recommended_action": None,
                        "model": "rule-only",
                        "evidence": evidence,
                        "_c": c,
                    }
                )
        analyses = []
        for r in rows:
            c = cast(Candidate, r.pop("_c"))  # stored by the loop above
            analyses.append(
                {
                    **r,
                    "run_id": state["run_id"],
                    "cve_id": c.cve_id,
                    "host_id": c.host_id,
                    "rule_priority": c.rule_priority,
                    "prompt_version": profile.prompt_version,
                    "langsmith_run_id": state.get("trace_id"),
                }
            )
        return {"analyses": analyses}

    def persist_analyses(state: State) -> State:
        rows = [
            {**a, "embedding": embeddings.get(_k(a["cve_id"], a["host_id"]))}
            for a in state["analyses"]
        ]
        return {"stored_analyses": store.save_analyses(rows)}

    # ------------------------------------------------------------ report

    def summarize(state: State) -> State:
        matches = state.get("matches", [])
        by_result = Counter(m.result for m in matches)
        by_host: dict[str, Counter] = {}
        for m in matches:
            by_host.setdefault(m.host_id, Counter())[m.result] += 1
        actionable = [m for m in matches if m.result in (AFFECTED, NEEDS_REVIEW)]
        analyses = state.get("analyses", [])
        tin = sum(a["evidence"].get("tokens", {}).get("input", 0) for a in analyses)
        tout = sum(a["evidence"].get("tokens", {}).get("output", 0) for a in analyses)
        cost = None
        if cfg["price_in"] is not None and cfg["price_out"] is not None:
            cost = round(tin / 1e6 * cfg["price_in"] + tout / 1e6 * cfg["price_out"], 4)
        nr = [m for m in matches if m.result == NEEDS_REVIEW]
        summary = {
            "run_id": state["run_id"],
            "window_start": state["window_start"],
            "window_end": state["window_end"],
            "fetched": state.get("fetched", 0),
            "candidates": state.get("candidate_count", 0),
            "match_rows": len(matches),
            "by_result": dict(sorted(by_result.items())),
            "by_host": {h: dict(sorted(c.items())) for h, c in sorted(by_host.items())},
            "actionable_sample": [
                f"{m.cve_id} -> {m.host_id} ({m.result})" for m in actionable[:15]
            ],
            "stored_cves": state.get("stored_cves", 0),
            "needs_review": {"rows": len(nr), "cves": len({m.cve_id for m in nr})},
            "assessment": state.get("assess_stats", {}),
            "guard": dict(sorted(Counter(a["guard_result"] for a in analyses).items())),
            "final_priority": dict(
                sorted(Counter(a["final_priority"] for a in analyses).items())
            ),
            # new or changed P1s of this run, for the daily alert (notify.py)
            "p1": sorted(
                (
                    {
                        "host_id": a["host_id"],
                        "cve_id": a["cve_id"],
                        "cvss": a["evidence"].get("cvss"),
                        "kev": bool(a["evidence"].get("kev")),
                        "route": a["evidence"].get("route", "llm"),
                        "rule_priority": a["rule_priority"],
                        "guard_result": a["guard_result"],
                        "rejected": a["guard_result"] == "rejected",
                        "needs_review": bool(a.get("needs_review")),
                        # an action with a URL is withheld here already (digest.action)
                        "action": None
                        if a["guard_result"] == "rejected"
                        else (action(a) or None),
                    }
                    for a in analyses
                    if a["final_priority"] == "P1"
                ),
                key=lambda r: (-(r["cvss"] or 0), r["host_id"], r["cve_id"]),
            ),
            "stored_analyses": state.get("stored_analyses", 0),
            "usage": {"input_tokens": tin, "output_tokens": tout, "cost_usd": cost},
            "model": model_name,
            "prompt_version": profile.prompt_version,
            "langsmith_run_id": state.get("trace_id"),
            "pass": source,
        }
        if profile is OT:
            summary["estate"] = estate_name(inventory)  # named in the Telegram alert
        if isinstance(fetch_pages, BaselineFetcher):
            summary["baseline"] = True
        if source == SOURCE_DEFERRED:
            summary["backlog"] = dict(state.get("backlog", {}))
        else:
            summary["reconcile"] = state.get("reconcile") or reconcile.empty_counts()
        return {"summary": summary}

    def digest(state: State) -> State:
        md = render(state["summary"], state.get("analyses", []), inventory)
        store.save_digest(state["run_id"], md)
        return {"digest": md}

    g = StateGraph(State)
    front = (
        [("load_deferred", load_deferred)]
        if source == SOURCE_DEFERRED
        else [
            ("reconcile", reconcile_node),
            ("fetch_nvd", fetch_nvd),
            ("normalize", normalize_node),
            ("match_inventory", match_inventory),
            ("merge", merge),
        ]
    )
    for name, fn in front + [
        ("persist", persist),
        ("select", select),
        ("recall", recall),
        ("assess", assess),
        ("guard", guard_node),
        ("persist_analyses", persist_analyses),
        ("summarize", summarize),
        ("digest", digest),
    ]:
        g.add_node(name, fn)
    if source == SOURCE_DEFERRED:
        g.add_edge(START, "load_deferred")
        g.add_conditional_edges(
            "load_deferred", route_matches, ["persist", "summarize"]
        )
    else:
        g.add_edge(START, "reconcile")
        g.add_edge("reconcile", "fetch_nvd")
        g.add_edge("fetch_nvd", "normalize")
        g.add_edge("normalize", "match_inventory")
        # merge always runs: a quiet NVD day still records retirements
        g.add_edge("match_inventory", "merge")
        g.add_conditional_edges("merge", route_matches, ["persist", "summarize"])
    # Neither model nor embedder: checkpoint-A behaviour (deterministic part only)
    g.add_conditional_edges(
        "persist",
        lambda _: "select" if (assessor or embedder) else "summarize",
        ["select", "summarize"],
    )
    g.add_conditional_edges("select", route_selected, ["recall", "summarize"])
    g.add_edge("recall", "assess")
    g.add_edge("assess", "guard")
    g.add_edge("guard", "persist_analyses")
    g.add_edge("persist_analyses", "summarize")
    g.add_edge("summarize", "digest")
    g.add_edge("digest", END)
    return g.compile()


def run(
    store: Store,
    inventory: Inventory,
    fetch_pages: PageFetcher = nvd.iter_modified,
    *,
    now: datetime | None = None,
    backfill_days: int = 7,
    start_override: str | None = None,
    end_override: str | None = None,
    assessor: Assessor | None = None,
    embedder: Embedder | None = None,
    settings: Settings | None = None,
    source: str = SOURCE_NVD,
    deferred_cap: int = 0,
) -> dict[str, Any]:
    """One full run with bookkeeping in cve.runs. Returns the summary (digest under "digest").

    source="deferred" is the backlog pass: a zero-width window at the last successful window end,
    so it never moves where the next daily run starts reading NVD.

    Exits before the run row and any NVD or model call if the store belongs to another estate."""
    foreign = reconcile.foreign_estate(store, inventory)
    if foreign:
        raise SystemExit(foreign)
    if source == SOURCE_DEFERRED:
        start = end = store.last_ok_window_end() or (now or datetime.now(UTC))
        tags = ["q-2.1-05", "deferred-pass"]
    else:
        start, end = compute_window(
            store, now, backfill_days, start_override, end_override
        )
        tags = ["q-2.1-04", "checkpoint-b"]
    run_id = store.start_run(start, end)
    trace_id = str(uuid.uuid4())
    # the run-level record of the recall order (PROJ-10): the run's trace metadata
    recall_order = (settings or {}).get("recall_order", DEFAULT_ORDER)
    try:
        out = build_graph(
            store,
            inventory,
            fetch_pages,
            assessor,
            embedder,
            settings,
            source,
            deferred_cap,
        ).invoke(
            {
                "run_id": run_id,
                "window_start": start.isoformat(),
                "window_end": end.isoformat(),
                "trace_id": trace_id,
            },
            config={
                "run_name": "cve-triage"
                if source == SOURCE_NVD
                else "cve-triage-deferred",
                "run_id": trace_id,
                "tags": tags,
                "metadata": {
                    "db_run_id": run_id,
                    "recall_order": recall_order,
                    "estate": inventory.organisation,
                    "sector": inventory.sector,
                },
            },
        )
    except Exception as exc:
        store.finish_run(
            run_id,
            status="failed",
            langsmith_trace=trace_id,
            error=f"{type(exc).__name__}: {exc}"[:2000],
        )
        raise
    s = out["summary"]
    store.finish_run(
        run_id,
        status="ok",
        cves_fetched=s["fetched"],
        matches_found=s["by_result"].get(AFFECTED, 0)
        + s["by_result"].get(NEEDS_REVIEW, 0),
        langsmith_trace=trace_id,
        cost_usd=s["usage"]["cost_usd"],
    )
    s["digest"] = out.get("digest", "")
    if source == SOURCE_DEFERRED:
        s["backlog"]["left"] = len(store.deferred_backlog())
    return s


def _float_env(name: str) -> float | None:
    v = os.getenv(name)
    return float(v) if v else None


def main() -> None:
    from cve_triage.assess import PROVIDERS, LLMAssessor
    from cve_triage.db import (
        PostgresStore,
        require_agent_credentials,
        require_least_privilege,
    )

    try:  # refused at start, before any DB, NVD or model call
        recall_tiers = parse_tiers(os.getenv(RECALL_TIERS_ENV))
        recall_order = parse_order(os.getenv(RECALL_ORDER_ENV))
        baseline = parse_baseline(os.getenv(BASELINE_ENV))
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    require_agent_credentials()
    from cve_triage.memory import FastEmbedder

    inventory = Inventory.load(os.getenv("CVE_INVENTORY") or DEFAULT_INVENTORY)
    llm_on = os.getenv("TRIAGE_LLM", "on").lower() not in ("off", "0", "false")
    provider = (os.getenv("TRIAGE_LLM_PROVIDER") or "anthropic").lower()
    if (
        provider == "ollama"
    ):  # refused even with TRIAGE_LLM=off, before any DB or NVD call
        raise SystemExit(
            "TRIAGE_LLM_PROVIDER=ollama is for local eval runs only "
            "(python -m cve_triage.evals.run); the triage job uses anthropic or openai"
        )
    if provider not in PRODUCTION_PROVIDERS:
        raise SystemExit(
            f"TRIAGE_LLM_PROVIDER must be one of {sorted(PRODUCTION_PROVIDERS)}, not {provider!r}"
        )
    key_var = PROVIDERS[provider][1]
    if llm_on and key_var is not None and not os.getenv(key_var):
        raise SystemExit(
            f"{key_var} is not set for provider {provider} (or set TRIAGE_LLM=off for a rule-only run)"
        )
    assessor = (
        LLMAssessor(
            provider,
            os.getenv("TRIAGE_LLM_MODEL") or None,
            reasoning_effort=os.getenv("TRIAGE_LLM_REASONING_EFFORT") or None,
            profile=profile_for(inventory.sector),
        )
        if llm_on
        else None
    )
    settings: Settings = {
        "min_cvss": float(os.getenv("TRIAGE_LLM_MIN_CVSS") or 7.0),
        "cap": int(os.getenv("TRIAGE_LLM_CAP") or 40),
        "recall_k": int(os.getenv("TRIAGE_RECALL_K") or 3),
        "recall_tiers": recall_tiers,
        "recall_order": recall_order,
        "price_in": _float_env("TRIAGE_PRICE_IN_PER_MTOK"),
        "price_out": _float_env("TRIAGE_PRICE_OUT_PER_MTOK"),
    }
    from cve_triage import notify

    notify_mode = notify.mode_from_env()
    notifier = notify.TelegramNotifier.from_env() if notify_mode != "off" else None
    if notify_mode != "off" and notifier is None:
        raise SystemExit(
            "TRIAGE_NOTIFY is on but TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID are not set"
        )
    deferred_cap = int(os.getenv("TRIAGE_DEFERRED_CAP") or 0)
    store = PostgresStore()
    try:
        require_least_privilege(store.conn)
    except SystemExit:
        store.close()
        raise
    embedder = FastEmbedder()
    delivery: dict[str, Any] = {"mode": notify_mode, "sent": False}
    deferred: dict[str, Any] | None = None
    deferred_error: str | None = None
    try:
        summary = run(
            store,
            inventory,
            fetch_pages=BaselineFetcher(inventory) if baseline else nvd.iter_modified,
            backfill_days=int(os.getenv("TRIAGE_BACKFILL_DAYS", "7")),
            start_override=os.getenv("TRIAGE_WINDOW_START") or None,
            end_override=os.getenv("TRIAGE_WINDOW_END") or None,
            assessor=assessor,
            embedder=embedder,
            settings=settings,
        )
        # Backlog pass (Q-2.1-05 step 4): own run row, own cap; a failure here keeps the main alert
        if assessor is not None and deferred_cap > 0:
            try:
                deferred = run(
                    store,
                    inventory,
                    assessor=assessor,
                    embedder=embedder,
                    settings=settings,
                    source=SOURCE_DEFERRED,
                    deferred_cap=deferred_cap,
                )
            except Exception as exc:  # noqa: BLE001  (recorded as a failed run by run())
                deferred_error = f"{type(exc).__name__}: {exc}"[:500]
        if notifier is not None:
            # Q-2.1-09: stored in cve.notifications first; older pending ones are resent before it
            from cve_triage import weekly

            delivery = notify.deliver_daily(
                summary,
                summary.get("digest", ""),
                notifier,
                notify_mode,
                store.mark_digest_delivered,
                deferred=deferred,
                outbox=notify.PostgresOutbox(store.conn),
                marks={
                    "daily": store.mark_digest_delivered,
                    "weekly": lambda i: weekly.mark_delivered(store.conn, i),
                },
            )
    finally:
        store.close()
        try:
            from langchain_core.tracers.langchain import wait_for_all_tracers

            wait_for_all_tracers()
        except ImportError:
            pass
    digest = summary.pop("digest", "")
    if deferred is not None:
        deferred_digest = deferred.pop("digest", "")
        summary["deferred_pass"] = deferred
        digest += "\n" + "-" * 72 + "\n" + deferred_digest
    elif deferred_error:
        summary["deferred_pass"] = {"error": deferred_error}
    summary["delivery"] = delivery
    print(json.dumps(summary, indent=2, default=str))
    if os.getenv("TRIAGE_PRINT_DIGEST", "true").lower() not in ("false", "0", "off"):
        print("\n" + "-" * 72 + "\n" + digest)
    if delivery.get("error") or (delivery.get("retried") or {}).get("failed"):
        # run stored fine, a send failed (kept pending) or an older one gave up: failed job in systemd
        raise SystemExit(3)
    if deferred_error:
        raise SystemExit(
            4
        )  # main run + alert fine, backlog pass failed: failed job, host alert


if __name__ == "__main__":
    main()
