"""Weekly news digest (PROJ-14): one Telegram message with at most 8 items, stored before it is sent.

    python -m news_digest.weekly            # or: ops/run-job.sh news-digest-weekly --force
    python -m news_digest.weekly --dry-run  # print the message; writes and sends nothing

    collect -> load -> advisories -> assess -> guard -> select -> render -> store -> deliver

Code decides everything except the rating of a news item, and guard.py checks every rating. There is
one digest per ISO week (Europe/Berlin): a second run in the week only resends what is pending.

Exit codes: 0 done · 1 stopped (settings, database role, model down) · 3 stored, but not delivered."""

from __future__ import annotations

import argparse
import os
import sys
import uuid
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, TextIO, TypedDict

from langgraph.graph import END, START, StateGraph

from news_digest import advisories, guard, message
from news_digest.collect import collect_all, log
from news_digest.fetch import Fetcher
from news_digest.notify import TelegramNotifier, flush
from news_digest.rating import (
    PROMPT_VERSION,
    TAG,
    LLMRater,
    Outcome,
    Rater,
    RatingInput,
    cost_usd,
)
from news_digest.selection import KEV, NOT_RATED, RATED, Entry, select, select_unrated
from news_digest.sources import ADVISORY, NEWS, Source, load_sources
from news_digest.store import (
    AssessmentRow,
    DigestItem,
    DryRunStore,
    Item,
    NewDigest,
    Store,
)
from news_digest.stories import Story, merge_stories

FIRST_WINDOW = timedelta(days=14)
NOT_REACHED_AFTER = 3  # failed fetches in a row
DEFAULT_CAP = 60
EXIT_NOT_DELIVERED = 3


class ModelDown(RuntimeError):
    """The model is on, there is news to rate, and every call failed without an answer."""


@dataclass(frozen=True)
class Settings:
    model_on: bool = True
    model: str | None = None
    cap: int = DEFAULT_CAP
    price_in: float | None = None
    price_out: float | None = None


def _number(env: dict[str, str], name: str) -> float | None:
    value = (env.get(name) or "").strip()
    try:
        return float(value) if value else None
    except ValueError:
        raise SystemExit(f"{name} must be a number, not {value!r}") from None


def settings_from_env(env: dict[str, str] | None = None) -> Settings:
    env = dict(os.environ) if env is None else env
    cap = (env.get("NEWS_LLM_CAP") or "").strip() or str(DEFAULT_CAP)
    if not cap.isascii() or not cap.isdigit():
        raise SystemExit(f"NEWS_LLM_CAP must be a whole number, not {cap!r}")
    switch = (env.get("NEWS_LLM") or "on").strip().lower()
    if switch not in ("on", "off"):
        raise SystemExit(f"NEWS_LLM must be on or off, not {switch!r}")
    return Settings(
        model_on=switch == "on",
        model=(env.get("NEWS_LLM_MODEL") or "").strip() or None,
        cap=int(cap),
        price_in=_number(env, "TRIAGE_PRICE_IN_PER_MTOK"),
        price_out=_number(env, "TRIAGE_PRICE_OUT_PER_MTOK"),
    )


class State(TypedDict, total=False):
    stories: list[Story]
    advisory_items: list[Item]
    kev_entries: list[Entry]
    kev_available: bool
    counted: list[Item]
    outcomes: list[Outcome]
    passed: list[Entry]
    not_rated: list[Item]
    left_out: list[Item]
    assessment_ids: dict[int, int]
    cost_usd: float | None
    content: message.Content
    message: str
    markdown: str
    digest_id: int
    delivery: dict[str, int]


def rating_input(item: Item, language: str) -> RatingInput:
    return RatingInput(
        item_id=str(item.id),
        source=item.source,
        language=language,
        published=item.published.date().isoformat(),
        title=item.title,
        excerpt=item.excerpt,
    )


def not_reached(
    store: Store, sources: list[Source], now: datetime
) -> list[tuple[str, int]]:
    """Sources whose last three fetches failed, with the whole days since the last good one."""
    out = []
    for s in sources:
        h = store.fetch_history(s.id)
        if len(h.recent_ok) == NOT_REACHED_AFTER and not any(h.recent_ok):
            since = h.last_ok or h.first_attempt or now
            out.append((s.name, max(1, (now - since).days)))
    return out


def digest_items(c: message.Content, assessed: dict[int, int]) -> list[DigestItem]:
    """Every item the digest shows, with the reason and the place."""
    out = []
    for place, entries in (("message", c.shown), ("file", c.more)):
        for e in entries:
            out.append(DigestItem(e.item.id, e.reason, place, assessed.get(e.item.id)))
            out += [DigestItem(o.id, "same_story", place) for o in e.others]
    for n, i in enumerate(c.not_rated + c.over_cap):
        place = (
            "message" if n < min(len(c.not_rated), message.MAX_NOT_RATED) else "file"
        )
        out.append(DigestItem(i.id, NOT_RATED, place, assessed.get(i.id)))
    return out


def build_graph(
    store: Store,
    fetcher: Fetcher,
    sources: list[Source],
    rater: Rater | None,
    notifier: TelegramNotifier | None,
    settings: Settings,
    *,
    run_id: int,
    trace_id: str,
    window: tuple[datetime, datetime],
    dry_run: bool,
) -> Any:
    start, now = window
    by_id = {s.id: s for s in sources}

    def to_rate(state: State) -> list[Item]:
        """What goes to the model: the kept item of each story, newest first, up to the cap."""
        if rater is None:
            return []
        return [s.item for s in state["stories"][: settings.cap]]

    def collect(state: State) -> State:
        collect_all(store, fetcher, sources, run_id, now)
        return {}

    def load(state: State) -> State:
        items = [i for i in store.items_between(start, now) if i.source in by_id]
        news = [i for i in items if by_id[i.source].kind == NEWS]
        rest = [i for i in items if by_id[i.source].kind == ADVISORY]
        return {"stories": merge_stories(news), "advisory_items": rest}

    def match_advisories(state: State) -> State:
        kev = advisories.read_kev(fetcher)
        if kev is None:
            log("CISA KEV could not be read")
        listed, counted = [], []
        for a in state["advisory_items"]:
            hits = advisories.exploited(a, kev)
            if hits:
                why = advisories.exploited_sentence(hits)
                listed.append(Entry(a, KEV, a.title, why))
            else:
                counted.append(a)
        return {
            "kev_entries": listed,
            "counted": counted,
            "kev_available": kev is not None,
        }

    def assess(state: State) -> State:
        items = to_rate(state)
        if rater is None or not items:
            return {"outcomes": []}
        inputs = [rating_input(i, by_id[i.source].language) for i in items]
        return {"outcomes": rater(inputs)}

    def check(state: State) -> State:
        items, outcomes = to_rate(state), state["outcomes"]
        stories = {s.item.id: s for s in state["stories"]}
        rows, passed, unrated, left_out = [], [], [], []
        for item, o in zip(items, outcomes, strict=True):
            verdict = guard.check(rating_input(item, by_id[item.source].language), o)
            rows.append(
                AssessmentRow(
                    item.id,
                    rater.model if rater else "",
                    PROMPT_VERSION,
                    o.raw,
                    verdict.result,
                    verdict.reasons,
                    o.input_tokens,
                    o.output_tokens,
                    trace_id,
                )
            )
            r = o.rating
            if verdict.result != guard.PASSED or r is None:
                unrated.append(item)
            elif r.include:
                passed.append(
                    Entry(
                        item,
                        RATED,
                        r.headline,
                        r.why,
                        r.importance,
                        stories[item.id].others,
                    )
                )
            else:
                left_out.append(item)
        ids = store.save_assessments(run_id, rows) if rows else {}
        if outcomes and not any(o.answered for o in outcomes):
            raise ModelDown(
                f"all {len(outcomes)} model calls failed, no digest stored or sent "
                f"(first error: {outcomes[0].error})"
            )
        cost = None
        if rater is not None:
            cost = cost_usd(
                sum(o.input_tokens for o in outcomes),
                sum(o.output_tokens for o in outcomes),
                settings.price_in,
                settings.price_out,
            )
        return {
            "passed": passed,
            "not_rated": unrated,
            "left_out": left_out,
            "assessment_ids": ids,
            "cost_usd": cost,
        }

    def choose(state: State) -> State:
        stories, kev = state["stories"], state["kev_entries"]
        if rater is None:
            titles = [
                Entry(s.item, NOT_RATED, s.item.title, others=s.others) for s in stories
            ]
            shown, more = select_unrated(kev, titles)
            over_cap = []
        else:
            shown, more = select(kev + state["passed"])
            over_cap = [s.item for s in stories[settings.cap :]]
        failed = store.outbox.unreported_failures()
        content = message.Content(
            week=message.iso_week(now),
            window_start=start,
            window_end=now,
            total=len(stories) + len(kev),
            shown=shown,
            more=more,
            not_rated=state["not_rated"],
            over_cap=over_cap,
            left_out=state["left_out"],
            advisories=state["counted"],
            repeated=advisories.repeated_cves(state["advisory_items"]),
            kev_available=state["kev_available"],
            model_on=rater is not None,
            not_reached=not_reached(store, sources, now),
            undelivered=[store.digest_week(i) for n in failed for i in n["ref_ids"]],
            cost_usd=state["cost_usd"],
            names={s.id: s.name for s in sources},
        )
        return {"content": content}

    def render(state: State) -> State:
        text, content = message.render_message(state["content"])
        return {
            "message": text,
            "content": content,
            "markdown": message.render_markdown(content),
        }

    def save(state: State) -> State:
        c = state["content"]
        year, week = c.week
        counts = {
            "shown": len(c.shown),
            "total": c.total,
            "included_not_shown": len(c.more),
            "not_rated": len(c.not_rated),
            "over_cap": len(c.over_cap),
            "left_out": len(c.left_out),
            "advisories_counted": len(c.advisories),
            "kev_available": c.kev_available,
            "model": rater.model if rater else None,
            "input_tokens": sum(o.input_tokens for o in state["outcomes"]),
            "output_tokens": sum(o.output_tokens for o in state["outcomes"]),
        }
        digest_id = store.save_digest(
            NewDigest(
                run_id=run_id,
                week=c.week,
                window_start=start,
                window_end=now,
                counts=counts,
                markdown=state["markdown"],
                message=state["message"],
                filename=f"news-digest-{year}-W{week:02d}.md",
                cost_usd=c.cost_usd,
                trace_id=trace_id,
                items=digest_items(c, state["assessment_ids"]),
                reported=[n["id"] for n in store.outbox.unreported_failures()],
            )
        )
        return {"digest_id": digest_id}

    def deliver(state: State) -> State:
        assert notifier is not None  # checked before the run starts
        return {"delivery": flush(store, notifier)}

    g = StateGraph(State)
    steps: list[tuple[str, Any]] = [
        ("collect", collect),
        ("load", load),
        ("advisories", match_advisories),
        ("assess", assess),
        ("guard", check),
        ("select", choose),
        ("render", render),
    ]
    if not dry_run:
        steps += [("store", save), ("deliver", deliver)]
    previous = START
    for name, node in steps:
        g.add_node(name, node)
        g.add_edge(previous, name)
        previous = name
    g.add_edge(previous, END)
    return g.compile()


def run_weekly(
    store: Store,
    fetcher: Fetcher,
    sources: list[Source],
    rater: Rater | None,
    notifier: TelegramNotifier | None,
    now: datetime,
    settings: Settings = Settings(),
    *,
    dry_run: bool = False,
    out: TextIO | None = None,
) -> int:
    """One weekly run; returns the exit code. `rater` is None if the model is off."""
    week = message.iso_week(now)
    existing = store.digest_for_week(week)
    undelivered = 0
    if dry_run:
        store = DryRunStore(store)
    else:
        if notifier is None:
            raise SystemExit("TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID are not set")
        # older digests first, so that one that gives up now is named in the new digest
        older = flush(store, notifier)
        undelivered = older["pending"] + older["failed"]
        if existing:
            log(
                f"digest of week {week[1]} is already stored (id {existing.id}); nothing new to send, "
                f"resent={older['sent']} still_pending={older['pending']} given_up={older['failed']}"
            )
            return EXIT_NOT_DELIVERED if undelivered else 0

    # A dry run in a week that has its digest shows that week again, not the hours since
    start = (existing and existing.window_start) or store.last_window_end()
    start = start or now - FIRST_WINDOW
    trace_id = str(uuid.uuid4())
    run_id = store.start_run("weekly", now, trace_id)
    graph = build_graph(
        store,
        fetcher,
        sources,
        rater,
        notifier,
        settings,
        run_id=run_id,
        trace_id=trace_id,
        window=(start, now),
        dry_run=dry_run,
    )
    label = f"{week[0]}-W{week[1]:02d}"
    try:
        with _no_tracing() if dry_run else nullcontext():
            state = graph.invoke(
                {},
                config={
                    "run_name": TAG,
                    "run_id": trace_id,
                    "tags": [TAG, label],
                    "metadata": {
                        "prompt_version": PROMPT_VERSION,
                        "db_run_id": run_id,
                        "iso_week": label,
                    },
                },
            )
    except Exception as exc:
        store.finish_run(run_id, "failed", now, f"{type(exc).__name__}: {exc}"[:500])
        raise
    store.finish_run(run_id, "ok", now)
    if dry_run:
        print(state["message"], file=out or sys.stdout)
        return 0
    c, d = state["content"], state["delivery"]
    log(
        f"digest={state['digest_id']} week={label} items={len(c.shown)} of={c.total} "
        f"sent={d['sent']} still_pending={d['pending']} trace={trace_id}"
    )
    return EXIT_NOT_DELIVERED if undelivered or d["pending"] or d["failed"] else 0


def _no_tracing() -> Any:
    """A dry run sends nothing, so it leaves no LangSmith trace either."""
    from langsmith import tracing_context

    return tracing_context(enabled=False)


def main(argv: list[str] | None = None) -> None:
    from news_digest.db import open_store

    parser = argparse.ArgumentParser(prog="python -m news_digest.weekly")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the message; write and send nothing",
    )
    args = parser.parse_args(argv)
    settings = settings_from_env()
    notifier = None if args.dry_run else TelegramNotifier.from_env()
    if notifier is None and not args.dry_run:
        raise SystemExit("TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID are not set")
    if settings.model_on and not os.getenv("ANTHROPIC_API_KEY"):
        raise SystemExit("ANTHROPIC_API_KEY is not set (NEWS_LLM=off runs without it)")
    sources = load_sources()
    store = open_store(read_only=args.dry_run)
    fetcher = Fetcher()
    try:
        code = run_weekly(
            store,
            fetcher,
            sources,
            LLMRater(settings.model) if settings.model_on else None,
            notifier,
            datetime.now(UTC),
            settings,
            dry_run=args.dry_run,
        )
    except ModelDown as exc:
        raise SystemExit(str(exc)) from None
    finally:
        fetcher.close()
        store.close()
        from langchain_core.tracers.langchain import wait_for_all_tracers

        wait_for_all_tracers()
    raise SystemExit(code)


if __name__ == "__main__":
    main()
