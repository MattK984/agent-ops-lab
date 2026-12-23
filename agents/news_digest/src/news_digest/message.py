"""The Telegram message and the full markdown file. Every value from outside is escaped."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field, replace
from datetime import datetime
from zoneinfo import ZoneInfo

from news_digest.notify import MAX_TEXT, visible_length
from news_digest.outbox import MAX_ATTEMPTS
from news_digest.selection import KEV, NOT_RATED, Entry
from news_digest.store import Item, Week

BERLIN = ZoneInfo("Europe/Berlin")
MAX_NOT_RATED = 3
QUIET = "Quiet week: no item met the bar"
KEV_MISSING = "KEV check not available this week"


@dataclass(frozen=True)
class Content:
    """Everything the digest says, before it becomes text."""

    week: Week
    window_start: datetime
    window_end: datetime
    total: int  # news stories plus advisories listed because of KEV
    shown: list[Entry] = field(default_factory=list)
    more: list[Entry] = field(default_factory=list)  # qualified, but did not fit
    not_rated: list[Item] = field(default_factory=list)  # rejected or failed answer
    over_cap: list[Item] = field(default_factory=list)
    left_out: list[Item] = field(default_factory=list)
    advisories: list[Item] = field(default_factory=list)  # only counted
    repeated: list[tuple[str, int]] = field(default_factory=list)
    kev_available: bool = True
    model_on: bool = True
    not_reached: list[tuple[str, int]] = field(default_factory=list)  # name, days
    undelivered: list[Week] = field(default_factory=list)
    cost_usd: float | None = None
    names: dict[str, str] = field(default_factory=dict)  # source id -> shown name

    def name(self, item: Item) -> str:
        return self.names.get(item.source, item.source)


def iso_week(at: datetime) -> Week:
    c = at.astimezone(BERLIN).isocalendar()
    return c.year, c.week


def day(at: datetime) -> str:
    d = at.astimezone(BERLIN)
    return f"{d:%b} {d.day}"


def plural(n: int, one: str) -> str:
    return f"{n} {one}" if n == 1 else f"{n} {one}s"


def _e(text: str) -> str:
    return html.escape(" ".join(text.split()), quote=True)


def _link(text: str, url: str) -> str:
    return f'<a href="{_e(url)}">{_e(text)}</a>'


def counting_line(c: Content) -> str:
    """The advisories that are not listed one by one, per source in the order of sources.yaml."""
    counts = [
        f"{name} {n}"
        for source, name in c.names.items()
        if (n := sum(a.source == source for a in c.advisories))
    ]
    if counts:
        line = f"New advisories: {', '.join(counts)}."
    elif any(e.reason == KEV for e in c.shown + c.more):
        line = "No other new advisories."
    else:
        line = "No new advisories."
    if c.repeated:
        cve, n = c.repeated[0]
        line += f" Most repeated: {cve} in {n} advisories."
    if not c.kev_available:
        line += f" {KEV_MISSING}."
    return line


def footer(c: Content) -> str:
    parts = []
    if c.more:
        kind = "more included item" if c.model_on else "more item"
        parts.append(f"{plural(len(c.more), kind)} in the file")
    if c.over_cap:
        parts.append(f"{plural(len(c.over_cap), 'item')} over the model limit")
    if c.not_reached:
        gaps = ", ".join(f"{n} ({plural(d, 'day')})" for n, d in c.not_reached)
        parts.append(f"not reached: {gaps}")
    if c.cost_usd is not None:
        parts.append(f"cost ${c.cost_usd:.4f}")
    return " · ".join(parts)


def undelivered_line(c: Content) -> str:
    weeks = ", ".join(f"week {w} of {y}" for y, w in c.undelivered)
    return f"⚠️ Not delivered after {MAX_ATTEMPTS} attempts: digest of {weeks}"


def _header(c: Content) -> tuple[str, str]:
    return (
        f"OT security & industrial AI · week {c.week[1]}",
        f"{day(c.window_start)} – {day(c.window_end)} · {len(c.shown)} of {plural(c.total, 'item')}",
    )


def _html(c: Content) -> str:
    title, window = _header(c)
    lines = [f"🗞 <b>{_e(title)}</b>", window, ""]
    for n, e in enumerate(c.shown, 1):
        mark = " · not rated" if e.reason == NOT_RATED else ""
        lines.append(
            f"{n}. {_link(e.headline, e.item.url)} "
            f"({_e(c.name(e.item))}, {day(e.item.published)}){mark}"
        )
        if e.why:
            lines.append(f"   {_e(e.why)}")
        if e.others:
            also = ", ".join(_link(c.name(o), o.url) for o in e.others)
            lines.append(f"   also: {also}")
    if not c.shown:
        lines.append(QUIET)
    lines += ["", _e(counting_line(c))]
    if c.not_rated:
        titles = [
            f"{_link(i.title, i.url)} ({_e(c.name(i))})"
            for i in c.not_rated[:MAX_NOT_RATED]
        ]
        hidden = len(c.not_rated) - MAX_NOT_RATED
        if hidden > 0:
            titles.append(f"{hidden} more in the file")
        lines.append(f"Not rated: {'; '.join(titles)}")
    if c.undelivered:
        lines.append(_e(undelivered_line(c)))
    if text := footer(c):
        lines.append(_e(text))
    return "\n".join(lines)


def render_message(c: Content) -> tuple[str, Content]:
    """The HTML message. If it is too long for Telegram, the last numbered items move to the file;
    the returned content says which."""
    text = _html(c)
    while visible_length(text) > MAX_TEXT and c.shown:
        c = replace(c, shown=c.shown[:-1], more=[c.shown[-1], *c.more])
        text = _html(c)
    return text, c


# ---------------------------------------------------------------- the markdown file


def _m(text: str) -> str:
    """Escape what markdown or embedded HTML would interpret."""
    text = html.escape(" ".join(text.split()), quote=False)
    return re.sub(r"([\\`*_\[\]#|~])", r"\\\1", text)


def _mlink(text: str, url: str) -> str:
    for c, code in (("(", "%28"), (")", "%29"), ("<", "%3C"), (">", "%3E")):
        url = url.replace(c, code)
    return f"[{_m(text)}]({url})"


def _md_entry(c: Content, n: int, e: Entry) -> list[str]:
    mark = " · not rated" if e.reason == NOT_RATED else ""
    out = [
        f"{n}. {_mlink(e.headline, e.item.url)} ({_m(c.name(e.item))}, {day(e.item.published)}){mark}"
    ]
    if e.why:
        out.append(f"   {_m(e.why)}")
    if e.others:
        out.append("   also: " + ", ".join(_mlink(c.name(o), o.url) for o in e.others))
    return out


def render_markdown(c: Content) -> str:
    title, window = _header(c)
    lines = [f"# {title} ({c.week[0]})", "", window, "", "## In the message", ""]
    for n, e in enumerate(c.shown, 1):
        lines += _md_entry(c, n, e)
    if not c.shown:
        lines.append(QUIET)
    if c.more:
        lines += ["", "## Did not fit" if c.model_on else "## More items", ""]
        for n, e in enumerate(c.more, len(c.shown) + 1):
            lines += _md_entry(c, n, e)
    lines += ["", "## Advisories", "", counting_line(c)]
    if len(c.repeated) > 1:
        lines += ["", "CVEs in three or more advisories:", ""]
        lines += [f"- {cve}: {n} advisories" for cve, n in c.repeated]
    for heading, items in (
        ("Advisories, only counted in the message", c.advisories),
        ("Not rated", c.not_rated),
        ("Over the model limit, not rated", c.over_cap),
        ("Left out by the model", c.left_out),
    ):
        if items:
            lines += ["", f"## {heading}", ""]
            lines += [
                f"- {_mlink(i.title, i.url)} ({_m(c.name(i))}, {day(i.published)})"
                for i in items
            ]
    notes = [undelivered_line(c)] if c.undelivered else []
    notes += [footer(c)] if footer(c) else []
    if notes:
        lines += ["", "---", "", *notes]
    return "\n".join(lines) + "\n"
