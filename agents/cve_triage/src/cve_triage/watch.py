"""Weekly watch report (PROJ-24, docs/watch.md): what went wrong in the unattended jobs, the news digest, the
outbound proxy, the guard and the eval. Always one report, also in a clean week; it repairs nothing.

    ops/run-job.sh watch-weekly --force                                       # as the timer does it
    ops/watch-signals.sh | docker compose run --rm -T cve-triage python -m cve_triage.watch --dry-run
    docker compose run --rm -T cve-triage python -m cve_triage.watch --demo   # made-up report, marked TEST

    --dry-run   print message and file, store and send nothing (the eval still runs)
    --no-eval   only with --dry-run: leave the eval out
    --demo      made-up problems, no signals on stdin, no model call

Signals (ops/watch-signals.sh) come in on stdin. Code decides what a problem is; the only model calls are those of
the eval. A problem has two texts: `text` for the message and the file, `public` for the issue, which anybody can
read. `public` holds fixed sentences only, whatever the input contains.

Exit codes: 0 stored and sent, with or without problems · 1 refused or not completed · 3 stored, but not sent."""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import sys
import unicodedata
from collections import Counter
from collections.abc import Callable
from contextlib import redirect_stdout
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from itertools import pairwise
from typing import Any, NoReturn, Protocol, TextIO
from urllib.parse import quote, urlencode
from zoneinfo import ZoneInfo

from cve_triage import notify
from cve_triage.evals.run import Experiment
from cve_triage.evals.watch import (
    NUMBERS,
    SCHEMA_FAILURES,
    Limits,
    SetResult,
    load_limits,
    run_set,
)
from cve_triage.outbox import Outbox

BERLIN = ZoneInfo("Europe/Berlin")
MIGRATION = "db/migrations/009_watch_reports.sql"
LABEL = "needs-triage"  # never a label that starts a build: a generated report is not a finished spec
MAX_URL = 2000
MAX_MESSAGE = 3999
MAX_NOTES = 4  # in the message; the file has all of them
MORE = "and {} more, see the attached file"
EVERY_DAY, WEEKDAYS, MONDAY = range(7), range(5), range(1)


@dataclass(frozen=True)
class Planned:
    job: str
    at: time  # Europe/Berlin
    days: range  # weekdays, Monday = 0


# The files in ops/systemd/ win; a test compares them. The watch itself is not in the plan.
PLAN = (
    Planned("ledger-daily", time(5, 30), EVERY_DAY),
    Planned("backup-daily", time(5, 45), EVERY_DAY),
    Planned("cve-triage-daily", time(6, 15), EVERY_DAY),
    Planned("news-collect-daily", time(6, 45), EVERY_DAY),
    Planned("cve-digest-weekly", time(7, 0), MONDAY),
    Planned("hive-sync-daily", time(7, 5), EVERY_DAY),
    Planned("docs-triage-daily", time(7, 15), WEEKDAYS),
    Planned("news-digest-weekly", time(7, 30), MONDAY),
)
JOBS = {p.job for p in PLAN}


@dataclass(frozen=True)
class Problem:
    """`key` is stable from week to week. `public`: the text for the issue, if it must differ from `text`."""

    key: str
    text: str
    public: str | None = None


@dataclass(frozen=True)
class Note:
    text: str
    in_numbers: bool = False  # the message already says it in its lines with numbers


Verdict = tuple[list[Problem], list[Note]]


def count(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def one_line(text: str, limit: int = 200) -> str:
    """Text from outside on one line: no line break, control or invisible format character."""
    clean = "".join(
        " " if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") else c
        for c in text
    )
    return " ".join(clean.split())[:limit].rstrip()


def day(d: date) -> str:
    return f"{d:%a %b} {d.day}"


def minute(at: datetime) -> str:
    return f"{at.astimezone(BERLIN):%Y-%m-%d %H:%M}"


def iso_day(at: datetime) -> str:
    return f"{at.astimezone(BERLIN):%Y-%m-%d}"


def days_before(at: datetime, days: int) -> datetime:
    """The same Europe/Berlin wall time some calendar days earlier: a week is not always 168 hours."""
    return (at.astimezone(BERLIN) - timedelta(days=days)).astimezone(UTC)


# ---------------------------------------------------------------- signals

TIME = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"
JOB_LINE = re.compile(rf"({TIME}) agent-ops job=(\S+) (\S.*)", re.ASCII)
PROXY_LINE = re.compile(r"(\d{1,11}) ([A-Za-z0-9.-]{1,253})", re.ASCII)
COMMIT = re.compile(r"[0-9a-f]{40}")
PARTS = ("joblog", "news", "proxy")


@dataclass(frozen=True)
class JobLine:
    at: datetime
    job: str
    result: str  # ok | failed | started | not-configured | schedule-off | locked
    exit: str = "unknown"


@dataclass
class Signals:
    commit: str = "unknown"
    log_start: datetime | None = None
    jobs: list[JobLine] = field(default_factory=list)
    news: list[str] | None = None  # None: not checked
    blocked: list[tuple[int, str]] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)
    unknown: int = 0


def parse_time(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def parse_job_line(text: str) -> JobLine | None:
    """None: a line that says nothing about a planned slot (another job, an alert, a refusal).
    ValueError: a line that is not understood."""
    m = JOB_LINE.fullmatch(text)
    if not m:
        raise ValueError(text)
    at, job, rest = parse_time(m[1]), m[2], m[3]
    values = dict(w.split("=", 1) for w in rest.split(" ") if "=" in w)
    result, reason = values.get("result"), values.get("reason", "")
    if job not in JOBS or result == "refused" or (result is None and "alert" in values):
        return None
    if result in ("ok", "started"):
        return JobLine(at, job, result)
    if result == "failed":
        code = values.get("exit", "")
        known = re.fullmatch(r"\d{1,3}", code, re.ASCII)
        return JobLine(at, job, result, code if known else "unknown")
    if result == "skipped" and reason == "not-configured":
        return JobLine(at, job, reason)
    if result == "skipped" and reason.startswith("AGENT_OPS_SCHEDULE="):
        return JobLine(at, job, "schedule-off")
    if result == "skipped" and reason == "another-job-running":
        return JobLine(at, job, "locked")
    raise ValueError(text)


def read_signal(s: Signals, line: str) -> None:
    """One line into `s`; ValueError if it is not understood."""
    kind, _, value = line.partition(" ")
    if kind == "commit" and COMMIT.fullmatch(value):
        s.commit = value
    elif kind == "joblog-start":
        s.log_start = parse_time(value)
    elif kind == "job":
        if (job_line := parse_job_line(value)) is not None:
            s.jobs.append(job_line)
    elif kind == "news" and one_line(value):
        s.news = s.news or []
        if value != "nothing":
            s.news.append(one_line(value))
    elif kind == "proxy" and (m := PROXY_LINE.fullmatch(value)):
        s.blocked.append((int(m[1]), m[2].lower().rstrip(".") or "invalid"))
    elif kind == "unreadable" and value in PARTS:
        if value not in s.unreadable:
            s.unreadable.append(value)
    else:
        raise ValueError(line)


def parse_signals(text: str) -> Signals:
    lines = text.rstrip("\n").split("\n")
    if lines[-1] != "end":
        raise SystemExit(
            "refused: the signals do not finish with `end`, so the input was cut off (ops/watch-signals.sh)"
        )
    s = Signals()
    for line in lines[:-1]:
        try:
            read_signal(s, line)
        except ValueError:
            s.unknown += 1
    s.jobs.sort(key=lambda j: j.at)
    if s.log_start is None and not s.jobs and "joblog" not in s.unreadable:
        s.unreadable.insert(0, "joblog")
    return s


# ---------------------------------------------------------------- jobs

NOT_JUDGED = ("before-log", "not-configured", "schedule-off")


@dataclass(frozen=True)
class Slot:
    """One planned start, and what the log says about it."""

    job: str
    planned: datetime
    result: str  # ok | repaired | failed | locked | unfinished | missing, or one of NOT_JUDGED
    exit: str = ""

    @property
    def day(self) -> str:
        return day(self.planned.astimezone(BERLIN).date())


def slot_result(lines: list[JobLine]) -> tuple[str, str]:
    """The table in docs/watch.md, first match wins."""
    results = [x.result for x in lines]
    failed = [x for x in lines if x.result == "failed"]
    if "ok" in results:
        first_ok = results.index("ok")
        return ("repaired" if "failed" in results[:first_ok] else "ok"), ""
    if failed:
        return "failed", failed[-1].exit
    for result, named in (
        ("not-configured", "not-configured"),
        ("schedule-off", "schedule-off"),
        ("locked", "locked"),
        ("started", "unfinished"),
    ):
        if result in results:
            return named, ""
    return "missing", ""


def planned_starts(p: Planned, start: datetime, end: datetime) -> list[datetime]:
    """Every planned start from the window's first day until a week after it, in UTC."""
    first, last = start.astimezone(BERLIN).date(), end.astimezone(BERLIN).date()
    days = [first + timedelta(days=i) for i in range((last - first).days + 8)]
    return [
        datetime.combine(d, p.at, BERLIN).astimezone(UTC)
        for d in days
        if d.weekday() in p.days
    ]


def job_slots(s: Signals, start: datetime, end: datetime) -> list[Slot]:
    out = []
    for p in PLAN:
        starts = planned_starts(p, start, end)
        lines = [x for x in s.jobs if x.job == p.job]
        for planned, following in pairwise(starts):
            if not start <= planned < end:
                continue
            if s.log_start is not None and planned < s.log_start:
                out.append(Slot(p.job, planned, "before-log"))
                continue
            own = [x for x in lines if planned <= x.at < following]
            out.append(Slot(p.job, planned, *slot_result(own)))
    return out


# result -> (key, sentence). {days}: every day of the week on which it happened
JOB_PROBLEMS = {
    "failed": ("failed", "{job} failed on {days}"),
    "locked": (
        "skipped",
        "{job} was skipped on {days}: another job was still running",
    ),
    "unfinished": ("unfinished", "{job} did not finish on {days}"),
    "missing": ("not-started", "{job} did not start on {days}"),
}


def judge_jobs(slots: list[Slot], log_start: datetime | None) -> Verdict:
    problems, notes = [], []
    if log_start is not None and any(x.result == "before-log" for x in slots):
        notes.append(Note(f"job log starts on {iso_day(log_start)}"))
    for p in PLAN:
        for result, (key, sentence) in JOB_PROBLEMS.items():
            hit = [x for x in slots if (x.job, x.result) == (p.job, result)]
            if hit:
                days = ", ".join(
                    x.day + (f" (exit {x.exit})" if x.exit else "") for x in hit
                )
                text = sentence.format(job=p.job, days=days)
                problems.append(Problem(f"job:{p.job}:{key}", text))
        repaired = [x.day for x in slots if (x.job, x.result) == (p.job, "repaired")]
        if repaired:
            days = ", ".join(repaired)
            notes.append(Note(f"{p.job} failed on {days}, a later run was ok"))
    off = sum(x.result == "schedule-off" for x in slots)
    if off:
        notes.append(Note(f"schedule was off: {count(off, 'run')} skipped"))
    return problems, notes


# ---------------------------------------------------------------- news digest

WHEN = re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d|\d{4}-W\d\d", re.ASCII)
# Everything news_digest.status can say. Only a point of this form goes into the public issue.
NEWS_POINT = re.compile(
    r"no successful collection in the last 26 hours"
    r"|(collect|weekly) run of \d{4}-\d\d-\d\d \d\d:\d\d (failed|never finished)"
    r"|source [a-z0-9-]{1,40} failed three times in a row"
    r"|digest \d{4}-W\d\d is not delivered"
    r"|no digest for this week \(\d{4}-W\d\d\)",
    re.ASCII,
)


def judge_news(points: list[str] | None) -> Verdict:
    problems = []
    for p in points or []:
        key = " ".join(WHEN.sub("", p).split())  # a time or week differs every Monday
        known = NEWS_POINT.fullmatch(p) and not re.search(r"cve-\d", p)
        public = None if known else "news digest: one more point, see the attached file"
        problems.append(Problem(f"news:{key}", f"news digest: {p}", public))
    return problems, []


# ---------------------------------------------------------------- outbound proxy


@dataclass(frozen=True)
class Blocked:
    known: Counter[str]
    unknown: Counter[str]


def count_blocked(calls: list[tuple[int, str]], start: datetime, known: str) -> Blocked:
    """`known`: AGENT_OPS_WATCH_PROXY_KNOWN. An entry also covers its subdomains."""
    entries = [e for x in known.split(",") if (e := x.strip().lower().strip("."))]
    hosts = Counter(host for at, host in calls if at >= start.timestamp())
    out = Blocked(Counter(), Counter())
    for host, n in hosts.items():
        covered = any(host == e or host.endswith(f".{e}") for e in entries)
        (out.known if covered else out.unknown)[host] = n
    return out


def judge_blocked(b: Blocked) -> Verdict:
    problems, notes = [], []
    if b.unknown:
        calls = count(b.unknown.total(), "blocked call")
        hosts = count(len(b.unknown), "unknown host")
        problems.append(Problem("proxy:unknown-hosts", f"{calls} to {hosts}"))
    if b.known:
        calls = count(b.known.total(), "blocked call")
        notes.append(Note(f"{calls} to known hosts", in_numbers=True))
    return problems, notes


# ---------------------------------------------------------------- guard


@dataclass(frozen=True)
class GuardNumbers:
    """Model answers of the week, and the flagged ones of the 4 weeks before."""

    answers: int = 0
    rejected: int = 0
    flagged: int = 0
    flagged_before: int = 0
    oldest: datetime | None = None  # the oldest analysis in the database

    @property
    def average(self) -> str:
        return f"{self.flagged_before / 4:g}"


def has_history(g: GuardNumbers, end: datetime) -> bool:
    return g.oldest is not None and g.oldest <= days_before(end, 35)


def judge_guard(g: GuardNumbers | None, end: datetime) -> Verdict:
    if g is None:
        return [], []
    problems = []
    if g.rejected >= 3 and g.rejected * 10 >= g.answers:
        text = f"guard rejected {g.rejected} of {count(g.answers, 'answer')}"
        problems.append(Problem("guard:rejected", text))
    if g.flagged >= 5 and g.flagged * 4 > g.flagged_before * 2 and has_history(g, end):
        text = f"{g.flagged} answers flagged for review, {g.average} per week before"
        problems.append(Problem("guard:flagged", text))
    return problems, []


# ---------------------------------------------------------------- eval

PUBLIC_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,79}")


def number(key: str, value: float | None) -> str:
    if value is None:
        return "unknown"
    return f"{round(value * 100, 1):g} %" if key == SCHEMA_FAILURES else f"{value:g}"


def mismatch(r: SetResult, what: str, limits_for: str, runs: str) -> Problem:
    name = r.limits.set_name
    sentence = "eval {}: limits belong to {}, the job runs {}"
    public = runs if PUBLIC_NAME.fullmatch(runs) else "another one"  # it is a setting
    return Problem(
        f"eval:{name}:{what}",
        sentence.format(name, limits_for, one_line(runs)),
        sentence.format(name, limits_for, public),
    )


def judge_set(r: SetResult) -> Verdict:
    name, limits = r.limits.set_name, r.limits
    problems: list[Problem] = []
    notes: list[Note] = []
    if r.prompt != limits.prompt:
        problems.append(mismatch(r, "prompt", limits.prompt, r.prompt))
    if r.model is not None and r.model != limits.model:
        problems.append(mismatch(r, "model", limits.model, r.model))
    if r.error is not None:
        text = f"eval {name} could not run ({r.error})"
        return [*problems, Problem(f"eval:{name}:could-not-run", text)], notes
    above = [limits.above(run) for run in r.runs]
    for key, label in NUMBERS.items():
        times = sum(key in a for a in above)
        if not times:
            continue
        first, second = (number(key, run.scores[key]) for run in r.runs)
        limit = number(key, limits.numbers[key])
        if times == 2:
            text = f"eval {name}: {label} {first} and {second}, limit {limit}"
            problems.append(Problem(f"eval:{name}:{key}", text))
        else:
            notes.append(
                Note(f"eval {name}: {label} {first}, then {second}, limit {limit}")
            )
    return problems, notes


# ---------------------------------------------------------------- the report


@dataclass(frozen=True)
class Report:
    start: datetime
    end: datetime
    signals: Signals
    slots: list[Slot] | None  # None: the job log could not be read
    blocked: Blocked
    guard: GuardNumbers | None  # None: could not be read
    evals: list[SetResult] | None  # None: --no-eval
    problems: list[Problem]
    notes: list[Note]
    before: frozenset[str] = frozenset()  # the problem keys of the week before
    demo: bool = False

    def line(self, p: Problem, public: bool = False) -> str:
        text = p.public if public and p.public is not None else p.text
        return text + (" (also last week)" if p.key in self.before else "")

    @property
    def judged(self) -> list[Slot]:
        return [x for x in self.slots or [] if x.result not in NOT_JUDGED]

    @property
    def ok(self) -> int:
        return sum(x.result in ("ok", "repaired") for x in self.judged)

    @property
    def model(self) -> str:
        models = {r.model for r in self.evals or [] if r.model}
        return ", ".join(sorted(models)) or "unknown"


def judge(
    signals: Signals,
    end: datetime,
    *,
    guard: GuardNumbers | None,
    evals: list[SetResult] | None,
    before: frozenset[str] = frozenset(),
    known_hosts: str = "",
    demo: bool = False,
) -> Report:
    """Every rule of the report, in the order of its list: jobs, news digest, proxy, guard, eval, unreadable."""
    start = days_before(end, 7)
    readable = "joblog" not in signals.unreadable
    slots = job_slots(signals, start, end) if readable else None
    blocked = count_blocked(signals.blocked, start, known_hosts)
    verdicts = [
        judge_jobs(slots or [], signals.log_start),
        judge_news(signals.news),
        judge_blocked(blocked),
        judge_guard(guard, end),
        *(judge_set(r) for r in evals or []),
    ]
    problems = [p for found, _ in verdicts for p in found]
    notes = [n for _, found in verdicts for n in found]
    unreadable = signals.unreadable + (["guard"] if guard is None else [])
    problems += [
        Problem(f"unreadable:{x}", f"{x} could not be read") for x in unreadable
    ]
    if signals.unknown:
        notes.append(Note(f"{count(signals.unknown, 'signal line')} not understood"))
    return Report(
        start,
        end,
        signals,
        slots,
        blocked,
        guard,
        evals,
        problems,
        notes,
        before,
        demo,
    )


# ---------------------------------------------------------------- issue link

OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
REPO = re.compile(rf"{OWNER}/(?!\.{{1,2}}$)[A-Za-z0-9._-]{{1,100}}")


def shorten(
    render: Callable[[int], str], total: int, limit: int, size: Callable[[str], int]
) -> str:
    """The text with as many problems as fit; the others are dropped from the end of the list."""
    for shown in range(total, 0, -1):
        if size(text := render(shown)) <= limit:
            return text
    return render(0)


def listed(lines: list[str], shown: int, bullet: str) -> list[str]:
    more = [MORE.format(len(lines) - shown)] if shown < len(lines) else []
    return [bullet + x for x in lines[:shown] + more]


def issue_title(r: Report) -> str:
    mark = "TEST " if r.demo else ""
    return f"{mark}Watch report {iso_day(r.end)}: {count(len(r.problems), 'problem')}"


def issue_body(r: Report, shown: int) -> str:
    lines = [r.line(p, public=True) for p in r.problems]
    return "\n".join(
        [
            f"Weekly watch report, {iso_day(r.start)} to {iso_day(r.end)}, commit {r.signals.commit[:7]}.",
            "",
            *listed(lines, shown, "- "),
            "",
            "Written by `cve_triage.watch`. What each line means: docs/watch.md",
        ]
    )


def issue_url(r: Report, repo: str) -> str | None:
    """A link that opens a filled-in form. Nothing is sent to GitHub from here; a person presses Create."""
    if not r.problems or not REPO.fullmatch(repo):
        return None

    def url(shown: int) -> str:
        form = {"title": issue_title(r), "body": issue_body(r, shown), "labels": LABEL}
        return (
            f"https://github.com/{repo}/issues/new?{urlencode(form, quote_via=quote)}"
        )

    return shorten(url, len(r.problems), MAX_URL, len)


# ---------------------------------------------------------------- message


def heading(r: Report) -> str:
    n = len(r.problems)
    state = f"⚠️ Weekly watch · {count(n, 'problem')}" if n else ""
    return ("TEST · " if r.demo else "") + (state or "✅ Weekly watch · nothing to do")


def eval_line(r: SetResult) -> str:
    name = r.limits.set_name
    if r.error is not None:
        return f"Eval {name}: could not run"
    s = r.runs[0].scores
    return (
        f"Eval {name}: missed P1 {s['missed_p1_count']}, "
        f"downgrades {s['unjustified_downgrade_count']}, agreement {s['agreement_rate']:.2f}"
    )


def blocked_line(r: Report) -> str:
    known, unknown = r.blocked.known.total(), r.blocked.unknown.total()
    if "proxy" in r.signals.unreadable:
        return "Blocked calls: not checked"
    if not known + unknown:
        return "Blocked calls: none reported"
    if not unknown:
        return f"Blocked calls: {known}, all to known hosts"
    return f"Blocked calls: {known + unknown}, {unknown} to unknown hosts"


def number_lines(r: Report) -> list[str]:
    g = r.guard
    return [
        "Jobs not checked" if r.slots is None else f"Jobs {r.ok} of {len(r.judged)} ok",
        *(
            ["Eval: left out (--no-eval)"]
            if r.evals is None
            else [eval_line(x) for x in r.evals]
        ),
        "Guard: not checked"
        if g is None
        else f"Guard: {count(g.answers, 'answer')}, {g.rejected} rejected, {g.flagged} flagged",
        blocked_line(r),
    ]


def message(r: Report, url: str | None) -> str:
    """The HTML text for Telegram. Everything in it is escaped, the link included."""
    notes = [n.text for n in r.notes if not n.in_numbers]
    problems = [r.line(p) for p in r.problems]

    def esc(lines: list[str]) -> list[str]:
        return [html.escape(x, quote=False) for x in lines]

    def text(shown: int) -> str:
        lines = [heading(r), f"{minute(r.start)} → {minute(r.end)}", ""]
        if problems:
            lines += [*esc(listed(problems, shown, "• ")), ""]
        lines += esc(number_lines(r))
        if notes:
            shown_notes = min(MAX_NOTES, len(notes))
            lines += ["", *esc(listed(notes, shown_notes, "Note: "))]
        if url:
            lines += ["", f'<a href="{html.escape(url)}">Create GitHub issue</a>']
        return "\n".join(lines)

    return shorten(text, len(problems), MAX_MESSAGE, len)


# ---------------------------------------------------------------- file


def cell(value: Any) -> str:
    return one_line(str(value)).replace("|", "/").replace("<", "&lt;")


def table(header: list[str], rows: list[list[Any]]) -> list[str]:
    return [
        "| " + " | ".join(header) + " |",
        "|" + "---|" * len(header),
        *("| " + " | ".join(cell(v) for v in row) + " |" for row in rows),
    ]


def bullets(lines: list[str]) -> list[str]:
    return [f"- {cell(x)}" for x in lines] or ["None."]


SLOT_TEXT = {
    "ok": "ok",
    "repaired": "failed, a later run was ok",
    "failed": "failed",
    "locked": "skipped, another job was still running",
    "unfinished": "started, did not finish",
    "missing": "did not start",
    "before-log": "not judged, before the start of the job log",
    "not-configured": "not configured",
    "schedule-off": "schedule was off",
}


def job_section(r: Report) -> list[str]:
    if r.slots is None:
        return ["The job log could not be read."]
    rows = [
        [x.job, x.day, minute(x.planned), SLOT_TEXT[x.result]]
        + [x.exit and f"exit {x.exit}"]
        for x in r.slots
    ]
    return [
        f"{r.ok} of {len(r.judged)} ok",
        "",
        *table(["Job", "Day", "Planned", "Result", ""], rows),
    ]


def eval_rows(r: SetResult) -> list[list[Any]]:
    def row(run: Experiment, which: str) -> list[Any]:
        s = run.scores
        cost = s.get("total_cost_usd")
        return [
            r.limits.set_name,
            which,
            run.name or "unknown",
            r.prompt,
            *(number(k, s[k]) for k in NUMBERS),
            f"{s['agreement_rate']:.2f}",
            "unknown" if cost is None else f"${cost:.4f}",
        ]

    limits = [number(k, r.limits.numbers[k]) for k in NUMBERS]
    return [
        *(row(run, f"run {i}") for i, run in enumerate(r.runs, 1)),
        [r.limits.set_name, "limit", "", r.limits.prompt, *limits, "", ""],
    ]


def eval_section(r: Report) -> list[str]:
    if r.evals is None:
        return ["Left out (--no-eval)."]
    header = ["Set", "", "Experiment", "Prompt", *NUMBERS.values(), "Agreement", "Cost"]
    out = table(header, [row for x in r.evals for row in eval_rows(x)])
    for x in r.evals:
        if x.error is not None:
            detail = f": {cell(x.detail)}" if x.detail else ""
            out += ["", f"{x.limits.set_name} could not run ({x.error}){detail}"]
    return out


def guard_section(r: Report) -> list[str]:
    g = r.guard
    if g is None:
        return ["The numbers could not be read."]
    out = table(
        ["Answers", "Rejected", "Flagged", "Flagged per week, 4 weeks before"],
        [[g.answers, g.rejected, g.flagged, g.average]],
    )
    if not has_history(g, r.end):
        out += ["", "Flagged answers are not judged: less than 5 weeks of analyses."]
    return out


def news_section(r: Report) -> list[str]:
    if r.signals.news is None:
        return ["Not checked."]
    return bullets(r.signals.news)


def blocked_section(r: Report) -> list[str]:
    rows = [
        [host, n, known]
        for hosts, known in ((r.blocked.unknown, "no"), (r.blocked.known, "yes"))
        for host, n in sorted(hosts.items(), key=lambda x: (-x[1], x[0]))
    ]
    if not rows:
        return [f"{blocked_line(r)}."]
    return table(["Host", "Calls", "Known"], rows)


def render_file(r: Report) -> str:
    lines = [
        f"# {heading(r)}",
        "",
        f"Window: {minute(r.start)} → {minute(r.end)} Europe/Berlin",
        f"Commit: {r.signals.commit}",
        f"Model: {cell(r.model)}",
    ]
    for title, section in (
        ("Problems", bullets([r.line(p) for p in r.problems])),
        ("Notes", bullets([n.text for n in r.notes])),
        ("Jobs", job_section(r)),
        ("News digest", news_section(r)),
        ("Blocked calls", blocked_section(r)),
        ("Guard", guard_section(r)),
        ("Eval", eval_section(r)),
    ):
        lines += ["", f"## {title}", "", *section]
    lines += ["", "_What each line means: docs/watch.md_"]
    return "\n".join(lines) + "\n"


def stats(r: Report) -> dict[str, Any]:
    g = r.guard
    return {
        "demo": r.demo,
        "keys": sorted({p.key for p in r.problems}),
        "commit": r.signals.commit,
        "model": r.model,
        "jobs": None if r.slots is None else {"ok": r.ok, "judged": len(r.judged)},
        "guard": None
        if g is None
        else {"answers": g.answers, "rejected": g.rejected, "flagged": g.flagged},
        "blocked": {
            "known": r.blocked.known.total(),
            "unknown": r.blocked.unknown.total(),
        },
        "eval": {
            x.limits.set_name: {
                "error": x.error,
                "runs": [{"experiment": run.name, **run.scores} for run in x.runs],
            }
            for x in r.evals or []
        },
    }


# ---------------------------------------------------------------- database


class Store(Protocol):
    outbox: Outbox

    def missing_migration(self) -> str | None: ...
    def guard_numbers(self, start: datetime, end: datetime) -> GuardNumbers | None: ...
    def keys_before(self, end: datetime) -> frozenset[str]: ...
    def save(
        self, r: Report, caption: str, filename: str, document: str
    ) -> tuple[int, int]: ...
    def marks(self) -> dict[str, Callable[[int], None] | None]: ...


MIGRATION_SQL = """
SELECT current_database()::text,
       coalesce(has_table_privilege(to_regclass('cve.watch_reports')::oid, 'INSERT'), false)
       AND EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = to_regclass('cve.notifications')
                      AND conname = 'notifications_kind_check'
                      AND pg_get_constraintdef(oid) LIKE '%''watch''%')
"""
# A row without a stored route counts as llm, as in the weekly digest
GUARD_SQL = """
SELECT count(*) FILTER (WHERE w.this_week),
       count(*) FILTER (WHERE w.this_week AND a.guard_result = 'rejected'),
       count(*) FILTER (WHERE w.this_week AND a.needs_review AND a.guard_result <> 'rejected'),
       count(*) FILTER (WHERE NOT w.this_week AND a.needs_review AND a.guard_result <> 'rejected'),
       (SELECT min(created_at) FROM cve.analyses)
  FROM cve.analyses a CROSS JOIN LATERAL (SELECT a.created_at >= %(start)s AS this_week) w
 WHERE a.created_at >= %(before)s AND a.created_at < %(end)s
   AND coalesce(a.evidence->>'route', 'llm') = 'llm'
"""
BEFORE_SQL = """
SELECT stats->'keys' FROM cve.watch_reports
 WHERE window_end BETWEEN %(from)s AND %(to)s AND (stats->>'demo') IS DISTINCT FROM 'true'
 ORDER BY window_end DESC, id DESC LIMIT 1
"""


class PostgresWatchStore:
    """cve.watch_reports and the outbox over one autocommit psycopg connection."""

    def __init__(self, conn: Any):
        self.conn = conn
        self.outbox: Outbox = notify.PostgresOutbox(conn)

    def missing_migration(self) -> str | None:
        """The name of the database if migration 009 is not (completely) applied to it."""
        name, applied = self.conn.execute(MIGRATION_SQL).fetchone()
        return None if applied else name

    def guard_numbers(self, start: datetime, end: datetime) -> GuardNumbers | None:
        import psycopg

        window = {"start": start, "end": end, "before": days_before(start, 28)}
        try:
            return GuardNumbers(*self.conn.execute(GUARD_SQL, window).fetchone())
        except psycopg.Error as exc:
            print(f"guard numbers: {type(exc).__name__}", file=sys.stderr)
            return None

    def keys_before(self, end: datetime) -> frozenset[str]:
        window = {"from": end - timedelta(days=8), "to": end - timedelta(days=6)}
        row = self.conn.execute(BEFORE_SQL, window).fetchone()
        return frozenset(row[0] or ()) if row else frozenset()

    def save(
        self, r: Report, caption: str, filename: str, document: str
    ) -> tuple[int, int]:
        """Report and notification in one transaction: a stored report always has a message to send."""
        with self.conn.transaction():
            report_id = self.conn.execute(
                "INSERT INTO cve.watch_reports (window_start, window_end, markdown, stats, problems) "
                "VALUES (%s, %s, %s, %s, %s) RETURNING id",
                (r.start, r.end, document, json.dumps(stats(r)), len(r.problems)),
            ).fetchone()[0]
            nid = self.outbox.add("watch", [report_id], caption, filename, document)
        return report_id, nid

    def marks(self) -> dict[str, Callable[[int], None] | None]:
        return notify.delivered_marks(self.conn)


def open_store() -> PostgresWatchStore:
    import psycopg

    from cve_triage.db import require_agent_credentials, require_least_privilege

    require_agent_credentials()
    try:
        conn = psycopg.connect(os.getenv("DATABASE_URL", ""), autocommit=True)
    except psycopg.Error as exc:
        refuse(f"the database could not be reached ({type(exc).__name__})")
    require_least_privilege(conn)
    return PostgresWatchStore(conn)


# ---------------------------------------------------------------- demo


def demo_report(end: datetime, limits: list[Limits]) -> Report:
    """Made-up numbers through the real rules: one failed job, and one eval that judges worse."""
    start = days_before(end, 7)
    s = Signals(news=[], log_start=days_before(end, 8))
    for p in PLAN:
        for at in planned_starts(p, start, end):
            if start <= at < end:
                s.jobs.append(JobLine(at, p.job, "ok"))
    last = max(i for i, x in enumerate(s.jobs) if x.job == "docs-triage-daily")
    s.jobs[last] = JobLine(s.jobs[last].at, "docs-triage-daily", "failed", "1")
    s.blocked = [(int(end.timestamp()) - 60, "telemetry.example.com")] * 14

    def run(x: Limits, missed: int, downgrades: int, agreement: float) -> Experiment:
        scores = dict.fromkeys(NUMBERS, 0) | {
            "missed_p1_count": missed,
            "unjustified_downgrade_count": downgrades,
            "agreement_rate": agreement,
            "total_cost_usd": 0.0,
        }
        return Experiment("made-up", scores, [])

    evals = []
    for x in limits:
        worse = x.set_name == "bank"
        runs = (
            [run(x, 9, 6, 0.69), run(x, 8, 6, 0.7)] if worse else [run(x, 0, 0, 0.75)]
        )
        evals.append(SetResult(x, x.prompt, x.model, runs))
    return judge(
        s,
        end,
        guard=GuardNumbers(41, 1, 2, 6, days_before(end, 60)),
        evals=evals,
        before=frozenset({"eval:bank:missed_p1_count"}),
        known_hosts="example.com",
        demo=True,
    )


# ---------------------------------------------------------------- command


def refuse(why: str) -> NoReturn:
    raise SystemExit(f"refused: {one_line(why)}")


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        refuse(message)  # one line and exit code 1, as for every other refusal


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = Parser(prog="python -m cve_triage.watch", allow_abbrev=False)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print message and file, store and send nothing",
    )
    parser.add_argument(
        "--no-eval", action="store_true", help="only with --dry-run: no eval"
    )
    parser.add_argument(
        "--demo", action="store_true", help="made-up problems, marked TEST"
    )
    args = parser.parse_args(argv)
    if args.no_eval and not args.dry_run:
        refuse("--no-eval needs --dry-run: a stored report always has an eval part")
    return args


def read_stdin(stdin: TextIO) -> str:
    if stdin.isatty():
        refuse("no signals on stdin, use ops/watch-signals.sh | ... or --demo")
    raw = getattr(stdin, "buffer", None)
    return raw.read().decode("utf-8", "replace") if raw else stdin.read()


def main(
    argv: list[str] | None = None,
    *,
    stdin: TextIO | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    store: Store | None = None,
    notifier: notify.TelegramNotifier | None = None,
    client: Any = None,
    evaluate: Callable[..., Any] | None = None,
) -> None:
    # Everything that can be refused is checked before the first model call
    args = parse_args(argv)
    signals = None if args.demo else parse_signals(read_stdin(stdin or sys.stdin))
    try:
        limits = load_limits()
    except ValueError as exc:
        refuse(str(exc))
    if args.dry_run:
        notifier = None
    elif (notifier := notifier or notify.TelegramNotifier.from_env()) is None:
        refuse("TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID are not set")
    end = clock().astimezone(UTC).replace(microsecond=0)
    if args.demo and args.dry_run:  # needs nothing from the database
        deliver(demo_report(end, limits), None, None)
        return
    opened = open_store() if store is None else None
    try:
        store = store or opened
        assert store is not None
        if database := store.missing_migration():
            refuse(f"apply {MIGRATION} to this database ({database})")
        if signals is None:
            report = demo_report(end, limits)
        else:
            evals = None
            if not args.no_eval:
                with redirect_stdout(sys.stderr):  # LangSmith prints its progress
                    evals = [
                        run_set(x, signals.commit, client, evaluate) for x in limits
                    ]
            report = judge(
                signals,
                end,
                guard=store.guard_numbers(days_before(end, 7), end),
                evals=evals,
                before=store.keys_before(end),
                known_hosts=os.getenv("AGENT_OPS_WATCH_PROXY_KNOWN") or "",
            )
        deliver(report, store, notifier)
    finally:
        if opened is not None:
            opened.conn.close()


def deliver(
    report: Report, store: Store | None, notifier: notify.TelegramNotifier | None
) -> None:
    """Store and send the report. Without a notifier (--dry-run) it is only printed."""
    url = issue_url(report, (os.getenv("WATCH_ISSUE_REPO") or "").strip())
    if report.problems and url is None:
        report.notes.append(
            Note("no issue link: WATCH_ISSUE_REPO is empty or not owner/name")
        )
    caption, document = message(report, url), render_file(report)
    if store is None or notifier is None:
        print(f"{caption}\n\n{'-' * 72}\n{document}", end="")
        return
    filename = f"watch-{iso_day(report.end)}.md"
    report_id, nid = store.save(report, caption, filename, document)
    # Oldest first, so whatever is still pending goes out before this report
    counts, errors = notify._flush(store.outbox, notifier, store.marks())
    summary = {
        "watch_report_id": report_id,
        "problems": len(report.problems),
        "delivery": {**counts, "error": errors[nid]},
    }
    print(json.dumps(summary))
    if errors[nid] is not None:
        raise SystemExit(3)


if __name__ == "__main__":
    main()
