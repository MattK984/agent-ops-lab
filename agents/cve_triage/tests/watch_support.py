"""Stand-ins for the watch tests: signals of a week, the model, LangSmith, Telegram and the database."""

import io
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from test_notify import Api

from cve_triage import watch
from cve_triage.assess import OT, Assessment, OTAssessment, Outcome
from cve_triage.evals import run as eval_run
from cve_triage.evals.cases import SETS, load_frozen
from cve_triage.notify import MemoryOutbox
from cve_triage.watch import BERLIN, PLAN, GuardNumbers

NOW = datetime(2027, 1, 11, 8, 0, tzinfo=BERLIN)  # the Monday of appendix B
COMMIT = "cdd87b9" + "a" * 33
MODEL = "anthropic:claude-haiku-5-5"


def utc(at):
    return f"{at.astimezone(UTC):%Y-%m-%dT%H:%M:%SZ}"


def berlin(month, day, hour, minute=0, year=2027):
    return datetime(year, month, day, hour, minute, tzinfo=BERLIN)


def job_line(at, job, rest):
    return f"job {utc(at)} agent-ops job={job} {rest}"


def week(now=NOW, instead=None):
    """The job log of a good week, one minute after every planned start. `instead`: {(job, date): the ends of its
    lines}, [] for a start that did not happen."""
    instead = dict(instead or {})
    out = []
    for back in range(8, -1, -1):
        d = (now - timedelta(days=back)).date()
        for p in PLAN:
            if d.weekday() not in p.days:
                continue
            at = datetime.combine(d, p.at, BERLIN) + timedelta(minutes=1)
            for rest in instead.pop(
                (p.job, d.isoformat()),
                ["result=started flag=on", "result=ok exit=0 seconds=9"],
            ):
                out.append(job_line(at, p.job, rest))
    assert not instead, f"not in the plan: {instead}"
    return out


def signals(jobs=None, *more, log_start=None, commit=COMMIT):
    start = log_start or NOW - timedelta(days=30)
    lines = [f"commit {commit}", f"joblog-start {utc(start)}"]
    return "\n".join([*lines, *(week() if jobs is None else jobs), *more, "end", ""])


QUIET_GUARD = GuardNumbers(41, 1, 2, 8, NOW - timedelta(days=60))


class MemoryWatchStore:
    """cve.watch_reports in memory, with the rule for the report of the week before."""

    def __init__(self, guard=QUIET_GUARD):
        self.outbox = MemoryOutbox()
        self.reports = {}
        self.guard = guard
        self.missing = None

    def missing_migration(self):
        return self.missing

    def guard_numbers(self, start, end):
        return self.guard

    def keys_before(self, end):
        found = [
            r
            for r in self.reports.values()
            if not r["stats"]["demo"]
            and timedelta(days=6) <= end - r["end"] <= timedelta(days=8)
        ]
        return frozenset(found[-1]["stats"]["keys"]) if found else frozenset()

    def save(self, r, caption, filename, document):
        rid = len(self.reports) + 1
        self.reports[rid] = {
            "end": r.end,
            "stats": watch.stats(r),
            "problems": len(r.problems),
            "markdown": document,
            "delivered": False,
        }
        return rid, self.outbox.add("watch", [rid], caption, filename, document)

    def marks(self):
        return {"watch": lambda i: self.reports[i].update(delivered=True)}


class Model:
    """Stand-in for the assessor. mode `good`: the analyst's label, never below the rule. `p4`: always P4."""

    model = MODEL
    mode = "good"

    def __init__(self, profile=None):
        self.schema = OTAssessment if profile is OT else Assessment
        name = "plant" if profile is OT else "bank"
        self.labels = {
            (x["inputs"]["cve_id"], x["inputs"]["host_id"]): x["outputs"]["label"]
            for x in load_frozen(SETS[name].frozen_file)
        }

    def __call__(self, candidates):
        return [self.answer(c) for c in candidates]

    def answer(self, c):
        if self.mode not in ("good", "p4"):
            return Outcome(None, self.mode)
        label = self.labels[(c.cve_id, c.host_id)]
        return Outcome(
            self.schema(
                cve_id=c.cve_id,
                host_id=c.host_id,
                priority="P4" if self.mode == "p4" else min(label, c.rule_priority),
                rationale=f"{c.cve_id} on {c.host_id}. SECRET-ANSWER",
                recommended_action="Contain now, patch in the next maintenance window.",
                cited_fields=["cvss_score"],
            ),
            input_tokens=2000,
            output_tokens=200,
        )


class LangSmith:
    """Stand-in for the client and `evaluate`, over the committed frozen cases. `modes`: what the model does in
    each experiment of a set, the last one repeated; an exception is raised instead."""

    def __init__(self, monkeypatch, **modes):
        self.modes = {"plant": ["good"], "bank": ["good"], **modes}
        self.experiments = []
        self.assessors = []
        monkeypatch.setattr(eval_run, "build_assessor", self.build)

    def build(self, *a, profile=None):
        self.assessors.append(Model(profile))
        return self.assessors[-1]

    def list_examples(self, dataset_name, as_of):
        (self.current,) = [s for s in SETS.values() if s.dataset == dataset_name]
        return [
            SimpleNamespace(**{k: x[k] for k in ("inputs", "outputs", "metadata")})
            for x in load_frozen(self.current.frozen_file)
        ]

    def evaluate(self, target, *, data, num_repetitions, metadata, **kw):
        name = self.current.name
        nth = sum(x[0] == name for x in self.experiments)
        mode = self.modes[name][min(nth, len(self.modes[name]) - 1)]
        self.experiments.append((name, metadata))
        if isinstance(mode, BaseException):
            raise mode
        self.assessors[-1].mode = mode
        rows = [
            {"run": SimpleNamespace(outputs=target(e.inputs)), "example": e}
            for _ in range(num_repetitions)
            for e in data
        ]

        class Results(list):
            experiment_name = f"cve-triage-model-recall-{name}-{nth + 1}"

        return Results(rows)


def call(argv, text="", *, store=None, api=None, now=NOW, smith=None):
    """The command. Returns the exit code (or the text of a refusal), the store and the Telegram calls."""
    store = store if store is not None else MemoryWatchStore()
    api = api or Api()
    code = 0
    try:
        watch.main(
            argv,
            stdin=io.StringIO(text),
            clock=lambda: now,
            store=store,
            notifier=api.notifier(),
            client=smith,
            evaluate=smith.evaluate if smith else None,
        )
    except SystemExit as exc:
        code = exc.code
    return code, store, api
