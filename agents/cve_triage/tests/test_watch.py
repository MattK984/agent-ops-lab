"""PROJ-24: the command `watch` from its signals to the finished message, file, stored row and issue link.
No network, no database, no model: see watch_support.py."""

import html
import io
import re
from datetime import timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml
from test_notify import Api
from watch_support import (
    COMMIT,
    MODEL,
    NOW,
    LangSmith,
    MemoryWatchStore,
    berlin,
    call,
    job_line,
    signals,
    utc,
    week,
)

from cve_triage import notify, watch
from cve_triage.evals.run import Experiment
from cve_triage.evals.watch import NUMBERS, SetResult, load_limits
from cve_triage.watch import GuardNumbers

REPO = Path(__file__).resolve().parents[3]
LINK = re.compile(r'\n\n<a href="([^"]+)">Create GitHub issue</a>$')
FAILED = ["result=started", "result=failed exit=1 seconds=5"]
DOCS = "docs-triage-daily"


def numbers(missed=0, downgrades=0, agreement=0.75, **more):
    return Experiment(
        "made-up",
        dict.fromkeys(NUMBERS, 0)
        | {
            "missed_p1_count": missed,
            "unjustified_downgrade_count": downgrades,
            "agreement_rate": agreement,
            "total_cost_usd": None,
        }
        | more,
        [],
    )


GOOD = {"plant": [numbers()], "bank": [numbers(3, 3, 0.77)]}


@pytest.fixture(autouse=True)
def evals(monkeypatch):
    """The eval gives fixed numbers; a test changes them in the returned dict. test_watch_eval.py runs it."""
    given = dict(GOOD)

    def run_set(limits, commit, client, evaluate):
        return SetResult(limits, limits.prompt, limits.model, given[limits.set_name])

    monkeypatch.setattr(watch, "run_set", run_set)
    monkeypatch.setenv("WATCH_ISSUE_REPO", "example/lab")
    monkeypatch.delenv("AGENT_OPS_WATCH_PROXY_KNOWN", raising=False)
    return given


def caption(store):
    return store.outbox.rows[max(store.outbox.rows)]["caption"]


def document(store):
    return store.outbox.rows[max(store.outbox.rows)]["document"]


def report(text, **kw):
    code, store, _ = call([], text, **kw)
    assert code == 0
    return store


def problems(store):
    """The list of the message, without its bullets."""
    lines = html.unescape(caption(store)).split("\n")
    return [x[2:] for x in lines if x.startswith("• ")]


def notes(store):
    section = document(store).split("## Notes\n\n")[1].split("\n\n## ")[0]
    return [x[2:] for x in section.split("\n") if x.startswith("- ")]


def issue(store):
    """The decoded form behind the link."""
    found = LINK.search(caption(store))
    assert found, "no link"
    url = html.unescape(found[1])
    parts = urlsplit(url)
    form = {k: v[0] for k, v in parse_qs(parts.query, strict_parsing=True).items()}
    return url, form


# ---------------------------------------------------------------- the texts of appendix B


def appendix_b(monkeypatch, evals):
    monkeypatch.setenv("AGENT_OPS_WATCH_PROXY_KNOWN", "example.com")
    evals["bank"] = [numbers(9, 6, 0.69), numbers(8, 6, 0.70)]
    store = MemoryWatchStore()
    store.reports[1] = {
        "end": NOW - timedelta(days=7),
        "stats": {"demo": False, "keys": ["eval:bank:missed_p1_count"]},
    }
    blocked = [f"proxy {int(NOW.timestamp()) - 60} api.example.com"] * 14
    jobs = week(instead={(DOCS, "2027-01-06"): FAILED})
    return report(signals(jobs, *blocked), store=store)


def test_message_with_problems_as_in_the_appendix(monkeypatch, evals):
    text = caption(appendix_b(monkeypatch, evals))
    assert LINK.sub("\n\nCreate GitHub issue", text) == (
        "⚠️ Weekly watch · 2 problems\n"
        "2027-01-04 08:00 → 2027-01-11 08:00\n"
        "\n"
        "• docs-triage-daily failed on Wed Jan 6 (exit 1)\n"
        "• eval bank: missed P1 9 and 8, limit 6 (also last week)\n"
        "\n"
        "Jobs 41 of 42 ok\n"
        "Eval plant: missed P1 0, downgrades 0, agreement 0.75\n"
        "Eval bank: missed P1 9, downgrades 6, agreement 0.69\n"
        "Guard: 41 answers, 1 rejected, 2 flagged\n"
        "Blocked calls: 14, all to known hosts\n"
        "\n"
        "Create GitHub issue"
    )


def test_issue_as_in_the_appendix(monkeypatch, evals):
    url, form = issue(appendix_b(monkeypatch, evals))
    assert url.startswith("https://github.com/example/lab/issues/new?title=")
    assert form == {
        "title": "Watch report 2027-01-11: 2 problems",
        "body": (
            "Weekly watch report, 2027-01-04 to 2027-01-11, commit cdd87b9.\n"
            "\n"
            "- docs-triage-daily failed on Wed Jan 6 (exit 1)\n"
            "- eval bank: missed P1 9 and 8, limit 6 (also last week)\n"
            "\n"
            "Written by `cve_triage.watch`. What each line means: docs/watch.md"
        ),
        "labels": "needs-triage",
    }


def test_clean_week_has_no_list_and_no_link():
    store = report(signals(None, "news nothing"))
    assert caption(store) == (
        "✅ Weekly watch · nothing to do\n"
        "2027-01-04 08:00 → 2027-01-11 08:00\n"
        "\n"
        "Jobs 42 of 42 ok\n"
        "Eval plant: missed P1 0, downgrades 0, agreement 0.75\n"
        "Eval bank: missed P1 3, downgrades 3, agreement 0.77\n"
        "Guard: 41 answers, 1 rejected, 2 flagged\n"
        "Blocked calls: none reported"
    )
    assert store.reports[1]["problems"] == 0 and store.reports[1]["delivered"]
    assert notes(store) == []


def test_the_file_has_every_detail(monkeypatch, evals):
    store = appendix_b(monkeypatch, evals)
    text = document(store)
    assert store.outbox.rows[1]["filename"] == "watch-2027-01-11.md"
    for line in (
        "Window: 2027-01-04 08:00 → 2027-01-11 08:00 Europe/Berlin",
        f"Commit: {COMMIT}",
        f"Model: {MODEL}",
        "- docs-triage-daily failed on Wed Jan 6 (exit 1)",
        "- 14 blocked calls to known hosts",
        "| docs-triage-daily | Wed Jan 6 | 2027-01-06 07:15 | failed | exit 1 |",
        "| api.example.com | 14 | yes |",
        "| 41 | 1 | 2 | 2 |",
        "| bank | run 2 | made-up | assess-v4 | 8 | 6 | 0 | 0 | 0 % | 0.70 | unknown |",
        "| bank | limit |  | assess-v4 | 6 | 6 | 0 | 0 | 10 % |  |  |",
    ):
        assert line in text.split("\n")
    assert sum(" | 2027-01-" in x for x in text.split("\n")) == 42


# ---------------------------------------------------------------- jobs


def test_the_plan_equals_the_timer_files():
    names = {watch.EVERY_DAY: "", watch.WEEKDAYS: "Mon..Fri ", watch.MONDAY: "Mon "}
    planned = {
        p.job: f"{names[p.days]}*-*-* {p.at:%H:%M:%S} Europe/Berlin" for p in watch.PLAN
    }
    timers = {}
    for f in (REPO / "ops/systemd").glob("*.timer"):
        text = f.read_text()
        (job,) = re.findall(r"^Unit=agent-ops-job@(.+)\.service$", text, re.MULTILINE)
        (timers[job],) = re.findall(r"^OnCalendar=(.+)$", text, re.MULTILINE)
    assert timers.pop("watch-weekly") == "Mon *-*-* 08:00:00 Europe/Berlin"
    assert planned == timers


OFF = ["result=skipped reason=AGENT_OPS_SCHEDULE=off"]
LOCKED = ["result=skipped reason=another-job-running wait=1800s"]
ALERT = "alert=sent http=200"


@pytest.mark.parametrize(
    "lines,problem,note,jobs",
    [
        (["result=started", "result=ok exit=0"], None, None, "42 of 42"),
        (
            [*FAILED, ALERT, "result=started", "result=ok exit=0"],
            None,
            "docs-triage-daily failed on Wed Jan 6, a later run was ok",
            "42 of 42",
        ),
        ([*FAILED, ALERT], "failed on Wed Jan 6 (exit 1)", None, "41 of 42"),
        (
            [*FAILED, "result=failed exit=3 seconds=1"],
            "failed on Wed Jan 6 (exit 3)",
            None,
            "41 of 42",
        ),
        (["result=ok exit=0", *FAILED], None, None, "42 of 42"),  # first match wins
        (["result=skipped reason=not-configured"], None, None, "41 of 41"),
        (OFF, None, "schedule was off: 1 run skipped", "41 of 41"),
        (
            LOCKED,
            "was skipped on Wed Jan 6: another job was still running",
            None,
            "41 of 42",
        ),
        (["result=started flag=on"], "did not finish on Wed Jan 6", None, "41 of 42"),
        ([], "did not start on Wed Jan 6", None, "41 of 42"),
        ([ALERT], "did not start on Wed Jan 6", None, "41 of 42"),
        (["result=refused reason=x"], "did not start on Wed Jan 6", None, "41 of 42"),
    ],
)
def test_every_row_of_the_job_table(lines, problem, note, jobs):
    store = report(signals(week(instead={(DOCS, "2027-01-06"): lines})))
    assert problems(store) == ([f"{DOCS} {problem}"] if problem else [])
    assert notes(store) == ([note] if note else [])
    assert f"\nJobs {jobs} ok\n" in caption(store)


def test_a_log_that_starts_in_the_middle_of_the_week():
    start = berlin(1, 7, 6, 16)
    jobs = [x for x in week() if x.split()[1] >= utc(start)]
    store = report(signals(jobs, log_start=start))
    # Tue and Wed: 6 each, Thu: the ledger check of 05:30, the backup of 05:45 and the triage of 06:15 are before the start
    assert notes(store) == ["job log starts on 2027-01-07"]
    assert "\n\nNote: job log starts on 2027-01-07" in caption(store)
    assert problems(store) == [] and "\nJobs 27 of 27 ok\n" in caption(store)


def test_several_days_of_the_same_problem_are_one_line():
    days = ("2027-01-05", "2027-01-08")
    store = report(signals(week(instead={(DOCS, d): FAILED for d in days})))
    assert problems(store) == [
        f"{DOCS} failed on Tue Jan 5 (exit 1), Fri Jan 8 (exit 1)"
    ]


def test_schedule_off_for_two_days_is_one_note():
    days = ("2027-01-09", "2027-01-10")
    jobs = [p.job for p in watch.PLAN if p.days == watch.EVERY_DAY]
    store = report(signals(week(instead={(j, d): OFF for j in jobs for d in days})))
    assert notes(store) == ["schedule was off: 10 runs skipped"]
    assert problems(store) == [] and "\nJobs 32 of 32 ok\n" in caption(store)


def test_a_late_run_after_downtime_counts_for_its_slot():
    late = job_line(berlin(1, 7, 3, 0), "hive-sync-daily", "result=ok exit=0")
    jobs = week(instead={("hive-sync-daily", "2027-01-06"): []})
    assert problems(report(signals([*jobs, late]))) == []
    too_late = job_line(berlin(1, 7, 7, 5), "hive-sync-daily", "result=ok exit=0")
    assert problems(report(signals([*jobs, too_late]))) == [
        "hive-sync-daily did not start on Wed Jan 6"
    ]


def test_no_document_triage_on_the_weekend():
    text = document(report(signals()))
    assert [
        x.split(" | ")[1] for x in text.split("\n") if x.startswith(f"| {DOCS}")
    ] == [
        "Tue Jan 5",
        "Wed Jan 6",
        "Thu Jan 7",
        "Fri Jan 8",
        "Mon Jan 11",
    ]


@pytest.mark.parametrize("monday", [berlin(3, 29, 8), berlin(11, 1, 8)])
def test_the_week_of_the_clock_change_has_42_slots(monday):
    text = signals(week(monday), log_start=monday - timedelta(days=30))
    store = report(text, now=monday, store=MemoryWatchStore(GuardNumbers()))
    assert problems(store) == [] and "\nJobs 42 of 42 ok\n" in caption(store)
    assert " 08:00 → " in caption(store).split("\n")[1]


def test_an_unreadable_part_does_not_cost_the_others():
    text = "unreadable joblog\nunreadable news\nunreadable proxy\nend\n"
    store = report(text, store=MemoryWatchStore(guard=None))
    assert problems(store) == [
        "joblog could not be read",
        "news could not be read",
        "proxy could not be read",
        "guard could not be read",
    ]
    assert "\nJobs not checked\n" in caption(store)
    assert "\nGuard: not checked\nBlocked calls: not checked" in caption(store)
    assert "commit unknown." in issue(store)[1]["body"]


def test_input_without_a_job_log_is_unreadable_not_a_week_without_starts():
    assert problems(report("end\n")) == ["joblog could not be read"]


# ---------------------------------------------------------------- news digest


def test_news_points_are_problems_and_keep_their_key():
    points = [
        "news no successful collection in the last 26 hours",
        "news collect run of 2027-01-11 06:46 failed",
        "news weekly run of 2027-01-11 07:31 never finished",
        "news source cert-vde failed three times in a row",
        "news digest 2027-W01 is not delivered",
        "news no digest for this week (2027-W02)",
    ]
    store = report(signals(None, *points))
    assert problems(store) == [p.replace("news", "news digest:", 1) for p in points]
    assert store.reports[1]["stats"]["keys"] == [
        "news:collect run of failed",
        "news:digest is not delivered",
        "news:no digest for this week ()",
        "news:no successful collection in the last 26 hours",
        "news:source cert-vde failed three times in a row",
        "news:weekly run of never finished",
    ]
    body = issue(store)[1]["body"]
    assert all(p.replace("news", "- news digest:", 1) in body for p in points)


# ---------------------------------------------------------------- proxy


def proxy(host, at=NOW - timedelta(days=1)):
    return f"proxy {int(at.timestamp())} {host}"


def test_known_hosts_their_subdomains_and_lookalikes(monkeypatch):
    monkeypatch.setenv("AGENT_OPS_WATCH_PROXY_KNOWN", " Example.com, other.test ")
    calls = [
        proxy("example.com"),
        proxy("API.example.com"),
        proxy("notexample.com"),
        proxy("notexample.com"),
        proxy("invalid"),
    ]
    store = report(signals(None, *calls))
    assert problems(store) == ["3 blocked calls to 2 unknown hosts"]
    assert notes(store) == ["2 blocked calls to known hosts"]
    assert "\nBlocked calls: 5, 3 to unknown hosts" in caption(store)
    assert "notexample" not in caption(store)
    assert "| notexample.com | 2 | no |" in document(store)
    assert "| api.example.com | 1 | yes |" in document(store)


def test_only_calls_of_the_window_count():
    old, new = NOW - timedelta(days=7, seconds=1), NOW - timedelta(days=7)
    store = report(signals(None, proxy("a.test", old), proxy("b.test", new)))
    assert problems(store) == ["1 blocked call to 1 unknown host"]
    assert "a.test" not in document(store)


# ---------------------------------------------------------------- guard

OLD = NOW - timedelta(days=35)


@pytest.mark.parametrize(
    "guard,expected",
    [
        (GuardNumbers(20, 2, 0, 0, OLD), []),
        (GuardNumbers(20, 3, 0, 0, OLD), ["guard rejected 3 of 20 answers"]),
        (GuardNumbers(100, 9, 0, 0, OLD), []),
        (GuardNumbers(100, 10, 0, 0, OLD), ["guard rejected 10 of 100 answers"]),
        (GuardNumbers(100, 0, 4, 0, OLD), []),
        (
            GuardNumbers(100, 0, 5, 0, OLD),
            ["5 answers flagged for review, 0 per week before"],
        ),
        (GuardNumbers(100, 0, 6, 12, OLD), []),  # exactly twice the average
        (
            GuardNumbers(100, 0, 6, 11, OLD),
            ["6 answers flagged for review, 2.75 per week before"],
        ),
        (GuardNumbers(100, 0, 9, 0, OLD + timedelta(seconds=1)), []),
        (GuardNumbers(), []),
    ],
)
def test_both_sides_of_every_guard_limit(guard, expected):
    store = report(signals(), store=MemoryWatchStore(guard))
    assert problems(store) == expected
    assert f", {guard.rejected} rejected, {guard.flagged} flagged\n" in caption(store)


# ---------------------------------------------------------------- also last week


def test_also_last_week_for_the_same_key_only():
    store = MemoryWatchStore()
    monday = NOW - timedelta(days=7)
    first = week(
        monday,
        {(DOCS, "2027-01-04"): FAILED, ("hive-sync-daily", "2027-01-01"): FAILED},
    )
    report(signals(first), store=store, now=monday)
    assert call(["--demo"], store=store, now=NOW - timedelta(days=6, hours=20))[0] == 0
    report(signals(), store=store, now=NOW - timedelta(minutes=5))  # by hand, today
    second = {(DOCS, "2027-01-08"): FAILED, ("hive-sync-daily", "2027-01-08"): []}
    report(signals(week(instead=second)), store=store)
    assert problems(store) == [
        "hive-sync-daily did not start on Fri Jan 8",
        "docs-triage-daily failed on Fri Jan 8 (exit 1) (also last week)",
    ]


# ---------------------------------------------------------------- input


def test_input_without_end_is_refused_before_anything_else():
    cut = signals().removesuffix("end\n")
    for text in ("", cut, signals() + "job x"):
        code, store, api = call([], text)
        assert code == (
            "refused: the signals do not finish with `end`, so the input was cut off "
            "(ops/watch-signals.sh)"
        )
        assert store.reports == {} and api.calls == []


def test_lines_that_are_not_understood_are_counted_and_not_shown():
    strange = [
        "hello PLANTED",
        "commit PLANTED",
        "joblog-start PLANTED",
        "job PLANTED",
        job_line(NOW, DOCS, "result=PLANTED"),
        job_line(NOW, DOCS, "result=skipped reason=PLANTED"),
        "proxy PLANTED PLANTED",
        "proxy 1799650000 <b>PLANTED</b>",
        "unreadable PLANTED",
        "end",
        "",
    ]
    store = report(signals(None, *strange))
    assert notes(store) == ["11 signal lines not understood"]
    assert "\n\nNote: 11 signal lines not understood" in caption(store)
    assert "PLANTED" not in caption(store) + document(store)


def test_lines_of_other_jobs_are_ignored():
    other = job_line(berlin(1, 6, 8), "something-else", "result=whatever")
    assert notes(report(signals(None, other))) == []


def test_control_characters_and_html_in_a_line():
    store = report(signals(None, "news a <b>x</b> & \x1b[31m\u202e| y\x0bz"))
    assert "• news digest: a &lt;b&gt;x&lt;/b&gt; &amp; [31m | y z\n" in caption(store)
    assert "- news digest: a &lt;b>x&lt;/b> & [31m / y z" in document(store)
    assert (
        "- news digest: one more point, see the attached file"
        in issue(store)[1]["body"]
    )


# ---------------------------------------------------------------- issue link


def test_nothing_private_reaches_the_issue(monkeypatch):
    planted = [
        "news CVE-2026-99999 on plc-press-01 is open",
        "news source cve-2026-99999 failed three times in a row",
        "news digest 2027-W01 is not delivered https://smith.example/trace/1",
        proxy("private-host.example"),
        job_line(berlin(1, 6, 9), DOCS, "result=failed exit=plc-press-01"),
    ]
    jobs = week(instead={(DOCS, "2027-01-06"): ["result=started"]})
    monkeypatch.setattr(
        watch,
        "run_set",
        lambda limits, *_: SetResult(
            limits,
            "assess plc-press-01",
            "x:/srv/plc-press-01",
            [],
            "SystemExit",
            "KEY plc-press-01",
        ),
    )
    store = report(signals(jobs, *planted))
    url, form = issue(store)
    for word in ("99999", "plc", "press", "private-host", "smith", "trace", "KEY"):
        assert word not in url
    assert form["body"].split("\n")[2:-2] == [
        "- docs-triage-daily failed on Wed Jan 6 (exit unknown)",
        "- news digest: one more point, see the attached file",
        "- news digest: one more point, see the attached file",
        "- news digest: one more point, see the attached file",
        "- 1 blocked call to 1 unknown host",
        "- eval plant: limits belong to assess-ot-v2, the job runs another one",
        "- eval plant: limits belong to anthropic:claude-haiku-5-5, the job runs another one",
        "- eval plant could not run (SystemExit)",
        "- eval bank: limits belong to assess-v4, the job runs another one",
        "- eval bank: limits belong to anthropic:claude-haiku-5-5, the job runs another one",
        "- eval bank could not run (SystemExit)",
    ]
    assert form["labels"] == "needs-triage"
    # the private side has it
    assert "private-host.example" in document(store) and "KEY plc-press-01" in document(
        store
    )


def test_no_other_label_is_possible():
    source = (REPO / "agents/cve_triage/src/cve_triage/watch.py").read_text()
    assert source.count("LABEL") == 2 and '"labels": LABEL}' in source
    assert watch.LABEL == "needs-triage" and "ready-for" not in source


def test_thirty_problems_stay_below_both_limits():
    points = [
        f"news source feed-number-{i:02d} failed three times in a row"
        for i in range(30)
    ]
    store = report(signals(None, *points))
    url, form = issue(store)
    listed = [x for x in form["body"].split("\n") if x.startswith("- ")]
    assert len(url) <= 2000 and len(caption(store)) < 4000
    assert form["title"] == "Watch report 2027-01-11: 30 problems"
    assert (
        listed[0] == "- news digest: source feed-number-00 failed three times in a row"
    )
    assert listed[-1] == f"- and {30 - len(listed) + 1} more, see the attached file"
    # one more line would not have fitted
    assert (
        len(url)
        + len("- news digest: source feed-number-00 failed three times in a row")
        > 1900
    )
    assert (
        document(store).count("failed three times in a row") == 60
    )  # list and section


def test_a_long_message_drops_problems_from_the_end():
    points = [f"news {i:02d} {'<' * 150}" for i in range(30)]
    store = report(signals(None, *points))
    text = caption(store)
    assert 3000 < len(text) < 4000 and LINK.search(text)
    assert text.startswith("⚠️ Weekly watch · 30 problems\n")
    shown = problems(store)
    assert shown[-1] == f"and {30 - len(shown) + 1} more, see the attached file"
    assert document(store).count("\n- news digest: ") == 30


@pytest.mark.parametrize(
    "repo",
    ["", "lab", "a/b/c", "a/b?x=1", "a/..", "-a/b", "https://github.com/a/b"],
)
def test_an_empty_or_invalid_repo_gives_no_link_and_one_note(monkeypatch, repo):
    monkeypatch.setenv("WATCH_ISSUE_REPO", repo)
    store = report(signals(None, "unreadable proxy"))
    assert "<a " not in caption(store)
    assert notes(store) == [
        "no issue link: WATCH_ISSUE_REPO is empty or not owner/name"
    ]
    assert notes(report(signals())) == []  # nothing to link to in a clean week


def test_compose_default_is_this_repo_and_an_empty_value_stays_empty():
    env = yaml.safe_load((REPO / "compose.yaml").read_text())["services"]["cve-triage"][
        "environment"
    ]
    assert env["WATCH_ISSUE_REPO"] == "${WATCH_ISSUE_REPO-MattK984/agent-ops-lab}"
    assert env["AGENT_OPS_WATCH_PROXY_KNOWN"] == "${AGENT_OPS_WATCH_PROXY_KNOWN:-}"
    assert "AGENT_OPS_WATCH_PROXY" not in env  # stays on the host
    example = (REPO / ".env.example").read_text().split("\n")
    assert "# WATCH_ISSUE_REPO=MattK984/agent-ops-lab" in example


# ---------------------------------------------------------------- store and send


def test_a_failed_send_stays_pending_and_a_retry_delivers_it(capsys):
    code, store, _ = call([], signals(), api=Api(fail="Bad Gateway"))
    assert code == 3
    [n] = store.outbox.rows.values()
    assert (n["kind"], n["ref_ids"], n["status"]) == ("watch", [1], "pending")
    assert store.reports[1]["delivered"] is False
    ok = Api()
    assert notify.retry(store.outbox, ok.notifier(), store.marks()) == {
        "sent": 1,
        "failed": 0,
        "pending": 0,
    }
    assert store.reports[1]["delivered"] is True and len(ok.calls) == 1


def test_older_pending_messages_go_out_first():
    store = MemoryWatchStore()
    monday = NOW - timedelta(days=7)
    call([], signals(week(monday)), store=store, api=Api(fail="x"), now=monday)
    code, _, api = call([], signals(), store=store)
    assert code == 0 and [r["delivered"] for r in store.reports.values()] == [
        True,
        True,
    ]
    assert b"watch-2027-01-04.md" in api.calls[0][1]
    assert b"watch-2027-01-11.md" in api.calls[1][1]


def test_a_given_up_report_is_named_in_the_next_alert():
    n = {"kind": "watch", "ref_ids": [7], "created_at": "2027-01-11", "last_error": "x"}
    assert "• watch report #7 · created 2027-01-11 · x" in notify.failure_lines([n])


def test_dry_run_prints_and_stores_nothing(capsys, monkeypatch):
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    code, store, api = call(["--dry-run"], signals())
    out = capsys.readouterr().out
    assert (
        code == 0
        and store.reports == {}
        and store.outbox.rows == {}
        and api.calls == []
    )
    assert out.startswith("✅ Weekly watch · nothing to do\n")
    assert (
        "\n# ✅ Weekly watch · nothing to do\n" in out
        and "Eval bank: missed P1 3" in out
    )


def test_dry_run_without_the_eval(capsys):
    assert call(["--dry-run", "--no-eval"], signals())[0] == 0
    assert "\nEval: left out (--no-eval)\n" in capsys.readouterr().out


def test_demo_is_marked_and_shows_a_worse_eval():
    code, store, _ = call(["--demo"], text="no signals needed")
    assert code == 0 and store.reports[1]["stats"]["demo"] is True
    assert caption(store).startswith("TEST · ⚠️ Weekly watch · 2 problems\n")
    assert document(store).startswith("# TEST · ⚠️ Weekly watch · 2 problems\n")
    assert problems(store) == [
        "docs-triage-daily failed on Mon Jan 11 (exit 1)",
        "eval bank: missed P1 9 and 8, limit 6 (also last week)",
    ]
    assert issue(store)[1]["title"] == "TEST Watch report 2027-01-11: 2 problems"


@pytest.mark.parametrize(
    "argv,why",
    [
        (["--no-eval"], "--no-eval needs --dry-run"),
        (["--demo", "--no-eval"], "--no-eval needs --dry-run"),
        (["--nonsense"], "unrecognized arguments: --nonsense"),
        (["--dry"], "unrecognized arguments: --dry"),
        (["a\nb"], "unrecognized arguments: a b"),
    ],
)
def test_a_wrong_argument_is_one_line_and_exit_1(argv, why):
    code, store, _ = call(argv, signals())
    assert (
        code.startswith(f"refused: {why}") and "\n" not in code
    )  # a text: exit code 1
    assert store.reports == {}


def test_refusals_come_before_the_eval(monkeypatch):
    def never(*a):
        raise AssertionError("the eval must not run")

    monkeypatch.setattr(watch, "run_set", never)
    store = MemoryWatchStore()
    store.missing = "agent_ops_plant"
    for argv in ([], ["--dry-run"], ["--demo"]):
        assert call(argv, signals(), store=store)[0] == (
            "refused: apply db/migrations/009_watch_reports.sql to this database (agent_ops_plant)"
        )
    monkeypatch.setattr(watch, "load_limits", lambda: load_limits(Path("no.yaml")))
    assert (
        call([], signals())[0] == "refused: no.yaml is not usable (FileNotFoundError)"
    )


def test_no_telegram_settings_no_report(monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "")
    with pytest.raises(SystemExit, match="refused: TELEGRAM_BOT_TOKEN"):
        watch.main([], stdin=io.StringIO(signals()), store=MemoryWatchStore())


def test_no_database_credentials(monkeypatch):
    for key in ("DATABASE_URL", "PGUSER", "PGPASSWORD"):
        monkeypatch.delenv(key, raising=False)
    with pytest.raises(SystemExit, match="no agent database credentials"):
        watch.main(["--dry-run"], stdin=io.StringIO(signals()))


# ---------------------------------------------------------------- with the real eval code


def test_a_model_that_always_answers_p4_gives_one_report_with_one_link(monkeypatch):
    """The seeded regression of the acceptance: the real frozen cases, guard, limits and texts."""
    monkeypatch.undo()
    monkeypatch.setenv("WATCH_ISSUE_REPO", "MattK984/agent-ops-lab")
    smith = LangSmith(monkeypatch, plant=["p4"], bank=["p4"])
    store = report(signals(), smith=smith)
    assert len(store.reports) == 1 and caption(store).count("<a href=") == 1
    form = issue(store)[1]
    print(form["title"], form["body"], sep="\n\n")
    assert form["title"] == "Watch report 2027-01-11: 4 problems"
    assert form["body"].split("\n")[2:-2] == [
        "- eval plant: missed P1 3 and 3, limit 0",
        "- eval plant: downgrades 6 and 6, limit 0",
        "- eval bank: missed P1 18 and 18, limit 6",
        "- eval bank: downgrades 21 and 21, limit 6",
    ]
    assert "SECRET-ANSWER" not in caption(store) + document(store)
