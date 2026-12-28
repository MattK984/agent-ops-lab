"""The status command without a database: the attention rules on both sides of their limits, and the text."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest

from news_digest import status
from news_digest.message import BERLIN
from news_digest.status import Digest, Run, SourceState, Status, attention, render

TRACE = "00000000-0000-0000-0000-000000000001"


def berlin(year, month, day, hour=0, minute=0):
    return datetime(year, month, day, hour, minute, tzinfo=BERLIN).astimezone(UTC)


NOW = berlin(2027, 1, 5, 9)
COLLECTED = Run("collect", "ok", berlin(2027, 1, 5, 6, 45), None, 2, 1, 3)
WEEKLY = Run("weekly", "ok", berlin(2027, 1, 4, 7, 30), None, 2, 1, 0)
FAILED = Run(
    "collect", "failed", berlin(2027, 1, 4, 6, 45), "every source failed", 2, 0, 0
)
SENT = Digest(
    (2027, 1), berlin(2027, 1, 4, 7, 30), "sent", 1, 8, 15, Decimal("0.006200"), TRACE
)
LAST_OK = berlin(2027, 1, 2, 6, 45)
# Nothing needs attention
HEALTHY = Status(
    now=NOW,
    days=2,
    runs=[COLLECTED, WEEKLY],
    sources=[SourceState("bsi-press", COLLECTED.started)],
    digests=[SENT],
    newest={"collect": COLLECTED, "weekly": WEEKLY},
    last_collected=COLLECTED.started,
    has_digest_this_week=True,
)
# The facts of the example in the spec
SPEC = replace(
    HEALTHY,
    runs=[COLLECTED, WEEKLY, FAILED],
    sources=[
        SourceState("bsi-press", COLLECTED.started),
        SourceState("iiot-world", LAST_OK, True, "timeout"),
    ],
)
SPEC_TEXT = f"""\
News digest status, 2027-01-05 09:00 Europe/Berlin

Runs, last 2 days
  2027-01-05 06:45  collect  ok      1 of 2 sources, 3 new items
  2027-01-04 07:30  weekly   ok      1 of 2 sources, 0 new items
  2027-01-04 06:45  collect  failed  0 of 2 sources, 0 new items: every source failed

Sources
  bsi-press   last ok 2027-01-05 06:45
  iiot-world  last ok 2027-01-02 06:45, last 3 fetches failed (timeout)

Digests, last 4
  2027-W01  2027-01-04 07:30  sent  8 in message, 15 in file  $0.0062  trace {TRACE}

Attention:
  source iiot-world failed three times in a row"""


def lines(s, title):
    """The lines of one section."""
    return render(s).split(f"{title}\n")[1].split("\n\n")[0].split("\n")


def test_example_of_the_spec():
    assert render(SPEC) == SPEC_TEXT


def test_nothing_needs_attention():
    assert attention(HEALTHY) == []
    assert render(HEALTHY).endswith("\n\nAttention: nothing")


def test_empty_database():
    empty = Status(NOW, 7, sources=[SourceState("bsi-press", None)])
    assert render(empty) == (
        """\
News digest status, 2027-01-05 09:00 Europe/Berlin

Runs, last 7 days
  none

Sources
  bsi-press  never read

Digests, last 4
  none

Attention:
  no successful collection in the last 26 hours
  no digest for this week (2027-W01)"""
    )


SECOND = timedelta(seconds=1)


@pytest.mark.parametrize(
    ("age", "expected"),
    [
        (timedelta(hours=26), []),
        (
            timedelta(hours=26) + SECOND,
            ["no successful collection in the last 26 hours"],
        ),
    ],
)
def test_last_collection(age, expected):
    assert attention(replace(HEALTHY, last_collected=NOW - age)) == expected


def test_26_real_hours_when_the_clocks_change():
    now = datetime(2027, 3, 28, 9, tzinfo=BERLIN)  # 02:00 became 03:00 that night
    s = replace(HEALTHY, now=now, last_collected=berlin(2027, 3, 27, 6))
    assert attention(s) == []
    s = replace(s, last_collected=berlin(2027, 3, 27, 5, 59))
    assert attention(s) == ["no successful collection in the last 26 hours"]


@pytest.mark.parametrize("job", ["collect", "weekly"])
def test_newest_run_failed(job):
    run = Run(job, "failed", berlin(2027, 1, 5, 6, 45))
    s = replace(HEALTHY, newest={**HEALTHY.newest, job: run})
    assert attention(s) == [f"{job} run of 2027-01-05 06:45 failed"]


def test_older_failed_run_is_no_point():
    assert attention(replace(HEALTHY, runs=[COLLECTED, FAILED])) == []


@pytest.mark.parametrize("job", ["collect", "weekly"])
@pytest.mark.parametrize(
    ("age", "stuck"),
    [(timedelta(minutes=60), False), (timedelta(minutes=60) + SECOND, True)],
)
def test_run_never_finished(job, age, stuck):
    run = Run(job, "running", NOW - age)
    start = "07:59" if stuck else "08:00"
    assert attention(replace(HEALTHY, newest={**HEALTHY.newest, job: run})) == (
        [f"{job} run of 2027-01-05 {start} never finished"] if stuck else []
    )


@pytest.mark.parametrize(
    ("notification", "attempts", "text"),
    [
        ("sent", 2, "sent"),
        ("pending", 1, "pending (1 attempts)"),
        ("failed", 2, "not delivered (2 attempts)"),
        (None, 0, "no message stored"),
    ],
)
def test_delivery(notification, attempts, text):
    s = replace(
        HEALTHY, digests=[replace(SENT, notification=notification, attempts=attempts)]
    )
    assert lines(s, "Digests, last 4") == [
        f"  2027-W01  2027-01-04 07:30  {text}  8 in message, 15 in file  $0.0062  trace {TRACE}"
    ]
    assert attention(s) == (
        [] if text == "sent" else ["digest 2027-W01 is not delivered"]
    )


@pytest.mark.parametrize(
    ("now", "expected"),
    [
        (berlin(2027, 1, 4, 7, 59), []),
        (berlin(2027, 1, 4, 8), ["no digest for this week (2027-W01)"]),
        (berlin(2027, 1, 10, 23, 59), ["no digest for this week (2027-W01)"]),
        (berlin(2027, 1, 11, 0), []),  # the next week, its digest is not due yet
        (berlin(2027, 1, 1), ["no digest for this week (2026-W53)"]),
        (berlin(2026, 12, 28, 7, 59), []),
        (berlin(2026, 12, 28, 8), ["no digest for this week (2026-W53)"]),
    ],
)
def test_digest_of_this_week(now, expected):
    s = replace(HEALTHY, now=now, last_collected=now)
    assert attention(replace(s, has_digest_this_week=False)) == expected
    assert attention(s) == []


def test_order_of_all_points():
    old = NOW - timedelta(days=3)
    s = Status(
        now=NOW,
        days=7,
        sources=[SourceState(i, None, True, "timeout") for i in ("z", "a")],
        digests=[
            replace(SENT, week=(2026, 53), notification="pending"),
            replace(SENT, week=(2026, 52), notification="failed"),
        ],
        newest={"weekly": Run("weekly", "running", old), "collect": FAILED},
    )
    assert attention(s) == [
        "no successful collection in the last 26 hours",
        "collect run of 2027-01-04 06:45 failed",
        "weekly run of 2027-01-02 09:00 never finished",
        "source z failed three times in a row",
        "source a failed three times in a row",
        "digest 2026-W53 is not delivered",
        "digest 2026-W52 is not delivered",
        "no digest for this week (2027-W01)",
    ]


def test_columns_and_missing_values():
    s = replace(
        HEALTHY,
        runs=[Run("weekly", "running", WEEKLY.started), replace(FAILED, sources=0)],
        sources=[SourceState("a", None, True, "http"), SourceState("long-id", None)],
        digests=[
            replace(SENT, notification="pending", cost_usd=None, trace_id=None),
            replace(SENT, week=(2026, 53), in_message=10),
        ],
    )
    assert lines(s, "Runs, last 2 days") == [
        "  2027-01-04 07:30  weekly   running  no fetches",
        "  2027-01-04 06:45  collect  failed   no fetches: every source failed",
    ]
    assert lines(s, "Sources") == [
        "  a        never read, last 3 fetches failed (http)",
        "  long-id  never read",
    ]
    assert lines(s, "Digests, last 4") == [
        "  2027-W01  2027-01-04 07:30  pending (1 attempts)  8 in message, 15 in file   no price set  no trace",
        f"  2026-W53  2027-01-04 07:30  sent                  10 in message, 15 in file  $0.0062       trace {TRACE}",
    ]
    assert not any(line != line.rstrip() for line in render(s).split("\n"))


def test_stored_error_is_one_short_line():
    error = "Broken:\r\n\x1b[31m\u2028\u202e" + "x" * 500
    s = replace(HEALTHY, runs=[replace(FAILED, error=error)])
    (line,) = lines(s, "Runs, last 2 days")
    shown = line.split("new items: ")[1]
    assert shown == "Broken:   [31m  " + "x" * 184
    assert len(shown) == 200


@pytest.mark.parametrize("days", ["0", "32", "-1", "1.5", "x", "", " 7", "1_0", "٣"])
def test_bad_days_are_refused(days, capsys):
    with pytest.raises(SystemExit) as stop:
        status.main([f"--days={days}"])
    assert stop.value.code == 2
    assert "must be a whole number from 1 to 31" in capsys.readouterr().err


def test_days_limits():
    assert [status.whole_days(d) for d in ("1", "31")] == [1, 31]


def test_no_credentials(monkeypatch, capsys):
    for name in ("DATABASE_URL", "PGUSER", "PGPASSWORD"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(SystemExit, match="refusing to start: no database credentials"):
        status.main([])
    assert capsys.readouterr().out == ""
