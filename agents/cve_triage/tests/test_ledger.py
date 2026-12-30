"""PROJ-28 and PROJ-29 offline: the check of the decision ledger on lists of records, also against signed ledger
checkpoints, and its answer. The attacks on a real database are in test_ledger_pg.py."""

import dataclasses
import io
import json

import pytest

from cve_triage import ledger
from cve_triage.ledger import NO_HASH, Record, Snapshot, check, record_hash

NOTE = "Kim PRIVATE"
PAIRS = ("fw-ot-01", "fw-ot-01", "hmi-01", "fw-ot-01")


def content(event_id, host, event="decision"):
    return json.dumps(
        {
            "id": event_id,
            "cve_id": "CVE-2027-0001",
            "host_id": host,
            "event": event,
            "actor": NOTE,
        }
    )


def seal(r, **changes):
    r = dataclasses.replace(r, **changes)
    return dataclasses.replace(r, hash=record_hash(r))


def chain(hosts=PAIRS):
    """Record #1 is event #11, #2 is #12, and so on."""
    out, before = [], NO_HASH
    for seq, host in enumerate(hosts, 1):
        at = f"2027-01-{seq:02}T08:00:00.000000Z"
        text = content(seq + 10, host)
        out.append(seal(Record(seq, seq + 10, text, at, before, "")))
        before = out[-1].hash
    return out


def snap(records, source=None, existing=None, off=()):
    source = {r.event_id: r.content for r in chain()} if source is None else source
    existing = set(source) if existing is None else existing
    return Snapshot(records, source, existing, list(off))


def edit(seq, reseal=False, **changes):
    records = chain()
    r = dataclasses.replace(records[seq - 1], **changes)
    records[seq - 1] = seal(r) if reseal else r
    return records


def test_the_hash_of_one_record():
    """The fixed value comes from `printf … | sha256sum`, not from this code or from SQL."""
    text = (
        '{"id": 7, "cve_id": "CVE-2027-0001", "host_id": "fw-ot-01", "note": "Tür\nzu"}'
    )
    r = Record(1, 7, text, "2027-01-12T08:00:00.000000Z", "0" * 64, "")
    assert record_hash(r) == (
        "f5d2528fcde12ff5dda5bf135973512c439493a914bddf61f7355d515a020f44"
    )


def test_intact():
    assert check(snap(chain())) == []
    out = ledger.report(snap(chain()))
    first = (
        "Ledger intact: 4 records for 2 findings, last record #4 of 2027-01-04, "
        f"hash {chain()[-1].hash[:12]}"
    )
    assert ledger.render(out) == (
        f"{first}\n"
        "This shows that nothing was changed since it was recorded, not that a decision was right. "
        "It does not know the signed checkpoints: ops/ledger-check.sh --verify compares the ledger "
        "with them."
    )
    assert out == {
        "status": "intact",
        "message": first,
        "problems": [],
        "records": 4,
        "findings": 2,
        "last_record": {
            "number": 4,
            "date": "2027-01-04",
            "hash": chain()[-1].hash[:12],
        },
        "limits": ledger.LIMITS,
    }


def test_one_record_is_written_in_the_singular():
    records = chain(PAIRS[:1])
    out = ledger.report(snap(records, {11: records[0].content}))
    assert out["message"].startswith("Ledger intact: 1 record for 1 finding, last")


def test_empty():
    out = ledger.report(snap([], {}))
    assert ledger.render(out) == "Ledger intact: no records yet"
    assert (out["records"], out["findings"], out["last_record"]) == (0, 0, None)


CHAIN = chain()
SOURCE = {r.event_id: r.content for r in CHAIN}


@pytest.mark.parametrize(
    ("snapshot", "problems"),
    [
        (
            snap([CHAIN[0], *CHAIN[2:]]),
            ["record #2 missing", "event #12 has no record"],
        ),
        (snap(CHAIN[1:]), ["record #1 missing", "event #11 has no record"]),
        (
            snap([CHAIN[0], CHAIN[3]]),
            [
                "records #2 to #3 missing",
                "event #12 has no record",
                "event #13 has no record",
            ],
        ),
        (snap(CHAIN[:3]), ["event #14 has no record"]),
        (
            snap(edit(3, reseal=True, recorded_at="2027-01-09T08:00:00.000000Z")),
            ["record #4 does not follow the record before it"],
        ),
        (
            snap(edit(1, reseal=True, prev_hash="1" * 64)),
            [
                "record #1 does not follow the record before it",
                "record #2 does not follow the record before it",
            ],
        ),
        (snap(edit(2, recorded_at="x")), ["record #2 was changed"]),
        (
            snap(edit(2, content="{}")),
            ["record #2 was changed", "event #12 is not what record #2 says"],
        ),
        (
            snap(CHAIN, {k: v for k, v in SOURCE.items() if k != 13}, {11, 12, 14}),
            ["event #13 of record #3 is gone"],
        ),
        (
            snap(CHAIN, {**SOURCE, 13: "{}"}),
            ["event #13 is not what record #3 says"],
        ),
        (snap(CHAIN, {**SOURCE, 15: "{}"}), ["event #15 has no record"]),
        (
            snap(CHAIN, off=[("finding_events", "finding_events_ledger")]),
            ["trigger finding_events_ledger on cve.finding_events missing or disabled"],
        ),
        # a number below 1 can't be written without switching off a check of the table first
        (
            snap([seal(CHAIN[0], seq=0, event_id=11), *CHAIN]),
            ["record #0 does not follow the record before it"]
            + ["record #1 does not follow the record before it"],
        ),
    ],
)
def test_every_message(snapshot, problems):
    assert check(snapshot) == problems
    out = ledger.report(snapshot)
    n = len(problems)
    total = f"Ledger broken: {n} problem{'s' if n > 1 else ''}"
    assert out == {"status": "broken", "message": total, "problems": problems}
    assert ledger.render(out).splitlines() == [*problems, total]


@pytest.mark.parametrize(
    ("event", "host", "found"),
    [
        ("retired", "hmi-01", False),  # its pair has no risk decision any more
        ("reopened", "hmi-01", False),
        ("retired", "fw-ot-01", True),  # its pair still has one: the event was moved
        ("decision", "hmi-01", True),  # turned into something that is no risk decision
    ],
)
def test_an_event_that_exists_outside_the_source(event, host, found):
    """G9: a state event of a pair without a decision is neither gone nor changed. Anything else is."""
    records = [
        *CHAIN,
        seal(
            CHAIN[3],
            seq=5,
            event_id=15,
            content=content(15, host, event),
            prev_hash=CHAIN[3].hash,
        ),
    ]
    source = {k: v for k, v in SOURCE.items() if k != 13}  # hmi-01 has no decision
    problems = check(snap(records, source, {11, 12, 14, 15}))
    lines = ["event #15 is not what record #5 says"] if found else []
    assert problems == ["event #13 of record #3 is gone", *lines]


def test_content_that_is_no_json_is_no_traceback():
    records = [*CHAIN, seal(CHAIN[3], seq=5, event_id=15, content="x")]
    records[4] = seal(records[4], prev_hash=CHAIN[3].hash)
    out = ledger.report(snap(records, SOURCE, {*SOURCE, 15}))
    assert out["problems"] == ["event #15 is not what record #5 says"]
    out = ledger.report(snap(records, {**SOURCE, 15: "x"}))
    assert (out["status"], out["findings"]) == ("intact", 3)


def test_no_credentials_is_one_line(monkeypatch, capsys):
    for name in ("DATABASE_URL", "PGUSER", "PGPASSWORD"):
        monkeypatch.delenv(name, raising=False)
    assert ledger.main(["verify"]) == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err.count("\n") == 1
    assert out.err.startswith("refusing to start: no agent database credentials.")
    assert ledger.main(["verify", "--json"]) == 2
    out = capsys.readouterr()
    assert out.err == "" and json.loads(out.out)["status"] == "not checked"


# ---------------------------------------------------------------- signed ledger checkpoints (PROJ-29)

GONE = "record #{} of a signed checkpoint is gone"
OTHER = "record #{} is not the one of its signed checkpoint"


def covered(*numbers):
    return {n: CHAIN[n - 1].hash for n in numbers}


@pytest.mark.parametrize(
    ("snapshot", "checkpoints", "problems"),
    [
        (snap(CHAIN), {}, []),
        (snap(CHAIN), covered(1, 3, 4), []),
        # the last record and its event are gone: without the ledger checkpoint nothing to see
        (snap(CHAIN[:3], {11: SOURCE[11], 12: SOURCE[12], 13: SOURCE[13]}), {}, []),
        (
            snap(CHAIN[:3], {11: SOURCE[11], 12: SOURCE[12], 13: SOURCE[13]}),
            covered(3, 4),
            [GONE.format(4)],
        ),
        (snap([], {}), covered(2, 1), [GONE.format(1), GONE.format(2)]),
        (
            snap(CHAIN),
            {**covered(1, 4), 2: "a" * 64, 3: "b" * 64},
            [OTHER.format(2), OTHER.format(3)],
        ),
        (
            snap(CHAIN[:3]),
            covered(4),
            ["event #14 has no record", GONE.format(4)],
        ),
    ],
)
def test_the_check_against_signed_checkpoints(snapshot, checkpoints, problems):
    assert check(snapshot, checkpoints) == problems


@pytest.fixture
def checkpoint(monkeypatch, capsys):
    """Runs the command on a snapshot: exit code, stdout, stderr. Without one, asking the database is an error."""

    def run(stdin, snapshot=None):
        def answer():
            assert snapshot is not None, "the database was asked"
            return snapshot

        monkeypatch.setattr(ledger, "snapshot", answer)
        monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
        code = ledger.main(["checkpoint"])
        out = capsys.readouterr()
        assert "PRIVATE" not in out.out + out.err
        return code, out.out, out.err

    return run


def lines(*numbers):
    return "".join(f"{n} {h}\n" for n, h in covered(*numbers).items())


@pytest.mark.parametrize(
    ("stdin", "new"),
    [("", 4), (lines(1), 3), (lines(3, 1), 1), (lines(3).strip(), 1)],
)
def test_an_intact_ledger_with_new_records_gives_the_line_to_sign(
    checkpoint, stdin, new
):
    assert checkpoint(stdin, snap(CHAIN)) == (
        0,
        f"4 {CHAIN[3].hash}\n",
        f"Ledger intact: 4 records, {new} without a checkpoint before this run\n",
    )


def test_nothing_new_gives_nothing_to_sign(checkpoint):
    message = "Ledger intact: 4 records, 0 without a checkpoint before this run\n"
    assert checkpoint(lines(1, 4), snap(CHAIN)) == (0, "", message)
    assert checkpoint("", snap([], {})) == (0, "", "Ledger intact: no records yet\n")


def test_one_record_with_a_checkpoint_is_written_in_the_singular(checkpoint):
    code, _, err = checkpoint("", snap(CHAIN[:1], {11: SOURCE[11]}))
    text = "Ledger intact: 1 record, 1 without a checkpoint before this run\n"
    assert (code, err) == (0, text)


def test_a_broken_ledger_gives_every_problem_and_nothing_to_sign(checkpoint):
    code, out, err = checkpoint(f"2 {'a' * 64}\n{lines(4)}", snap(CHAIN[:3]))
    assert (code, out) == (1, "")
    assert err.splitlines() == [
        "event #14 has no record",
        OTHER.format(2),
        GONE.format(4),
        "Ledger broken: 3 problems",
    ]
    code, out, err = checkpoint(lines(1), snap([], {}))
    assert (code, out) == (1, "")
    assert err == f"{GONE.format(1)}\nLedger broken: 1 problem\n"


H = "a" * 64


@pytest.mark.parametrize(
    ("stdin", "line"),
    [
        (f"01 {H}", 1),
        (f"0 {H}", 1),
        (f"-1 {H}", 1),
        (f"\u0661 {H}", 1),
        (f"{'9' * 5000} {H}", 1),
        (f"1  {H}", 1),
        (f" 1 {H}", 1),
        (f"1 {H} ", 1),
        (f"1 {H[1:]}", 1),
        (f"1 {H.upper()}", 1),
        ("PRIVATE", 1),
        (f"1 {H}\n\n2 {H}\n", 2),
        (f"1 {H}\n2 {H}\n1 {H}\n", 3),
        ("\n", 1),
    ],
)
def test_input_in_another_format_is_refused_before_the_database(
    checkpoint, stdin, line
):
    assert checkpoint(stdin) == (
        2,
        "",
        f"refusing: line {line} of the input is not a new NUMBER HASH\n",
    )


def test_input_that_is_no_text(monkeypatch, capsys):
    raw = io.TextIOWrapper(io.BytesIO(b"1 \xff\n"), encoding="utf-8")
    monkeypatch.setattr("sys.stdin", raw)
    assert ledger.main(["checkpoint"]) == 2
    assert capsys.readouterr() == ("", "refusing: the input is not text\n")


def test_checkpoint_without_credentials_is_one_line(monkeypatch, capsys):
    for name in ("DATABASE_URL", "PGUSER", "PGPASSWORD"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert ledger.main(["checkpoint"]) == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err.count("\n") == 1
    assert out.err.startswith("refusing to start: no agent database credentials.")
