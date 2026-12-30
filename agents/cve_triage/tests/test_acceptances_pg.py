"""PROJ-26 in Postgres: which risk acceptances the weekly digest lists.

Read as cve_agent, decisions written as cve_risk_owner. Skipped unless TEST_DATABASE_URL points at a
throwaway database with all migrations applied (CI does). Every test runs in a rolled-back transaction, so
all rows written with the default time share one created_at; the analyses are dated earlier by hand.
"""

import json
from datetime import UTC, datetime, timedelta

import fixtures as fx
import pytest
from test_decisions_pg import (
    DSN,
    OWNER,
    RISK_OWNER,
    TOMCAT,
    as_agent,
    insert,
    login,
    pgstore,  # noqa: F401  (fixture)
)
from test_reconcile import drop_host, inventory, set_fact
from test_trust_pg import approval

from cve_triage import decide, explain, weekly
from cve_triage.matcher import Inventory
from cve_triage.normalize import normalize

pytestmark = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
CVE, HOST = TOMCAT
CPE = "cpe:2.3:a:apache:tomcat:9.0.80:*:*:*:*:*:*:*"
NAME, RISK, NOTE = "Erika Example", "Behind the WAF, says Erika", "Ask the plant again"
OPTION = "Patch in the next window"


class World:
    """One open pair, assessed two days ago. The digest's week ends one hour from now."""

    def __init__(self, store):
        self.store, self.conn = store, store.conn
        self.now = self.conn.execute("SELECT now()").fetchone()[0]
        self.end = self.now + timedelta(hours=1)
        self.today = self.end.astimezone(UTC).date()
        self.inv = Inventory.load(fx.INVENTORY)
        self.run_id = store.start_run(self.now, self.now)
        self.save_cve()
        self.analysis("P2", self.now - timedelta(days=2))

    def save_cve(self, **over):
        raw = {**fx.TOMCAT, **over}
        self.store.save_cves([(normalize(raw), raw)])

    def analysis(self, prio, at, deferred=False):
        """Dated by hand, so written as the owner."""
        evidence = {
            "route": "cap" if deferred else "llm",
            "cpes": [CPE],
            "fingerprint": {"deferred": deferred},
        }
        with login(self.conn, OWNER):
            return self.conn.execute(
                """INSERT INTO cve.analyses (run_id, cve_id, host_id, rule_priority, final_priority,
                       rationale, guard_result, evidence, created_at)
                   VALUES (%s, %s, %s, 'P2', %s, 'x', 'passed', %s, %s) RETURNING id""",
                (
                    self.run_id,
                    *TOMCAT,
                    prio,
                    json.dumps(evidence),
                    at,
                ),
            ).fetchone()[0]

    def decide(self, *argv):
        with login(self.conn, RISK_OWNER):
            pair = ["--cve", CVE, "--host", HOST, "--by", NAME]
            argv = [argv[0], *pair, *argv[1:], "--synthetic"]
            assert decide.main(argv, store=self.store, inventory=self.inv) == 0

    def accept(self, days=90):
        until = (self.today + timedelta(days=days)).isoformat()
        self.decide(
            *("accept", "--until", until, "--risk", RISK, "--option", OPTION),
            *("--control", "1", "--note", NOTE),
        )

    def event(self, name, reason):
        """In a run of its own: a retirement counts only after the run of the latest analysis."""
        return insert(
            self.conn,
            run_id=self.store.start_run(self.now, self.now),
            cve_id=CVE,
            host_id=HOST,
            event=name,
            reason=reason,
        )

    def digest(self, end=None):
        d = weekly.load(self.conn, end or self.end)
        d["acceptances"] = weekly.acceptances(self.conn, d, self.inv)
        return d

    def cases(self, end=None):
        """What is listed for the pair: (state, days, changes)."""
        found = self.digest(end)["acceptances"]
        return [
            (c["state"], c["days"], c["changes"])
            for c in found
            if (c["cve_id"], c["host_id"]) == TOMCAT
        ]


@pytest.fixture
def world(pgstore):  # noqa: F811
    as_agent(pgstore.conn)
    return World(pgstore)


# ---------------------------------------------------------------- listed


def nothing(w, tmp_path):
    pass


def kev_added(w, tmp_path):
    w.save_cve(cisaExploitAdd="2026-12-20")


def cvss_raised(w, tmp_path):
    raw = fx.cve(CVE, score=9.9)
    w.save_cve(metrics=raw["metrics"])


def host_facts(w, tmp_path):
    w.inv = inventory(tmp_path, set_fact(HOST, zone="internet"))


def host_gone(w, tmp_path):
    w.inv = inventory(tmp_path, drop_host(HOST))


def control_removed(w, tmp_path):
    w.inv = inventory(tmp_path, set_fact(HOST, compensating_controls=[]))


def priority_raised(w, tmp_path):
    w.analysis("P1", w.now + timedelta(minutes=5))


def reopened(w, tmp_path):
    w.event("retired", "not_affected")
    w.event("reopened", "affected_again")


def deferred(w, tmp_path):
    w.analysis("P2", w.now + timedelta(minutes=5), deferred=True)


GONE = ["host facts changed", "compensating control removed", "software changed"]
LISTED = [
    (kev_added, 90, "invalidated", ["KEV added"]),
    (cvss_raised, 90, "invalidated", ["CVSS raised"]),
    (host_facts, 90, "invalidated", ["host facts changed"]),
    (host_gone, 90, "invalidated", GONE),
    (control_removed, 90, "invalidated", GONE[:2]),
    (priority_raised, 90, "invalidated", ["priority raised"]),
    (reopened, 90, "invalidated", ["reopened after the decision"]),
    (nothing, -1, "expired", []),
    (kev_added, -3, "expired", ["KEV added"]),
    (nothing, 0, "ends_soon", []),
    (nothing, 14, "ends_soon", []),
    (deferred, 14, "ends_soon", []),
]


@pytest.mark.parametrize(
    ("change", "days", "state", "changes"),
    LISTED,
    ids=[f"{c.__name__}-{d}" for c, d, *_ in LISTED],
)
def test_listed_and_the_explain_tool_agrees(
    world, tmp_path, capsys, change, days, state, changes
):
    world.accept(days)
    change(world, tmp_path)
    assert world.cases() == [(state, days, changes)]

    capsys.readouterr()
    argv = [CVE, HOST, "--json", "--today", world.today.isoformat()]
    assert explain.main(argv, store=world.store, inventory=world.inv) == 0
    r = json.loads(capsys.readouterr().out)
    assert r["acceptance_status"] == ("valid" if state == "ends_soon" else state)
    failed = [c["name"] for c in r["validity_checks"] if not c["passed"]]
    assert [explain.CHECKS[n][1] for n in failed if n != "expiry"] == changes


@pytest.mark.parametrize(
    ("lost", "recorded_by", "changes"),
    [
        ("final_priority", RISK_OWNER, ["accepted priority not recorded"]),
        ("final_priority", None, ["accepted priority not recorded"]),
        ("software", RISK_OWNER, ["accepted software not recorded"]),
        ("software", None, []),
    ],
)
def test_a_fact_that_was_never_stored(world, capsys, lost, recorded_by, changes):
    """Written by the owner: neither login can set recorded_by."""
    world.accept(90)
    with login(world.conn, OWNER):
        event = world.conn.execute(
            """INSERT INTO cve.finding_events (cve_id, host_id, event, reason, actor, rationale,
                                               valid_until, recorded_by)
               SELECT cve_id, host_id, event, reason, actor,
                      jsonb_set(rationale, ARRAY['basis', %s], 'null'), valid_until, %s
                 FROM cve.finding_events WHERE cve_id = %s AND host_id = %s
               RETURNING id""",
            (lost, recorded_by, *TOMCAT),
        ).fetchone()[0]
    assert world.cases() == ([("invalidated", 90, changes)] if changes else [])
    capsys.readouterr()
    assert (
        explain.main([*TOMCAT, "--json"], store=world.store, inventory=world.inv) == 0
    )
    r = json.loads(capsys.readouterr().out)
    failed = [c for c in r["validity_checks"] if not c["passed"]]
    assert [c["value"] for c in failed] == changes
    assert {c["source"] for c in failed} <= {f"cve.finding_events#{event}"}
    if changes:
        assert r["answer"]["text"] == (
            f"Open: acceptance no longer valid ({changes[0]})"
        )
        assert f"| {changes[0]} (synthetic demo decision) |" in weekly.render(
            world.digest()
        )


def test_deferred_pair_shows_its_priority_of_today(world):
    world.accept(5)
    world.analysis("P1", world.now + timedelta(minutes=5), deferred=True)
    d = world.digest()
    (r,) = [r for r in d["open"] if (r["cve_id"], r["host_id"]) == TOMCAT]
    assert r["deferred"] is True
    assert "| P1 | no longer valid |" in weekly.render(d)


# ---------------------------------------------------------------- not listed


def test_valid_with_more_than_14_days_is_not_listed(world):
    world.accept(15)
    assert world.cases() == []


def test_revoked_is_not_listed(world):
    world.accept(-1)
    assert world.cases() == [("expired", -1, [])]
    world.decide("revoke", "--note", "Patched")
    assert world.cases() == []


def test_renewed_after_it_ended_is_not_listed(world):
    world.accept(-1)
    assert world.cases() == [("expired", -1, [])]
    world.accept(60)
    assert world.cases() == []


def test_retired_pair_is_not_listed(world):
    world.accept(-1)
    assert world.cases() == [("expired", -1, [])]
    world.event("retired", "not_affected")
    assert world.cases() == []


def test_approval_does_not_hide_an_acceptance_and_is_none(world):
    aid = world.analysis("P2", world.now - timedelta(days=1))
    approval(world.conn, aid)
    assert world.cases() == []
    world.accept(-1)
    approval(world.conn, aid)
    assert world.cases() == [("expired", -1, [])]


# ---------------------------------------------------------------- as of the end of the week


def test_a_decision_after_the_end_of_the_week_does_not_count(world):
    world.accept(0)
    before = world.now - timedelta(hours=1)
    d = world.digest(before)
    assert TOMCAT in {(r["cve_id"], r["host_id"]) for r in d["open"]}
    assert d["acceptances"] == []
    assert world.digest(world.now)["acceptances"] == []  # the end itself is outside
    assert len(world.cases()) == 1


def test_a_later_decision_does_not_hide_the_one_that_counted(world):
    """Two decisions need two times, so the first is dated by the owner."""
    world.accept(-1)
    with login(world.conn, OWNER):
        world.conn.execute(
            """INSERT INTO cve.finding_events (cve_id, host_id, event, reason, actor, rationale,
                                               valid_until, created_at)
               SELECT cve_id, host_id, event, 'acceptance_revoked', actor, rationale, NULL, %s
                 FROM cve.finding_events WHERE cve_id = %s AND host_id = %s""",
            (world.end + timedelta(hours=1), *TOMCAT),
        )
    assert world.cases() == [("expired", -1, [])]
    assert world.cases(world.end + timedelta(hours=2)) == []


def test_analyses_and_events_after_the_end_of_the_week_do_not_count(world):
    world.accept(5)
    world.analysis("P1", world.end + timedelta(minutes=5))
    with login(world.conn, OWNER):
        for name, reason in (
            ("retired", "not_affected"),
            ("reopened", "affected_again"),
        ):
            insert(
                world.conn,
                run_id=world.run_id,
                cve_id=CVE,
                host_id=HOST,
                event=name,
                reason=reason,
                created_at=world.end + timedelta(minutes=5),
            )
    assert world.cases() == [("ends_soon", 5, [])]
    later = world.cases(world.end + timedelta(hours=1))
    assert [c[2] for c in later] == [["priority raised", "reopened after the decision"]]


def test_today_is_the_utc_date_of_the_end_of_the_week(world):
    world.accept(20)
    until = world.today + timedelta(days=20)
    midnight = datetime(until.year, until.month, until.day, tzinfo=UTC)
    last = midnight + timedelta(hours=23, minutes=59)
    assert world.cases(last) == [("ends_soon", 0, [])]
    assert world.cases(midnight + timedelta(days=1)) == [("expired", -1, [])]


# ---------------------------------------------------------------- what is stored and sent


def test_digest_keeps_names_and_free_text_out_and_writes_no_event(world):
    world.accept(3)
    count = "SELECT count(*) FROM cve.finding_events"
    before = world.conn.execute(count).fetchone()
    d = world.digest()
    md, cap = weekly.render(d, world.inv), weekly.caption(d, world.inv)
    assert "## Risk acceptances to decide again · 1\n" in md
    assert "Risk acceptances: 1 ends soon" in cap
    control = "WAF in blocking mode in front of the application"
    for text in ("Erika", RISK, NOTE, OPTION, control):
        assert text not in md and text not in cap
    wid = weekly.save(world.conn, d, md)
    stored = world.conn.execute(
        "SELECT markdown, stats->'acceptances' FROM cve.weekly_digests WHERE id = %s",
        (wid,),
    ).fetchone()
    assert stored == (md, {"invalidated": 0, "expired": 0, "ends_soon": 1})
    assert world.conn.execute(count).fetchone() == before


def test_week_without_a_case_is_the_digest_of_before(world):
    old = weekly.load(world.conn, world.end)
    world.accept(90)
    new = world.digest()
    assert new.pop("acceptances") == []
    assert new == old
    new["acceptances"] = []
    for f in (weekly.render, weekly.caption, weekly.stats):
        assert f(new) == f(old)
