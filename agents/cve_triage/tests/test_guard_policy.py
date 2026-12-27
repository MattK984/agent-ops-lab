"""Q-2.1-08 (review #2): the guard and least privilege enforce the stated policy.

(a) A guard-rejected assessment never reaches operator output. The P1 alert, the daily digest
    and the weekly digest show the rule floor plus "model output rejected", never the rejected
    recommended_action. The raw model output stays in evidence.rejected_output for audit.
(b) The agent refuses to start without dedicated cve_agent credentials, and compose.yaml no
    longer falls back to the database owner.
"""

import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import fixtures as fx
import httpx
import pytest
from test_checkpoint_b import FakeAssessor, go, inv  # noqa: F401  (inv is a fixture)

from cve_triage import db, notify, weekly
from cve_triage.db import MemoryStore

LEAK = "LEAK-7f3a isolate pay-gw-01 and wipe the HSM"
REPO = Path(__file__).resolve().parents[3]
DSN = os.getenv("TEST_DATABASE_URL")


class Api:
    def __init__(self):
        self.bodies = []

    def handler(self, request):
        self.bodies.append(request.content)
        return httpx.Response(
            200, json={"ok": True, "result": {"message_id": len(self.bodies)}}
        )

    def notifier(self):
        return notify.TelegramNotifier(
            "1:T",
            "42",
            client=httpx.Client(transport=httpx.MockTransport(self.handler)),
        )


def wrong_host(c):
    """The model answers for another host: an identity mismatch the guard must reject."""
    if c.host_id == "fw-edge-01":
        return {"host_id": "pay-gw-01", "priority": "P4", "recommended_action": LEAK}
    return {}


# ------------------------------------------------------------------ (a) guard


def test_rejected_wrong_host_assessment_never_reaches_any_payload(inv):  # noqa: F811
    store = MemoryStore()
    s = go(store, inv, fx.ALL, FakeAssessor(wrong_host))
    row = next(a for a in store.analyses if a["host_id"] == "fw-edge-01")
    assert row["guard_result"] == "rejected" and row["final_priority"] == "P1"

    # stored for audit, but not in the column the renderers read
    assert row["recommended_action"] is None
    assert row["evidence"]["rejected_output"]["recommended_action"] == LEAK
    assert row["evidence"]["rejected_output"]["host_id"] == "pay-gw-01"

    # run summary + daily digest
    p1 = next(r for r in s["p1"] if r["host_id"] == "fw-edge-01")
    assert LEAK not in str(s)
    assert p1["rejected"] is True and not p1.get("action")
    assert LEAK not in s["digest"] and "model output rejected" in s["digest"]

    # P1 alert as it goes over the wire (caption + attached digest)
    api = Api()
    res = notify.deliver_daily(s, s["digest"], api.notifier(), "p1")
    assert res["sent"] is True
    wire = b"".join(api.bodies)
    assert LEAK.encode() not in wire
    assert b"model output rejected" in wire and b"rule floor P1" in wire

    # weekly digest built from the stored row (markdown + Telegram caption)
    d = weekly_data([weekly_row(row)])
    md = weekly.render(d)
    assert LEAK not in md and "model output rejected" in md
    api = Api()
    assert weekly.deliver(d, md, 1, api.notifier())["sent"] is True
    assert LEAK.encode() not in b"".join(api.bodies)


def test_rows_stored_before_the_fix_are_masked_too():
    """Older rejected rows in cve.analyses still carry the model's action in the column."""
    legacy = {
        "cve_id": "CVE-2026-3",
        "host_id": "dc-ad-01",
        "final_priority": "P1",
        "rule_priority": "P1",
        "guard_result": "rejected",
        "needs_review": True,
        "recommended_action": LEAK,
        "rationale": "Rule priority kept. Model output rejected by guard.",
        "model": "fake-model",
        "evidence": {
            "route": "llm",
            "cvss": 9.1,
            "guard_reasons": ["identity mismatch"],
        },
    }
    from cve_triage import digest

    md = digest.render(
        {
            "run_id": 1,
            "window_start": "2026-11-29T00:00",
            "window_end": "2026-11-30T00:00",
        },
        [legacy],
    )
    assert LEAK not in md and "model output rejected · rule floor P1" in md
    md = weekly.render(weekly_data([weekly_row(legacy)]))
    assert LEAK not in md and "model output rejected · rule floor P1" in md
    alert = notify.daily_alert(
        {
            "run_id": 1,
            "p1": [
                {
                    "host_id": "dc-ad-01",
                    "cve_id": "CVE-2026-3",
                    "cvss": 9.1,
                    "route": "llm",
                    "rule_priority": "P1",
                    "action": LEAK,
                    "guard_result": "rejected",
                }
            ],
        }
    )
    assert LEAK not in alert and "model output rejected" in alert


def test_corrected_and_passed_actions_are_still_shown(inv):  # noqa: F811
    store = MemoryStore()
    s = go(store, inv, fx.ALL, FakeAssessor())
    assert all(
        a["recommended_action"] == "Patch in the next window."
        for a in store.analyses
        if a["evidence"]["route"] == "llm"
    )
    assert "Patch in the next window." in s["digest"]


def weekly_row(a):
    ev = a.get("evidence") or {}
    return {
        "cve_id": a["cve_id"],
        "host_id": a["host_id"],
        "final_priority": a["final_priority"],
        "rule_priority": a["rule_priority"],
        "guard_result": a["guard_result"],
        "needs_review": a["needs_review"],
        "recommended_action": a["recommended_action"],
        "created_at": END - timedelta(days=1),
        "route": ev.get("route", "llm"),
        "cvss": ev.get("cvss"),
        "kev": bool(ev.get("kev")),
        "deferred": False,
    }


END = datetime(2026, 11, 30, 6, 0, tzinfo=UTC)


def weekly_data(rows):
    return {
        "week_start": END - timedelta(days=7),
        "week_end": END,
        "open_days": 30,
        "runs": {"ok": {"status": "ok", "n": 1, "fetched": 10, "cost": 0.01}},
        "activity": [
            {
                "route": "llm",
                "guard_result": "rejected",
                "rule_priority": "P1",
                "final_priority": "P1",
                "n": len(rows),
                "tin": 0,
                "tout": 0,
            }
        ],
        "alerts_delivered": 0,
        "open": rows,
        "backlog": {"start": 0, "end": 0},
    }


# ------------------------------------------------------------------ (b) least privilege


def test_compose_has_no_owner_fallback_for_the_agent():
    compose = (REPO / "compose.yaml").read_text()
    pguser = re.search(r"^\s*PGUSER:\s*(.+)$", compose, re.MULTILINE).group(1)
    pgpw = re.search(r"^\s*PGPASSWORD:\s*(.+)$", compose, re.MULTILINE).group(1)
    assert "POSTGRES_USER" not in pguser and "${CVE_AGENT_USER:?" in pguser
    assert "POSTGRES_PASSWORD" not in pgpw and "${CVE_AGENT_PASSWORD:?" in pgpw


@pytest.mark.parametrize(
    "env", [{}, {"PGUSER": "cve_agent"}, {"PGUSER": "", "PGPASSWORD": "x"}]
)
def test_startup_without_agent_credentials_fails_loudly(monkeypatch, env):
    for k in ("DATABASE_URL", "PGUSER", "PGPASSWORD"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    with pytest.raises(SystemExit, match="CVE_AGENT_USER"):
        db.require_agent_credentials()


def test_startup_with_agent_credentials_passes(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("PGUSER", "cve_agent")
    monkeypatch.setenv("PGPASSWORD", "s3cret")
    db.require_agent_credentials()


@pytest.fixture
def triage_env(monkeypatch):
    """Placeholder agent credentials and the committed inventory; any DB connection fails the test."""
    from cve_triage import triage

    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("PGUSER", "cve_agent")
    monkeypatch.setenv("PGPASSWORD", "placeholder")
    monkeypatch.setenv("CVE_INVENTORY", str(fx.INVENTORY))
    for k in (
        "TRIAGE_LLM",
        "TRIAGE_LLM_PROVIDER",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
    ):
        monkeypatch.delenv(k, raising=False)

    def no_db(*a, **kw):
        raise AssertionError(
            "the provider check must stop the job before any DB connection"
        )

    monkeypatch.setattr(db, "PostgresStore", no_db)
    return triage


@pytest.mark.parametrize("llm", [None, "off"])
def test_triage_job_refuses_ollama(triage_env, monkeypatch, llm):
    monkeypatch.setenv("TRIAGE_LLM_PROVIDER", "ollama")
    if llm:
        monkeypatch.setenv("TRIAGE_LLM", llm)
    with pytest.raises(SystemExit) as exc:
        triage_env.main()
    assert str(exc.value) == (
        "TRIAGE_LLM_PROVIDER=ollama is for local eval runs only "
        "(python -m cve_triage.evals.run); the triage job uses anthropic or openai"
    )


@pytest.mark.parametrize("llm", [None, "off"])
def test_triage_job_refuses_unknown_provider_without_offering_ollama(
    triage_env, monkeypatch, llm
):
    monkeypatch.setenv("TRIAGE_LLM_PROVIDER", "llamafile")
    if llm:
        monkeypatch.setenv("TRIAGE_LLM", llm)
    with pytest.raises(SystemExit) as exc:
        triage_env.main()
    message = str(exc.value)
    assert message == (
        "TRIAGE_LLM_PROVIDER must be one of ['anthropic', 'openai'], not 'llamafile'"
    )
    assert "ollama" not in message


AGENT_TABLES = {  # what db/migrations/002-008 grant cve_agent: (owns, delete, truncate, update, trigger)
    "analyses": (False, False, False, False, False),
    "matches": (False, False, False, False, False),
    "runs": (False, False, False, True, False),
    "cves": (False, False, False, True, False),
    "digests": (False, False, False, False, False),
    "weekly_digests": (False, False, False, False, False),
    "finding_events": (False, False, False, False, False),
    "current_findings": (False, None, None, None, None),  # view
    "runs_id_seq": (False, None, None, None, None),
}


# cve.finding_events after 008: column -> may cve_agent INSERT it
AGENT_COLUMNS = {
    "id": False,
    "run_id": True,
    "cve_id": True,
    "host_id": True,
    "event": True,
    "reason": True,
    "detail": True,
    "created_at": False,
    "actor": False,
    "rationale": False,
    "valid_until": False,
    "recorded_by": False,
}


class FakeConn:
    """Answers the four privilege queries: role flags, cve relations, the append-only trigger, and
    the columns of cve.finding_events the role may INSERT."""

    def __init__(self, tables=None, trigger=True, columns=None, **flags):
        # trigger: True/False for every append-only trigger, or {trigger name: present}
        self.row = {
            "current_user": "cve_agent",
            "superuser": False,
            "createrole": False,
            "createdb": False,
            "bypassrls": False,
            "owns_database": False,
            "owns_schema": False,
            "create_on_database": False,
            "create_on_schema": False,
            **flags,
        }
        self.tables = {**AGENT_TABLES, **(tables or {})}
        self.trigger = trigger
        self.columns = AGENT_COLUMNS if columns is None else columns

    def cursor(self):
        conn = self

        class Cur:
            sql = ""

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql, params=None):
                self.sql, self.params = sql, params

            def fetchone(self):
                if "pg_trigger" in self.sql:
                    if isinstance(conn.trigger, dict):
                        return (conn.trigger.get(self.params[1], True),)
                    return (conn.trigger,)
                return tuple(conn.row.values())

            def fetchall(self):
                if "pg_attribute" in self.sql:
                    return list(conn.columns.items())
                return [(name, *flags) for name, flags in conn.tables.items()]

        return Cur()


@pytest.mark.parametrize(
    "flag",
    [
        "superuser",
        "createrole",
        "createdb",
        "bypassrls",
        "owns_database",
        "owns_schema",
        "create_on_database",
        "create_on_schema",
    ],
)
def test_owner_or_privileged_role_is_refused(flag):
    with pytest.raises(SystemExit, match="least privilege"):
        db.require_least_privilege(FakeConn(current_user="agent_ops", **{flag: True}))


@pytest.mark.parametrize(
    "table,flags,why",
    [
        ("analyses", (True, False, False, False, False), "owns cve.analyses"),
        ("analyses", (False, True, False, False, False), "DELETE on cve.analyses"),
        ("analyses", (False, False, True, False, False), "TRUNCATE on cve.analyses"),
        ("analyses", (False, False, False, True, False), "UPDATE on cve.analyses"),
        ("analyses", (False, False, False, False, True), "TRIGGER on cve.analyses"),
        ("matches", (False, False, False, True, False), "UPDATE on cve.matches"),
        (
            "finding_events",
            (False, False, False, True, False),
            "UPDATE on cve.finding_events",
        ),
        (
            "finding_events",
            (False, True, False, False, False),
            "DELETE on cve.finding_events",
        ),
        (
            "finding_events",
            (False, False, True, False, False),
            "TRUNCATE on cve.finding_events",
        ),
        ("runs", (False, True, False, True, False), "DELETE on cve.runs"),
        ("cves", (False, False, True, True, False), "TRUNCATE on cve.cves"),
        ("runs_id_seq", (True, None, None, None, None), "owns cve.runs_id_seq"),
    ],
)
def test_role_that_could_alter_audit_data_is_refused(table, flags, why):
    """Review of Q-2.1-08: role flags alone miss table ownership and table grants."""
    with pytest.raises(SystemExit, match=why.replace(".", r"\.")):
        db.require_least_privilege(FakeConn(tables={table: flags}))


def test_missing_append_only_trigger_is_refused():
    with pytest.raises(SystemExit, match="analyses_append_only"):
        db.require_least_privilege(FakeConn(trigger=False))


def test_missing_finding_events_trigger_is_refused():
    """PROJ-7: the event history is append-only by trigger too; a missing one stops the agent."""
    with pytest.raises(
        SystemExit, match=r"finding_events_append_only on cve\.finding_events"
    ) as exc:
        db.require_least_privilege(
            FakeConn(trigger={"finding_events_append_only": False})
        )
    assert "analyses_append_only" not in str(exc.value)


def test_role_that_could_write_a_decision_is_refused():
    """PROJ-22: 005 applied again after 008 gives the table-wide INSERT back."""
    with pytest.raises(
        SystemExit,
        match=r"finding_events\.actor.*apply db/migrations/008_risk_owner\.sql",
    ):
        db.require_least_privilege(FakeConn(columns=dict.fromkeys(AGENT_COLUMNS, True)))


@pytest.mark.parametrize("missing", [("recorded_by",), ("actor", "recorded_by")])
def test_database_without_008_is_refused(missing):
    columns = {c: False for c in AGENT_COLUMNS if c not in missing}
    with pytest.raises(SystemExit) as exc:
        db.require_least_privilege(FakeConn(columns=columns))
    assert (
        f"no column {' and '.join(missing)}: apply db/migrations/008_risk_owner.sql"
        in str(exc.value)
    )


def test_agent_role_is_accepted():
    assert db.require_least_privilege(FakeConn()) == "cve_agent"


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_privilege_check_against_postgres():
    import psycopg

    with psycopg.connect(DSN, autocommit=True) as conn:
        with pytest.raises(SystemExit):  # the test DSN is the owner
            db.require_least_privilege(conn)
        with conn.transaction(force_rollback=True), conn.cursor() as cur:
            cur.execute("SET LOCAL ROLE cve_agent")
            assert db.require_least_privilege(conn) == "cve_agent"
