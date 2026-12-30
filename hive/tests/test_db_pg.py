"""What only Postgres can show: real logins, grants, triggers, refused roles, the files applied twice, the
newest-fact rule in SQL and the consistency check against the real cve.current_findings.

Skipped unless all four point at THROWAWAY databases on one server, as a superuser: the tests empty them.
Needs `psql`, because the files use its variables.
  TEST_HIVE_DATABASE_URL        db/hive applied
  TEST_HIVE_CVE_DATABASE_URL    db/init and all migrations applied
  TEST_HIVE_DOCS_DATABASE_URL   db/docs applied
  TEST_HIVE_NEWS_DATABASE_URL   db/news applied
The fixture `server` applies db/hive and the three source roles itself, twice, and sets the passwords."""

import json
import os
import subprocess
import threading
from contextlib import contextmanager
from datetime import timedelta

import psycopg
import pytest
from doc_triage.db import PostgresAgentStore, PostgresApproverStore
from doc_triage.store import proposal_hash
from helpers import run_ask, utc
from mcp_helpers import (
    CHAT,
    TOKENS,
    Lines,
    in_memory,
    over_http,
    running,
    text_of,
    tools,
)
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.types.json import Jsonb
from sample_hive import (
    CASES,
    HERE,
    INVENTORY_FILE,
    NEWS_ITEMS,
    NOW,
    QUESTIONS,
    REPO,
    SUPPLIERS,
    TAPS,
    sample_memory,
    seed_rows,
    tap,
    triaged,
)
from whole_way import whole_way

from hive import ask, mcp_server, sync
from hive.db import PostgresMemory, PostgresStore, SourceReader
from hive.facts import Entity
from hive.mcp_tools import NO_ANSWER, RULES
from hive.questions import OVERVIEW
from hive.sources import docs, inventory, news
from hive.times import FOREVER

HIVE = os.getenv("TEST_HIVE_DATABASE_URL") or ""
CVE = os.getenv("TEST_HIVE_CVE_DATABASE_URL") or ""
DOCS = os.getenv("TEST_HIVE_DOCS_DATABASE_URL") or ""
NEWS = os.getenv("TEST_HIVE_NEWS_DATABASE_URL") or ""
pytestmark = pytest.mark.skipif(
    not (HIVE and CVE and DOCS and NEWS), reason="TEST_HIVE_*DATABASE_URL not set"
)

WRITER, READER, SOURCE = "hive_writer", "hive_reader", "hive_source_reader"
PASSWORDS = {WRITER: "throwaway-w", READER: "throwaway-r", SOURCE: "throwaway-s"}
SOURCES = {"cve": CVE, "docs": DOCS, "news": NEWS}
TABLES = {
    HIVE: "hive.facts, hive.entities, hive.runs",
    CVE: "cve.runs, cve.cves, cve.analyses, cve.finding_events, cve.decision_ledger",
    DOCS: "docs.runs, docs.documents, docs.proposals, docs.decisions, docs.releases, docs.events, "
    "docs.notifications",
    NEWS: "news.runs, news.items",
}


def owner(dsn):
    return psycopg.connect(dsn, autocommit=True)


def login(role, dsn):
    """A real login with the role's own password and settings."""
    return psycopg.connect(
        make_conninfo(dsn, user=role, password=PASSWORDS[role]), autocommit=True
    )


def rows(dsn, sql, *args):
    with owner(dsn) as conn:
        return conn.execute(sql, args or None).fetchall()


def apply(dsn, path, **variables):
    options = [x for k, v in variables.items() for x in ("-v", f"{k}={v}")]
    subprocess.run(
        ["psql", dsn, "-X", "-q", "-1", "-v", "ON_ERROR_STOP=1", *options, "-f", path],
        check=True,
        capture_output=True,
        text=True,
    )


def apply_all():
    for path in sorted((REPO / "db" / "hive").glob("*.sql")):
        apply(
            HIVE,
            path,
            writer_user=WRITER,
            writer_pw=PASSWORDS[WRITER],
            reader_user=READER,
            reader_pw=PASSWORDS[READER],
        )
    for name, dsn in SOURCES.items():
        path = REPO / "db" / "roles" / f"hive_source_reader_{name}.sql"
        apply(dsn, path, reader_user=SOURCE, reader_pw=PASSWORDS[SOURCE])


def empty(*dsns):
    for dsn in dsns:
        with owner(dsn) as conn, conn.transaction():
            # the append-only triggers also stop the owner; these databases are throwaway
            conn.execute("SET LOCAL session_replication_role = replica")
            conn.execute(f"TRUNCATE {TABLES[dsn]} RESTART IDENTITY CASCADE")


def fill_sources():
    with owner(CVE) as conn, conn.transaction():
        for table in ("runs", "cves", "analyses", "finding_events"):
            found = [
                ({"raw": {}} if table == "cves" else {}) | r for r in seed_rows()[table]
            ]
            names = ", ".join(sorted({k for r in found for k in r}))
            conn.execute(
                f"INSERT INTO cve.{table} ({names}) SELECT {names} "
                f"FROM jsonb_populate_recordset(NULL::cve.{table}, %s)",
                (Jsonb(found),),
            )
        for table in ("runs", "analyses", "finding_events"):
            conn.execute(
                f"SELECT setval('cve.{table}_id_seq', (SELECT max(id) FROM cve.{table}))"
            )
    with owner(DOCS) as conn:
        triaged(PostgresAgentStore(conn))
        for case in TAPS:
            ((number, digest),) = conn.execute(
                "SELECT p.id, p.hash FROM docs.proposals p JOIN docs.documents d "
                "ON d.sha256 = p.document_sha256 WHERE d.file_name = %s",
                (f"{case}.txt",),
            ).fetchall()
            assert PostgresApproverStore(conn).save_decision(tap(number, digest, case))
    with owner(NEWS) as conn:
        conn.execute(
            "INSERT INTO news.runs (job, started_at) VALUES ('collect', now())"
        )
        for i in NEWS_ITEMS:
            conn.execute(
                "INSERT INTO news.items (run_id, source, title, url, url_key, published_at, excerpt, "
                "cves, first_seen_at) VALUES (1, %s, %s, %s, %s, %s, 'EXCERPT', %s, %s)",
                (
                    i.source,
                    i.title,
                    i.url,
                    i.url,
                    i.published_at,
                    i.cves,
                    i.first_seen_at,
                ),
            )


@pytest.fixture(scope="module")
def server():
    apply_all()
    apply_all()
    empty(*TABLES)
    fill_sources()
    yield
    empty(*TABLES)


def settings(monkeypatch, role, dsn=HIVE):
    where = conninfo_to_dict(dsn)
    for name in ("host", "port"):
        monkeypatch.setenv(f"PG{name.upper()}", str(where[name]))
    monkeypatch.setenv("PGDATABASE", str(where["dbname"]))
    monkeypatch.setenv("PGUSER", role)
    monkeypatch.setenv("PGPASSWORD", PASSWORDS.get(role, ""))
    monkeypatch.setenv("CVE_INVENTORY", str(INVENTORY_FILE))
    monkeypatch.setenv("HIVE_SUPPLIERS", str(HERE.parent / "suppliers.yaml"))
    monkeypatch.setenv("HIVE_SOURCE_USER", SOURCE)
    monkeypatch.setenv("HIVE_SOURCE_PASSWORD", PASSWORDS[SOURCE])
    for name, source in SOURCES.items():
        database = str(conninfo_to_dict(source)["dbname"])
        monkeypatch.setenv(f"HIVE_{name.upper()}_DB", database)


MEMORY = {
    "holds_the_sample": False
}  # so that `loaded` loads again only when a test changed it


@pytest.fixture
def writer(server, monkeypatch):
    """The settings of the sync, and an empty memory."""
    MEMORY["holds_the_sample"] = False
    empty(HIVE)
    settings(monkeypatch, WRITER)


@pytest.fixture
def loaded(server):
    """The sample in Postgres, stored by the same sync at the fixed clock, as hive_writer."""
    if MEMORY["holds_the_sample"]:
        return
    empty(HIVE)
    with pytest.MonkeyPatch.context() as patch, login(WRITER, HIVE) as conn:
        settings(patch, WRITER)
        with SourceReader() as read:
            result = sync.run_sync(
                PostgresStore(conn),
                sync.Sources(
                    lambda: inventory.read(INVENTORY_FILE),
                    lambda: read.rows("docs", docs.read),
                    read.plant,
                    lambda: read.rows("news", news.read),
                ),
                SUPPLIERS,
                lambda: NOW,
            )
    assert (result.exit_code, result.consistency) == (0, "passed")
    MEMORY["holds_the_sample"] = True


# ---------------------------------------------------------------- the same as in memory


def test_postgres_and_memory_agree(loaded):
    """The same facts, and the same newest facts and tiers at several times."""
    memory = sample_memory()
    with login(READER, HIVE) as conn:
        stored = PostgresStore(conn).all_facts()
        assert {f.content_hash for _, f in stored} == {
            f.content_hash for f in memory.rows.values()
        }
        assert len(stored) == len(memory.rows)
        entities = {
            Entity(*r) for r in conn.execute("SELECT kind, key FROM hive.entities")
        }
        assert entities == set(memory.entities)
        assert PostgresMemory(conn).names(entities) == memory.entities
        for at in (
            utc(2026, 12, 22, 13, 0),
            utc(2026, 12, 22, 17, 0),
            utc(2026, 12, 22, 17, 15),
            utc(2027, 1, 17, 0, 0),
            NOW,
            FOREVER,
        ):
            found = PostgresMemory(conn).about(entities, at)
            assert _shown(found) == _shown(memory.newest(at)), at
            assert _shown(PostgresMemory(conn).between(utc(2026, 1, 1), at)) == _shown(
                memory.between(utc(2026, 1, 1), at)
            )
            for kinds in (OVERVIEW, ["has_properties"], []):
                assert _shown(PostgresMemory(conn).newest_of(kinds, at)) == _shown(
                    memory.newest_of(kinds, at)
                )


def _shown(known):
    return sorted((k.fact.source_ref, k.fact.content_hash, k.tier) for k in known)


OVERVIEWS = (
    "overview",
    "overview --as-of 2026-12-22T13:00Z",
    "overview --tier source,approved",
    "overview --tier approved",
    "overview --tier unconfirmed",
)


CHANGES_ASKED = (
    "changes --since 2026-12-22T00:00Z --as-of 2026-12-22T17:30Z",
    "changes --since 2026-12-22T00:00Z --tier source",
    "changes --since 2026-12-22T00:00Z --tier unconfirmed",
)


PRESS = "briefing --asset plc-press-01 --supplier auental --cve CVE-2024-5535"
BRIEFINGS = (
    f"{PRESS} --from 2027-01-19T10:00+01:00 --to 2027-01-19T12:00+01:00",
    f"{PRESS} --as-of 2027-01-18T07:00Z",
    "briefing --asset scada-01 --asset srv-virt-01 --asset pump-99 --supplier kelvaro",
    "briefing --asset eng-ws-01 --supplier tannau --tier source,approved",
    "briefing --asset ra-gw-01",
)


@pytest.mark.parametrize(
    "question", [*QUESTIONS, *OVERVIEWS, *CHANGES_ASKED, *BRIEFINGS]
)
def test_every_answer_is_the_same_as_in_the_sample(loaded, question):
    with login(READER, HIVE) as conn:
        assert run_ask(PostgresMemory(conn), question) == run_ask(
            sample_memory(), question
        )


@pytest.mark.parametrize(
    "question", [*QUESTIONS[:-1], *OVERVIEWS, *CHANGES_ASKED, *BRIEFINGS]
)
def test_the_answer_as_json_is_the_same(loaded, question):
    """As data: Postgres does not keep the order of the keys in a value."""
    with login(READER, HIVE) as conn:
        code, text = run_ask(PostgresMemory(conn), question + " --json")
    assert code == 0
    assert json.loads(text) == json.loads(
        run_ask(sample_memory(), question + " --json")[1]
    )


def test_tiers_equal_analysis_tiers(loaded):
    expected = dict(rows(CVE, "SELECT analysis_id, tier FROM cve.analysis_tiers"))
    stored = rows(
        HIVE,
        "SELECT split_part(source_ref, '#', 2)::bigint, tier FROM hive.facts_known(%s) "
        "WHERE predicate = 'assessed_on'",
        NOW,
    )
    assert len(stored) == 1250 and dict(stored) == expected
    assert expected[188] == "approved"


def test_the_newest_fact_in_sql(writer):
    """Latest known_at, then the number in the source reference, then the id. Rolled back."""
    insert = (
        "INSERT INTO hive.facts (subject_kind, subject_key, predicate, object_kind, object_key, "
        "origin, known_at, loaded_at, source_system, source_ref, content_hash) "
        "VALUES (%s, 's', %s, %s, %s, 'code', %s, now(), 'test', %s, encode(sha256(%s), 'hex'))"
    )
    early, late = utc(2027, 1, 1), utc(2027, 1, 2)
    facts = [
        ("cve", "assessed_on", "asset", "a", late, "t#9"),
        ("cve", "assessed_on", "asset", "a", late, "t#10"),
        ("cve", "assessed_on", "asset", "a", early, "t#99"),
        ("document", "sent_by", "supplier", "a", early, "t#1"),
        ("document", "sent_by", "supplier", "b", early, "t#1"),
        ("supplier", "access_granted", "asset", "a", early, "t#5"),
        ("supplier", "access_granted", "asset", "a", late, "t#6"),
        ("supplier", "access_granted", "asset", "b", late, "t#6"),
    ]
    with owner(HIVE) as conn, conn.transaction(force_rollback=True):
        for kind, key in {(f[0], "s") for f in facts} | {(f[2], f[3]) for f in facts}:
            conn.execute(
                "INSERT INTO hive.entities VALUES (%s, %s, 'n', now())", (kind, key)
            )
        for n, f in enumerate(facts):
            conn.execute(insert, (*f, str(n).encode()))
        newest = conn.execute(
            "SELECT predicate, object_key, source_ref FROM hive.facts_as_of(%s) ORDER BY 1, 3, 2",
            (late,),
        ).fetchall()
        assert newest == [
            ("access_granted", "a", "t#5"),
            ("access_granted", "a", "t#6"),
            ("access_granted", "b", "t#6"),
            ("assessed_on", "a", "t#10"),
            ("sent_by", "b", "t#1"),
        ]
        ((before,),) = conn.execute(
            "SELECT source_ref FROM hive.facts_as_of(%s) WHERE predicate = 'assessed_on'",
            (early,),
        ).fetchall()
        assert before == "t#99"


# ---------------------------------------------------------------- the two programs with their logins


def test_sync_twice_adds_nothing(writer, capsys):
    assert sync.main([]) == 0
    count = "SELECT count(*) FROM hive.facts"
    ((first,),) = rows(HIVE, count)
    # d16 is dated 2027-01-20: what counts is when the source knew it, not today's date
    assert first == 3320
    assert sync.main([]) == 0
    assert rows(HIVE, count) == [(first,)]
    runs = rows(
        HIVE, "SELECT status, consistency, error, sources FROM hive.runs ORDER BY id"
    )
    assert [r[:3] for r in runs] == [("ok", "passed", None)] * 2
    assert runs[1][3]["cve"] == {"ok": True, "read": 3254, "new": 0, "error": None}
    assert "consistency=passed" in capsys.readouterr().err


def test_dry_run_prints_counts_and_writes_nothing(writer, capsys):
    assert sync.main(["--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "| cve | assessed_on | 1250 | 1250 |\n" in out
    assert "Consistency check: passed" in out
    assert rows(
        HIVE,
        "SELECT (SELECT count(*) FROM hive.facts), (SELECT count(*) FROM hive.runs)",
    ) == [(0, 0)]


def test_one_database_down_the_others_load(writer, monkeypatch, capsys):
    monkeypatch.setenv("HIVE_DOCS_DB", "no_such_database")
    assert sync.main([]) == 1
    ((status, consistency, error, sources),) = rows(
        HIVE, "SELECT status, consistency, error, sources FROM hive.runs"
    )
    assert (status, consistency, error) == (
        "failed",
        "passed",
        "docs: OperationalError",
    )
    assert {s: r["ok"] for s, r in sources.items()} == {
        "inventory": True,
        "docs": False,
        "cve": True,
        "news": True,
    }
    settings(monkeypatch, READER)
    assert ask.main(["asset", "ra-gw-01"]) == 0
    assert "docs never" in capsys.readouterr().out


def test_a_changed_fact_makes_the_check_fail(writer, capsys):
    """Someone with owner rights changes one stored priority."""
    assert sync.main([]) == 0
    with owner(HIVE) as conn, conn.transaction():
        conn.execute("SET LOCAL session_replication_role = replica")
        conn.execute(
            """UPDATE hive.facts SET value = value || '{"final_priority": "P4"}'
                WHERE source_ref = 'cve.analyses#1174'"""
        )
    capsys.readouterr()
    assert sync.main([]) == 1
    pair = "CVE-2025-22226 on srv-virt-01: memory P4 open, source P1 open"
    assert pair in capsys.readouterr().err
    ((status, consistency, error, sources),) = rows(
        HIVE,
        "SELECT status, consistency, error, sources FROM hive.runs ORDER BY id DESC LIMIT 1",
    )
    assert (status, consistency) == ("failed", "failed")
    assert error == f"consistency check: 1 pairs differ: {pair}"
    assert sources["cve"]["ok"] is False and sources["news"]["ok"] is True


def test_retired_and_reopened_equal_current_findings(writer):
    """Retired, assessed again after it was retired, and reopened, all in the real view."""
    pairs = rows(
        CVE,
        "SELECT cve_id, host_id FROM cve.current_findings ORDER BY cve_id, host_id LIMIT 3",
    )
    with owner(CVE) as conn:
        runs = [
            conn.execute(
                "INSERT INTO cve.runs (window_start, window_end, status) "
                "VALUES (now(), now(), 'ok') RETURNING id"
            ).fetchone()[0]
            for _ in range(2)
        ]
        event = (
            "INSERT INTO cve.finding_events (run_id, cve_id, host_id, event, reason) "
            "VALUES (%s, %s, %s, %s, %s)"
        )
        for pair in pairs:
            conn.execute(event, (runs[0], *pair, "retired", "not_affected"))
        conn.execute(
            "INSERT INTO cve.analyses (run_id, cve_id, host_id, rule_priority, final_priority, "
            "rationale, guard_result, model) VALUES (%s, %s, %s, 'P2', 'P1', 'r', 'passed', 'm')",
            (runs[1], *pairs[1]),
        )
        conn.execute(event, (runs[1], *pairs[2], "reopened", "affected_again"))
    try:
        assert sync.main([]) == 0
        with login(READER, HIVE) as conn:
            found = PostgresStore(conn).findings()
        assert [found[p].status for p in pairs] == ["retired", "open", "open"]
        assert found[pairs[1]].priority == "P1"
        view = rows(
            CVE,
            "SELECT cve_id, host_id, final_priority, status FROM cve.current_findings",
        )
        assert {(*p, f.priority, f.status) for p, f in found.items()} == set(view)
    finally:
        empty(CVE, DOCS, NEWS)
        fill_sources()


def test_the_reasons_in_sql(writer, monkeypatch, capsys):
    """Malformed values keep their type in the SQL and never stop the sync, and no text of the model
    comes along. As the real source role."""
    good = "CVSS 9.1 >= 9.0"
    hidden = {
        "rejected_output": {"rationale": "MODELTEXT"},
        "model_error": "MODELTEXT",
        "cited_fields": ["MODELTEXT"],
        "compensating_control": "MODELTEXT",
    }
    evidence = [
        {},
        {"rule_reason": None, "guard_reasons": ["x"]},
        {"rule_reason": ""},
        {"rule_reason": 9.1},
        {"rule_reason": ["CVSS"]},
        {"rule_reason": {"a": "b"}},
        {"rule_reason": True},
        {"rule_reason": good},
        {"rule_reason": good, "guard_reasons": "agrees"},
        {"rule_reason": good, "guard_reasons": {"a": "b"}},
        {"rule_reason": good, "guard_reasons": [1, None, "kept", ["x"], {"a": "b"}]},
        hidden
        | {
            "rule_reason": good,
            "guard_reasons": [
                "no usable model output (MODELTEXT)",
                "cited control 'MODELTEXT' is not listed for bkp-01",
                "cited_fields not in the input: MODELTEXT",
            ],
        },
    ]
    with owner(CVE) as conn:
        ((cve_id, host),) = conn.execute(
            "SELECT cve_id, host_id FROM cve.current_findings ORDER BY 1, 2 LIMIT 1"
        ).fetchall()
        ids = [
            conn.execute(
                "INSERT INTO cve.analyses (run_id, cve_id, host_id, rule_priority, final_priority, "
                "rationale, guard_result, model, evidence) SELECT max(id), %s, %s, 'P1', 'P1', "
                "'MODELTEXT', 'rejected', 'm', %s FROM cve.runs RETURNING id",
                (cve_id, host, Jsonb(e)),
            ).fetchone()[0]
            for e in evidence
        ]
    try:
        assert sync.main([]) == 0
        stored = dict(
            rows(
                HIVE,
                "SELECT source_ref, value FROM hive.facts WHERE predicate = 'priority_reason'",
            )
        )
        found = [stored.get(f"cve.analyses#{i}") for i in ids]
        assert found == [None] * 7 + [
            {"rule_reason": good, "guard_reasons": reasons}
            for reasons in (
                [],
                [],
                [],
                ["kept"],
                [
                    "no usable model output",
                    "cited control is not listed for this asset",
                    "cited_fields not in the input",
                ],
            )
        ]
        everything = "SELECT coalesce(string_agg(t::text, ' '), '') FROM hive.facts t"
        assert "MODELTEXT" not in rows(HIVE, everything)[0][0]
        settings(monkeypatch, READER)
        assert ask.main(["cve", cve_id, "--json"]) == 0
        assert "MODELTEXT" not in capsys.readouterr().out
    finally:
        empty(CVE, DOCS, NEWS)
        fill_sources()


def test_a_memory_from_before_gets_the_reasons(writer, monkeypatch):
    """Filled by the version without reasons: the next sync adds them and changes nothing else."""
    with monkeypatch.context() as before:
        before.setattr("hive.sources.cve.priority_reason", lambda row: None)
        assert sync.main([]) == 0
    old = "SELECT t.*::text FROM hive.facts t WHERE predicate <> 'priority_reason' ORDER BY id"
    stored = rows(HIVE, old)
    assert len(stored) == 2070
    assert sync.main([]) == 0
    assert rows(HIVE, old) == stored
    assert rows(HIVE, "SELECT count(*) FROM hive.facts") == [(3320,)]


def test_no_technician_no_telegram_user_and_no_rejected_output_in_any_table(loaded):
    with owner(HIVE) as conn:
        text = " ".join(
            row
            for table in ("facts", "entities", "runs")
            for (row,) in conn.execute(f"SELECT t::text FROM hive.{table} t").fetchall()
        )
    ((user,),) = rows(DOCS, "SELECT DISTINCT telegram_user_id FROM docs.decisions")
    people = rows(
        DOCS,
        "SELECT DISTINCT facts->'fields'->'person'->>'value' FROM docs.proposals "
        "WHERE facts->'fields' ? 'person'",
    )
    assert len(people) == 7  # six names and "One of our technicians"
    for word in (str(user), "EXCERPT", *(name for (name,) in people)):
        assert word not in text, word
    assert "summary" not in text and "quote" not in text
    assert len(CASES) == 16


# ---------------------------------------------------------------- roles


def denied(conn, sql):
    with pytest.raises(psycopg.errors.InsufficientPrivilege), conn.transaction():
        conn.execute(sql)


CHANGES = (
    "UPDATE hive.facts SET origin = 'person'",
    "DELETE FROM hive.facts",
    "TRUNCATE hive.facts",
)


@pytest.mark.parametrize("sql", CHANGES)
def test_facts_are_append_only(loaded, sql):
    refused = pytest.raises(psycopg.errors.RaiseException, match="append-only")
    with owner(HIVE) as conn, refused:
        conn.execute(sql)
    with login(WRITER, HIVE) as conn:
        denied(conn, sql)


def test_the_writer_updates_only_the_bookkeeping_of_a_run(loaded):
    with login(WRITER, HIVE) as conn, conn.transaction(force_rollback=True):
        conn.execute("UPDATE hive.runs SET status = 'failed', error = 'x'")
        for sql in (
            "UPDATE hive.runs SET started_at = now()",
            "UPDATE hive.entities SET name = 'x'",
            "DELETE FROM hive.runs",
            "CREATE TABLE hive.x (a int)",
            "ALTER TABLE hive.facts DISABLE TRIGGER ALL",
        ):
            denied(conn, sql)


def test_the_reader_cannot_write(loaded):
    writes = (
        *CHANGES,
        "INSERT INTO hive.runs (started_at) VALUES (now())",
        "INSERT INTO hive.entities VALUES ('asset', 'x', 'x', now())",
    )
    with login(READER, HIVE) as conn:
        assert conn.execute("SHOW statement_timeout").fetchone() == ("5s",)
        with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
            conn.execute(writes[-1])
        conn.execute("SET default_transaction_read_only = off")
        for sql in writes:
            denied(conn, sql)
        assert conn.execute("SELECT count(*) FROM hive.current_facts").fetchone()[0] > 0


@pytest.mark.parametrize(
    ("name", "forbidden", "writes"),
    [
        (
            "cve",
            [
                "SELECT rationale FROM cve.analyses",
                "SELECT description FROM cve.cves",
                "SELECT raw FROM cve.cves",
                "SELECT markdown FROM cve.digests",
            ],
            ["UPDATE cve.cves SET cvss_score = 1", "DELETE FROM cve.analyses"],
        ),
        (
            "docs",
            [
                "SELECT body FROM docs.documents",
                "SELECT answer FROM docs.proposals",
                "SELECT draft FROM docs.proposals",
                "SELECT telegram_user_id FROM docs.decisions",
                "SELECT detail FROM docs.events",
            ],
            ["UPDATE docs.proposals SET rule = 'x'", "DELETE FROM docs.releases"],
        ),
        (
            "news",
            ["SELECT excerpt FROM news.items", "SELECT answer FROM news.assessments"],
            ["UPDATE news.items SET title = 'x'", "DELETE FROM news.items"],
        ),
    ],
)
def test_the_source_reader_reads_only_what_it_needs(server, name, forbidden, writes):
    with login(SOURCE, SOURCES[name]) as conn:
        with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
            conn.execute(writes[0])
        conn.execute("SET default_transaction_read_only = off")
        for sql in forbidden + writes:
            denied(conn, sql)


def test_the_source_reader_cannot_open_the_memory(server):
    with pytest.raises(psycopg.OperationalError, match="permission denied"):
        login(SOURCE, HIVE)
    for dsn in (DOCS, NEWS):
        with pytest.raises(psycopg.OperationalError, match="permission denied"):
            login(READER, dsn)


def test_both_programs_refuse_the_owner(writer, monkeypatch):
    superuser = conninfo_to_dict(HIVE)
    monkeypatch.setenv("PGUSER", str(superuser["user"]))
    monkeypatch.setenv("PGPASSWORD", str(superuser["password"]))
    for start in (lambda: sync.main([]), lambda: ask.main(["asset", "ra-gw-01"])):
        with pytest.raises(SystemExit, match=r"breaks least privilege \(superuser"):
            start()
    assert rows(HIVE, "SELECT count(*) FROM hive.runs") == [(0,)]


def test_the_sync_refuses_a_source_role_that_can_write(writer, monkeypatch):
    superuser = conninfo_to_dict(HIVE)
    monkeypatch.setenv("HIVE_SOURCE_USER", str(superuser["user"]))
    monkeypatch.setenv("HIVE_SOURCE_PASSWORD", str(superuser["password"]))
    with pytest.raises(SystemExit, match="HIVE_SOURCE_USER must be the role from"):
        sync.main([])
    assert rows(HIVE, "SELECT count(*) FROM hive.runs") == [(0,)]


def test_each_program_refuses_the_other_role(writer, monkeypatch):
    with pytest.raises(SystemExit, match="INSERT on hive.entities"):
        ask.main(["asset", "ra-gw-01"])
    with owner(HIVE) as conn:
        conn.execute("ALTER TABLE hive.facts DISABLE TRIGGER append_only")
        try:
            with pytest.raises(SystemExit, match="append_only missing or disabled"):
                sync.main([])
        finally:
            conn.execute("ALTER TABLE hive.facts ENABLE TRIGGER append_only")
    settings(monkeypatch, READER)
    assert sync.main(["--dry-run"]) == 0  # a dry run only reads


@pytest.mark.parametrize("missing", ["PGPASSWORD", "HIVE_SOURCE_PASSWORD"])
def test_missing_settings_stop_the_sync(writer, monkeypatch, missing):
    monkeypatch.delenv(missing)
    with pytest.raises(SystemExit, match="refusing to start"):
        sync.main([])


def test_ask_from_the_command_line(loaded, monkeypatch, capsys):
    settings(monkeypatch, READER)
    question = ["cve", "CVE-2025-22226", "--as-of", "2026-12-22T13:00Z", "--json"]
    assert ask.main(question) == 0
    found = json.loads(capsys.readouterr().out)
    assert found["answer"]["findings"]["open"] == {"P1": 0, "P2": 1, "P3": 0, "P4": 0}
    assert ask.main(["asset", "pump-99"]) == 3
    monkeypatch.setenv("PGDATABASE", "no_such_database")
    with pytest.raises(SystemExit, match="the memory did not answer: OperationalError"):
        ask.main(["asset", "ra-gw-01"])


def test_last_sync_counts_only_runs_that_loaded_the_source(writer):
    with login(WRITER, HIVE) as conn:
        store = PostgresStore(conn)
        for days, ok in ((2, True), (0, False)):
            at = NOW - timedelta(days=days)
            store.finish_run(
                store.start_run(at), at, "ok", {"cve": {"ok": ok}}, "passed", None
            )
        found = PostgresMemory(conn).last_syncs()
    assert found == {
        "inventory": None,
        "docs": None,
        "cve": NOW - timedelta(days=2),
        "news": None,
    }


# ---------------------------------------------------------------- the MCP server (PROJ-17)


@pytest.fixture
def reader(loaded, monkeypatch):
    """The settings of the MCP server."""
    settings(monkeypatch, READER)
    monkeypatch.setenv("HIVE_MCP_TOKENS", TOKENS)


def reader_connections():
    ((count,),) = rows(
        HIVE, "SELECT count(*) FROM pg_stat_activity WHERE usename = %s", READER
    )
    return count


@pytest.mark.parametrize(
    ("tool", "given", "question"),
    [
        ("memory_overview", {}, "overview"),
        ("about_asset", {"asset_id": "ra-gw-01"}, "asset ra-gw-01"),
        ("about_cve", {"cve_id": "CVE-2025-22226"}, "cve CVE-2025-22226"),
        ("about_supplier", {"id_or_name": "lindtal"}, "supplier lindtal"),
        (
            "what_changed",
            {"since": "2027-01-18T07:30Z", "tiers": ["source"]},
            "changes --since 2027-01-18T07:30Z --tier source",
        ),
        (
            "before_you_decide",
            {"asset_ids": ["bkp-01"], "supplier": "lindtal"},
            "briefing --asset bkp-01 --supplier lindtal",
        ),
    ],
)
def test_the_tools_answer_the_same_from_postgres(reader, tool, given, question):
    server = tools(mcp_server.open_memory, Lines()).server()
    expected = run_ask(sample_memory(), question)[1]
    assert text_of(in_memory(server, tool, given)) == f"{RULES}\n{expected}"


def test_the_mcp_server_refuses_the_owner_and_the_writer(reader, monkeypatch):
    superuser = conninfo_to_dict(HIVE)
    for user, password, reason in (
        (superuser["user"], superuser["password"], r"privilege \(superuser"),
        (WRITER, PASSWORDS[WRITER], "INSERT on hive.entities"),
    ):
        monkeypatch.setenv("PGUSER", str(user))
        monkeypatch.setenv("PGPASSWORD", str(password))
        with pytest.raises(SystemExit, match=reason):
            mcp_server.main()


def test_the_mcp_server_does_not_start_without_the_database(reader, monkeypatch):
    monkeypatch.setenv("PGDATABASE", "no_such_database")
    with pytest.raises(
        SystemExit, match=f"refusing to start: {NO_ANSWER}: OperationalError"
    ):
        mcp_server.main()


def test_no_connection_stays_open(reader):
    """20 questions in a row: answered, not found, refused and failing in the middle of the question."""
    lines = Lines()
    server = tools(mcp_server.open_memory, lines).server()

    @contextmanager
    def failing():
        with mcp_server.open_memory() as memory:
            memory.conn.execute("SELECT 1 / 0")
            yield memory

    broken_server = tools(failing, lines).server()
    for _ in range(5):
        in_memory(server, "memory_overview")
        in_memory(server, "about_asset", {"asset_id": "pump-99"})
        in_memory(server, "about_cve", {"cve_id": "drop table"})
        assert in_memory(broken_server, "memory_overview").is_error
    assert [x.split(" result=")[1].split(" ")[0] for x in lines] == [
        *("ok", "not-found", "refused", "error")
    ] * 5
    assert reader_connections() == 0


def test_a_stopped_database_and_the_next_question(reader, monkeypatch, capsys):
    lines = Lines()
    call = ("about_asset", {"asset_id": "ra-gw-01"})
    port = os.environ["PGPORT"]
    with running(tools(mcp_server.open_memory, lines)) as url:
        monkeypatch.setenv("PGPORT", "1")  # nothing listens there
        (down,) = over_http(url, [call])[1]
        monkeypatch.setenv("PGPORT", port)
        (up,) = over_http(url, [call])[1]
    assert down.is_error and text_of(down) == "the memory did not answer"
    assert not up.is_error and "10 P1, 1 P2, 6 P3, 1 P4 open" in text_of(up)
    assert (
        "hive: the memory did not answer: OperationalError" in capsys.readouterr().err
    )


def test_a_connection_lost_during_a_question(reader):
    """The database is stopped after the question has started."""

    @contextmanager
    def lost():
        with mcp_server.open_memory() as memory:
            rows(
                HIVE,
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = %s",
                READER,
            )
            yield memory

    result = in_memory(tools(lost, Lines()).server(), "memory_overview")
    assert result.is_error and text_of(result) == NO_ANSWER
    assert reader_connections() == 0


def test_a_role_broken_while_the_server_runs(reader, capsys):
    lines = Lines()
    call = ("memory_overview", {})
    with running(tools(mcp_server.open_memory, lines)) as url:
        assert not over_http(url, [call])[1][0].is_error
        with owner(HIVE) as conn:
            conn.execute(f"GRANT INSERT ON hive.facts TO {READER}")
            try:
                (broken,) = over_http(url, [call])[1]
            finally:
                conn.execute(f"REVOKE INSERT ON hive.facts FROM {READER}")
        (repaired,) = over_http(url, [call])[1]
    assert broken.is_error and text_of(broken) == NO_ANSWER
    assert not repaired.is_error and "15 assets" in text_of(repaired)
    said = capsys.readouterr().err
    assert "breaks least privilege (INSERT on hive.facts)" in said
    assert CHAT not in said and CHAT not in "".join(lines)
    assert reader_connections() == 0


def test_eight_clients_at_once_stay_below_the_limit_of_the_role(reader):
    """The role allows 5 connections; the server asks at most 4 questions at a time."""
    lines, results = Lines(), []
    with running(tools(mcp_server.open_memory, lines)) as url:

        def one():
            results.extend(over_http(url, [("about_asset", {"asset_id": "mes-01"})])[1])

        threads = [threading.Thread(target=one) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
    assert len(results) == 8 and not any(r.is_error for r in results)
    assert reader_connections() == 0


# ---------------------------------------------------------------- the document triage asks (PROJ-19)


def test_the_whole_way(writer, monkeypatch, tmp_path):
    """The same way as in test_whole_way.py, with every store in Postgres."""

    def sync_memory(now):
        settings(monkeypatch, WRITER)
        with login(WRITER, HIVE) as conn, SourceReader() as read:
            result = sync.run_sync(
                PostgresStore(conn),
                sync.Sources(
                    lambda: inventory.read(INVENTORY_FILE),
                    lambda: read.rows("docs", docs.read),
                    read.plant,
                    lambda: read.rows("news", news.read),
                ),
                SUPPLIERS,
                lambda: now,
            )
        assert (result.exit_code, result.consistency) == (0, "passed")
        settings(monkeypatch, READER)

    def stored():
        return rows(
            DOCS,
            "SELECT id, next_step, rule, hash, facts, draft FROM docs.proposals ORDER BY id",
        )

    empty(DOCS)
    try:
        with owner(DOCS) as agent, owner(DOCS) as person:
            whole_way(
                PostgresAgentStore(agent),
                PostgresApproverStore(person),
                stored,
                sync_memory,
                mcp_server.open_memory,
                tmp_path,
            )
        # what was hashed is what was stored
        for _, step, _, digest, facts, draft in stored():
            ((sha,),) = rows(
                DOCS,
                "SELECT document_sha256 FROM docs.proposals WHERE hash = %s",
                digest,
            )
            assert proposal_hash(sha, facts, step, draft) == digest
    finally:  # the other tests need the sample again
        empty(*SOURCES.values())
        fill_sources()
