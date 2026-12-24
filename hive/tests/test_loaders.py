"""One test per row of the table "What is loaded" in the spec, with the exact facts, and what must stay
out of the memory."""

import json
from dataclasses import astuple, replace
from datetime import date, datetime, timedelta

import pytest
from helpers import SHA, World, analysis, cve_row, event, grant, item, proposal, utc
from sample_hive import (
    INVENTORY_FILE,
    NOW,
    SUPPLIERS,
    TELEGRAM_USER_ID,
    sample_docs,
    sample_memory,
)

from hive.facts import Entity, Fact
from hive.sources import cve, docs, inventory, news
from hive.times import BERLIN

ASSET, CVE = Entity("asset", "asset-1"), Entity("cve", "CVE-2026-1001")
LINDTAL = Entity("supplier", "lindtal")


# ---------------------------------------------------------------- one test per row


def test_inventory_gives_the_properties_of_every_asset():
    found = inventory.facts(inventory.read(INVENTORY_FILE), NOW)
    assert len(found) == 15
    assert found[0] == Fact(
        Entity("asset", "plc-press-01"),
        "has_properties",
        None,
        "code",
        NOW,
        "inventory",
        "inventory#plc-press-01",
        {
            "role": "PLC of the press line",
            "zone": "restricted",
            "security_zone": "Cell A press line",
            "purdue_level": 1,
            "criticality": "critical",
            "owner": "automation",
            "safety_impact": "high, press movement; the separate safety controller stays in charge of "
            "the light curtains",
            "compensating_controls": [
                (
                    "Cell firewall allows only the SCADA server and the engineering workstation to reach "
                    "the PLC"
                ),
                "PLC access level set to full protection; key switch in RUN",
            ],
            "patch_window": "twice a year in the plant shutdown, machine builder approval required",
            "vendor_approval": True,
            "installed": [
                {
                    "product": "simatic s7-1500 cpu 1518-4 pn/dp mfp firmware",
                    "version": "3.1.0",
                }
            ],
        },
    )


@pytest.mark.parametrize(
    ("model", "origin"),
    [
        ("anthropic:claude-haiku-5-5", "model"),
        ("rule-only", "code"),
        (None, "model"),
    ],
)
def test_analysis_gives_assessed_on(model, origin):
    assert cve.assessment(analysis(7, 3, model=model, deferred=True)) == Fact(
        CVE,
        "assessed_on",
        ASSET,
        origin,
        utc(2027, 1, 10, 6, 7),
        "cve",
        "cve.analyses#7",
        {
            "final_priority": "P2",
            "rule_priority": "P2",
            "route": "llm",
            "guard_result": "passed",
            "needs_review": False,
            "deferred": True,
            "run_id": 3,
            "recommended_action": "Block port 502.",
        },
    )


def test_state_event_gives_finding_state():
    assert cve.event(event(4, "retired", "host_removed", run_id=9)) == Fact(
        CVE,
        "finding_state",
        ASSET,
        "code",
        utc(2027, 1, 11, 6, 4),
        "cve",
        "cve.finding_events#4",
        {"state": "retired", "reason": "host_removed", "run_id": 9},
    )


def test_acceptance_gives_risk_decision_through_the_last_day():
    row = event(
        5,
        "decision",
        "risk_accepted",
        actor="demo: plant manager",
        valid_until=date(2027, 7, 16),
        risk="A risk.",
        options=["One", "Two"],
        note="A note.",
        synthetic=True,
    )
    assert cve.event(row) == Fact(
        CVE,
        "risk_decision",
        ASSET,
        "person",
        utc(2027, 1, 11, 6, 5),
        "cve",
        "cve.finding_events#5",
        {
            "decision": "accepted",
            "actor": "demo: plant manager",
            "risk": "A risk.",
            "options": ["One", "Two"],
            "note": "A note.",
            "synthetic": True,
            "valid_until": "2027-07-16",
        },
        None,
        utc(2027, 7, 16, 21, 59, 59),  # summer time
    )


def test_revocation_gives_risk_decision_without_an_end():
    found = cve.event(event(6, "decision", "acceptance_revoked", actor="demo: A"))
    assert (found.value["decision"], found.value["valid_until"]) == ("revoked", None)
    assert found.valid_until is None


def test_approval_has_its_own_predicate():
    row = event(7, "decision", "analysis_approved", actor="demo: B", analysis_id=188)
    assert cve.event(row) == Fact(
        CVE,
        "analysis_approved",
        ASSET,
        "person",
        utc(2027, 1, 11, 6, 7),
        "cve",
        "cve.finding_events#7",
        {"analysis_id": 188},
    )


def test_cve_gives_properties_valid_from_the_kev_date():
    assert cve.properties(cve_row(9.8, kev_added=date(2027, 1, 9))) == Fact(
        CVE,
        "has_properties",
        None,
        "code",
        utc(2027, 1, 10, 5),
        "cve",
        "cve.cves#CVE-2026-1001",
        {"cvss": 9.8, "severity": "HIGH", "kev_added": "2027-01-09"},
        utc(2027, 1, 8, 23),  # midnight in Berlin
    )
    assert cve.properties(cve_row()).valid_from is None


def test_only_cves_that_another_fact_names_are_loaded():
    w = World()
    ids = ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003", "CVE-2026-1004"]
    w.cves = [cve_row(cve_id=i) for i in ids]
    w.analyses = [analysis(1, 1)]
    w.docs = docs.DocsRows(proposals=[proposal(1, cves=["CVE-2026-1002"])])
    w.news = [item(cves=["CVE-2026-1003"])]
    assert w.sync().exit_code == 0
    loaded = {f.subject.key for f in w.of("has_properties") if f.subject.kind == "cve"}
    assert loaded == {"CVE-2026-1001", "CVE-2026-1002"}


def test_document_and_proposal_facts():
    known = utc(2027, 1, 12, 7, 3)
    document, ref = Entity("document", f"{3:064x}"), "docs.proposals#3"
    row = proposal(3, cves=["CVE-2026-1001"])
    assert docs.facts(docs.DocsRows(proposals=[row]), SUPPLIERS).facts == [
        Fact(
            document,
            "has_properties",
            None,
            "model",
            known,
            "docs",
            ref,
            {
                "doc_type": "advisory",
                "file_name": "doc-3.txt",
                "sha256": f"{3:064x}",
                "next_step": "ticket",
                "rule": "an asset of the plant is named",
            },
        ),
        Fact(
            document,
            "sent_by",
            LINDTAL,
            "model",
            known,
            "docs",
            ref,
            {"name": "Lindtal Remote Services", "unmatched": False},
        ),
        Fact(document, "names", ASSET, "code", known, "docs", ref),
        Fact(document, "names", CVE, "code", known, "docs", ref),
    ]


@pytest.mark.parametrize("guard", ["rejected", "failed", "off"])
def test_without_a_usable_answer_only_the_document_and_its_next_step(guard):
    row = proposal(
        1,
        guard_result=guard,
        next_step="manual",
        rule="model output rejected",
        doc_type=None,
    )
    (found,) = docs.facts(docs.DocsRows(proposals=[row]), SUPPLIERS).facts
    assert (found.predicate, found.origin) == ("has_properties", "code")
    assert found.value["next_step"] == "manual" and found.value["doc_type"] is None


def test_document_without_a_proposal():
    rows = docs.DocsRows([docs.DocumentRow(SHA, "new.txt", NOW)])
    (found,) = docs.facts(rows, SUPPLIERS).facts
    assert (found.source_ref, found.origin) == (f"docs.documents#{SHA}", "code")
    assert found.value["file_name"] == "new.txt" and found.value["next_step"] is None


@pytest.mark.parametrize("verdict", ["approve", "reject"])
def test_decision_gives_decided(verdict):
    rows = docs.DocsRows(
        proposals=[proposal(3)], decisions=[docs.DecisionRow(9, 3, verdict, NOW)]
    )
    assert docs.facts(rows, SUPPLIERS).facts[-1] == Fact(
        Entity("document", f"{3:064x}"),
        "decided",
        None,
        "person",
        NOW,
        "docs",
        "docs.decisions#9",
        {"decision": verdict, "proposal_id": 3},
    )


def test_released_grant_gives_access_per_asset_in_local_time():
    row = grant(
        3, "2027-07-19T09:00", "2027-07-19T11:00", assets=["asset-1", "asset-2"]
    )
    rows = docs.DocsRows(proposals=[row], releases=[docs.ReleaseRow(5, 3, NOW)])
    found = [
        f for f in docs.facts(rows, SUPPLIERS).facts if f.predicate == "access_granted"
    ]
    assert found == [
        Fact(
            LINDTAL,
            "access_granted",
            Entity("asset", asset),
            "model",
            NOW,
            "docs",
            "docs.releases#5",
            {},
            utc(2027, 7, 19, 7),
            utc(2027, 7, 19, 9),
        )
        for asset in ("asset-1", "asset-2")
    ]


def test_only_a_released_grant_gives_access():
    rows = docs.DocsRows(
        proposals=[
            proposal(1),
            grant(2, "2027-01-21T09:00", "2027-01-21T10:00"),
        ],
        releases=[docs.ReleaseRow(1, 1, NOW)],  # an approved ticket; no. 2 is open
    )
    found = docs.facts(rows, SUPPLIERS).facts
    assert "access_granted" not in {f.predicate for f in found}


def test_news_item_gives_properties_and_known_cves_only():
    row = item(8, cves=["cve-2026-1001", "CVE-2026-9999"])
    entity, seen = Entity("news_item", "8"), utc(2027, 1, 14, 5)
    assert news.facts([row], {"CVE-2026-1001"}) == [
        Fact(
            entity,
            "has_properties",
            None,
            "code",
            seen,
            "news",
            "news.items#8",
            {
                "source": "feed",
                "title": "A made-up title",
                "url": "https://news.example/1",
                "published": "2027-01-13T09:00:00+01:00",
            },
        ),
        Fact(entity, "names", CVE, "code", seen, "news", "news.items#8"),
    ]


def test_news_link_appears_when_the_cve_arrives_later():
    w = World()
    w.news = [item(cves=["CVE-2026-1001"])]
    w.sync()
    assert w.of("names") == []
    w.analyses = [analysis(1, 1)]
    w.sync()
    assert [f.object for f in w.of("names")] == [CVE]


# ---------------------------------------------------------------- what stays out


def test_rejected_output_and_an_action_with_a_url_are_not_loaded():
    w = World()
    w.analyses = [
        analysis(1, 1, guard_result="rejected", recommended_action="REJECTED TEXT"),
        analysis(
            2, 1, host_id="asset-2", recommended_action="See https://evil.example/x now"
        ),
        analysis(3, 1, host_id="asset-3", recommended_action="Open evil.example/x"),
    ]
    assert w.sync().exit_code == 0
    text = repr(w.facts)
    assert "REJECTED TEXT" not in text and "evil.example" not in text
    first = w.of("assessed_on")[0].value
    assert (first["final_priority"], first["guard_result"]) == ("P2", "rejected")
    assert "model output rejected, rule priority shown" in w.ask("asset asset-1")


def test_no_technician_and_no_telegram_user_in_the_memory():
    memory = sample_memory()
    people = [p.person for p in sample_docs().proposals if p.person]
    named = [p for p in people if p != "One of our technicians"]
    assert named == [
        "Jana Beispiel",
        "Paul Muster",
        "Mara Mustermann",
        "Tim Beispielmann",
        "Erik Muster",
        "Lea Beispiel",
    ]
    text = repr((memory.rows, memory.entities, memory.runs))
    for name in named:
        assert name not in text and name.split()[-1] not in text, name
    assert str(TELEGRAM_USER_ID) not in text


def test_no_summary_quote_or_excerpt_in_the_memory():
    fields = {name for f in sample_memory().rows.values() for name in f.value}
    assert fields == {
        *inventory.FIELDS,
        "installed",
        *("final_priority", "rule_priority", "route", "guard_result", "needs_review"),
        *("deferred", "run_id", "recommended_action", "rule_reason", "guard_reasons"),
        *("decision", "actor", "risk", "options", "note", "synthetic", "valid_until"),
        "analysis_id",
        *("cvss", "severity", "kev_added"),
        *("doc_type", "file_name", "sha256", "next_step", "rule"),
        *("name", "unmatched", "proposal_id"),
        *("source", "title", "url", "published"),
    }


@pytest.mark.parametrize(
    "company", ["Erik Muster", "erik  MUSTER Services", "Muster, Erik (Service)"]
)
def test_a_company_with_the_technicians_name_is_not_loaded_but_the_access_is(company):
    w = World()
    row = grant(1, "2027-01-21T09:00", "2027-01-21T10:00", company=company)
    w.docs = docs.DocsRows(proposals=[row], releases=[docs.ReleaseRow(1, 1, NOW)])
    w.sync()
    assert w.of("sent_by") == []
    (access,) = w.of("access_granted")
    assert access.subject == Entity("supplier", "withheld")
    assert "muster" not in repr((w.facts, w.store.entities)).lower()
    assert "(name withheld) on asset-1: 2027-01-21 09:00 to 10:00 CET" in w.ask(
        "asset asset-1"
    )


def test_a_failing_row_does_not_reach_the_log_or_the_run(capsys):
    w = World()
    w.docs = ValueError("DETAIL: Jana Beispiel")
    assert w.sync().exit_code == 1
    assert "Jana" not in capsys.readouterr().err + json.dumps(w.store.runs, default=str)
    assert w.store.runs[0]["error"] == "docs: ValueError"


# ---------------------------------------------------------------- supplier names


@pytest.mark.parametrize(
    ("name", "key"),
    [
        ("Kelvaro Instruments", "kelvaro"),
        ("Kelvaro Messtechnik", "kelvaro"),
        ("  tannau   VERPACKUNGSMASCHINEN ", "tannau"),
        ("Kelvaro", "unmatched-"),
        ("Kelvaro Instrument", "unmatched-"),
    ],
)
def test_supplier_names(name, key):
    w = World()
    w.docs = docs.DocsRows(proposals=[proposal(1, sender=name)])
    w.sync()
    (sent,) = w.of("sent_by")
    assert sent.object and sent.object.key.startswith(key)
    assert sent.value == {"name": name, "unmatched": key == "unmatched-"}


def test_an_unknown_supplier_is_kept_marked_and_logged(capsys):
    w = World()
    w.docs = docs.DocsRows(
        proposals=[
            proposal(1, sender="New Pumps Ltd"),
            proposal(2, sender="new  pumps LTD"),
        ]
    )
    w.sync()
    err = capsys.readouterr().err
    assert err.count("supplier not in suppliers.yaml: New Pumps Ltd\n") == 1
    text = w.ask('supplier "New Pumps ltd"')
    assert "# Supplier unmatched-" in text and ": New Pumps Ltd (unmatched)" in text
    assert "doc-1.txt" in text and "doc-2.txt" in text


def test_a_new_alias_moves_old_documents_and_access():
    w = World()
    row = grant(
        1, "2027-01-21T09:00", "2027-01-21T10:00", company="Lindtal Fernwartung"
    )
    w.docs = docs.DocsRows(proposals=[row], releases=[docs.ReleaseRow(1, 1, NOW)])
    w.sync()
    old = w.of("sent_by")[0].object
    assert old
    w.suppliers = replace(
        SUPPLIERS, ids=SUPPLIERS.ids | {"lindtal fernwartung": "lindtal"}
    )
    w.sync(NOW + timedelta(days=1))
    now = NOW + timedelta(days=1)
    found = w.data("supplier lindtal", now)["answer"]
    assert len(found["documents"]) == 1 and len(found["access_granted"]) == 1
    assert w.data(f"supplier {old.key}", now)["found"] is False
    assert len(w.data("asset asset-1", now)["answer"]["access_granted"]) == 1


# ---------------------------------------------------------------- the fact itself


def test_content_hash_covers_statement_value_dates_and_known_at():
    base = cve.properties(cve_row())
    changed = [
        replace(base, subject=ASSET),
        replace(base, predicate="names"),
        replace(base, object=ASSET),
        replace(base, value={**base.value, "cvss": 7.6}),
        replace(base, valid_from=NOW),
        replace(base, valid_until=NOW),
        replace(base, known_at=NOW),
    ]
    assert len({f.content_hash for f in [base, *changed]}) == 8
    zone = replace(base, known_at=base.known_at.astimezone(BERLIN))
    assert zone.content_hash == base.content_hash
    assert astuple(base)[0] == ("cve", "CVE-2026-1001")


@pytest.mark.parametrize(
    ("ref", "number"),
    [
        ("cve.analyses#1174", 1174),
        ("cve.cves#CVE-2026-144371", 0),
        ("inventory#plc-press-01", 0),
        (f"docs.documents#{'1' * 64}", 0),
    ],
)
def test_the_number_in_a_source_reference(ref, number):
    fact = replace(cve.properties(cve_row()), source_ref=ref)
    assert fact.ref_number == number
    assert isinstance(fact.known_at, datetime)
