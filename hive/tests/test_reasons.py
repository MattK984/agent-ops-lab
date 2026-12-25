"""Why a finding is urgent (PROJ-18): the reasons that code wrote, from the sync to the answers."""

import json
from datetime import date

import pytest
from helpers import World, analysis, cve_row, event, run_ask, utc
from mcp_helpers import Lines, in_memory, opened, over_http, running, text_of, tools
from sample_hive import (
    NOW,
    QUESTIONS,
    _analysis,
    sample_memory,
    seed_rows,
    sync,
)
from sample_mcp import CALLS
from test_mcp_tools import as_call

from hive.facts import Entity, Fact
from hive.mcp_tools import MAX_ANSWER
from hive.memory import MemoryStore
from hive.sources import cve

CONTROL = "ESXi and iDRAC management reachable only from the OT admin jump host"
SINCE = "changes --since 2026-01-01T00:00Z"
NO_REASON = "  - why: no reason is stored for this assessment"
P1 = "Open P1, known exploited first"


@pytest.fixture(scope="module")
def memory():
    return sample_memory()


def ask(memory, question):
    code, text = run_ask(memory, question)
    assert code == 0
    return text


def data(memory, question):
    return json.loads(ask(memory, question + " --json"))


def section(text, title):
    return text.split(f"\n## {title}\n")[1].split("\n## ")[0].strip().splitlines()


def why(text):
    return [x for x in text.splitlines() if x.startswith("  - why: ")]


def world(*analyses, **changed):
    w = World()
    w.analyses = list(analyses)
    for name, value in changed.items():
        setattr(w, name, value)
    assert w.sync().exit_code == 0
    return w


# ---------------------------------------------------------------- the fact


def test_an_analysis_gives_its_reason():
    assert cve.priority_reason(analysis(7, 3)) == Fact(
        Entity("cve", "CVE-2026-1001"),
        "priority_reason",
        Entity("asset", "asset-1"),
        "code",
        utc(2027, 1, 10, 6, 7),
        "cve",
        "cve.analyses#7",
        {"rule_reason": "CVSS 7.5 >= 7.0", "guard_reasons": ["agrees with rule floor"]},
    )


@pytest.mark.parametrize(
    ("stored", "kept"),
    [
        ("no usable model output (SECRET)", "no usable model output"),
        (
            "identity mismatch: model answered for SECRET\n/ b, expected c / d",
            "identity mismatch",
        ),
        ("invalid priority 'SECRET'", "invalid priority"),
        (
            "mentions CVE ids that are not in the evidence: CVE-2026-SECRET",
            "mentions CVE ids that are not in the evidence",
        ),
        ("rule priority P2 stands", "rule priority P2 stands"),
        ("empty rationale", "empty rationale"),
    ],
)
def test_a_rejected_answer_gives_only_the_kind_of_the_problem(stored, kept):
    w = world(analysis(1, 1, guard_result="rejected", guard_reasons=[stored]))
    (fact,) = w.of("priority_reason")
    assert fact.value["guard_reasons"] == [kept]
    assert why(w.ask("asset asset-1")) == [
        f"  - why: rule P2: CVSS 7.5 \\>= 7.0; guard: {kept} [cve.analyses#1, source]"
    ]


@pytest.mark.parametrize(
    ("result", "stored", "kept"),
    [
        (
            "corrected",
            "cited control 'SECRET\nis it' is not listed for asset-1",
            "cited control is not listed for this asset",
        ),
        (
            "passed",
            "cited_fields not in the input: SECRET, purpose",
            "cited_fields not in the input",
        ),
    ],
)
def test_text_that_the_guard_quotes_from_the_model_is_not_stored(result, stored, kept):
    reasons = [stored, "reset to rule priority P2"]
    w = world(analysis(1, 1, guard_result=result, guard_reasons=reasons))
    (fact,) = w.of("priority_reason")
    assert fact.value["guard_reasons"] == [kept, "reset to rule priority P2"]
    for question in ("asset asset-1", "cve CVE-2026-1001", SINCE):
        assert "SECRET" not in w.ask(question) + w.ask(question + " --json")


@pytest.mark.parametrize("value", [None, "", "  ", 9.1, True, ["CVSS"], {"a": "b"}])
def test_an_unusable_rule_reason_gives_no_fact_and_does_not_stop_the_sync(value):
    w = world(analysis(1, 1, rule_reason=value), analysis(2, 1, host_id="asset-2"))
    assert [f.source_ref for f in w.of("priority_reason")] == ["cve.analyses#2"]
    assert why(w.ask("asset asset-1")) == [NO_REASON]
    (found,) = w.data("asset asset-1")["answer"]["findings"]["list"]
    assert (found["reason"], found["reason_hidden"]) == (None, False)


@pytest.mark.parametrize(
    ("value", "kept"),
    [
        (None, []),
        ("agrees", []),
        ({"a": "b"}, []),
        ([], []),
        ([1, None, "kept", ["x"]], ["kept"]),
    ],
)
def test_unusable_guard_reasons_are_dropped(value, kept):
    w = world(analysis(1, 1, guard_reasons=value))
    (fact,) = w.of("priority_reason")
    assert fact.value["guard_reasons"] == kept
    guard = "; guard: kept" if kept else ""
    assert why(w.ask("asset asset-1")) == [
        f"  - why: rule P2: CVSS 7.5 \\>= 7.0{guard} [cve.analyses#1, source]"
    ]


# ---------------------------------------------------------------- the sync


def test_the_first_sync_adds_one_reason_per_analysis_the_second_none():
    store = MemoryStore()
    assert sync(store).sources["cve"].new["priority_reason"] == 1250
    assert sync(store).sources["cve"].new == {}


def _without_reasons(value):
    if isinstance(value, dict):
        return {
            k: _without_reasons(v)
            for k, v in value.items()
            if k not in ("reason", "reason_hidden")
        }
    return [_without_reasons(v) for v in value] if isinstance(value, list) else value


def test_a_memory_from_before_gets_the_reasons_and_keeps_its_facts(memory):
    """Filled by the version before this job: the same facts, only without reasons."""
    old = MemoryStore()
    for i, f in enumerate(
        (f for f in memory.rows.values() if f.predicate != "priority_reason"), 1
    ):
        old.save([f], {}, NOW)
        assert old.rows[i] == f
    rows = dict(old.rows)
    questions = [q for q in QUESTIONS if "--tier" not in q][:-1]
    before = [data(old, q) for q in questions]
    assert why(ask(old, "cve CVE-2025-22226")) == [NO_REASON]

    result = sync(old)
    assert result.exit_code == 0
    assert result.sources["cve"].new == {"priority_reason": 1250}
    assert {i: f for i, f in old.rows.items() if i in rows} == rows
    assert {i: f.content_hash for i, f in rows.items()} == {
        i: old.rows[i].content_hash for i in rows
    }
    for question, answer in zip(questions, before):
        after = _without_reasons(data(old, question))["answer"]
        assert after == _without_reasons(answer)["answer"], question


# ---------------------------------------------------------------- Appendix A, no. 4 to 7


def test_4_why_is_it_a_p1(memory):
    assert why(ask(memory, "cve CVE-2025-22226")) == [
        (
            "  - why: rule P1: CVE is in CISA KEV (known exploited); guard: agrees with rule floor "
            "[cve.analyses#1174, source]"
        )
    ]


def test_5_the_reason_of_that_time(memory):
    text = ask(memory, "cve CVE-2025-22226 --as-of 2026-12-22T13:00Z")
    assert "- P2 CVE-2025-22226 on srv-virt-01, open (rule P1, " in text
    assert why(text) == [
        (
            "  - why: rule P1: CVE is in CISA KEV (known exploited); guard: lowered one level citing "
            f"control: {CONTROL}; lowered by the model from P1, its reasoning is not in the memory (the "
            "dashboard shows it for the latest assessment; state and history: "
            "`python -m cve_triage.explain CVE-2025-22226 srv-virt-01`) [cve.analyses#254, source]"
        )
    ]


def test_6_a_lowering_that_the_guard_reset_is_neither(memory):
    assert why(ask(memory, "cve CVE-2024-5535")) == [
        (
            "  - why: rule P1: CVSS 9.1 \\>= 9.0 on a critical internal host (zone=restricted, "
            "criticality=critical); guard: lowered without citing a compensating control; reset to rule "
            "priority P1 [cve.analyses#220, source]"
        )
    ]


def test_7_raised_by_the_model(memory):
    assert why(ask(memory, "cve CVE-2025-57740")) == [
        (
            "  - why: rule P2: CVSS 8.8 \\>= 7.0 on a internet-facing host (zone=dmz, "
            "criticality=critical); guard: raised above rule floor; raised by the model from P2, its "
            "reasoning is not in the memory (the dashboard shows it for the latest assessment; state and "
            "history: `python -m cve_triage.explain CVE-2025-57740 fw-ot-01`) [cve.analyses#292, source]"
        )
    ]


# ---------------------------------------------------------------- which reason, and where


def test_every_shown_open_p1_and_p2_has_the_reason_of_its_own_row(memory):
    for asset in (a["asset"] for a in data(memory, "overview")["answer"]["assets"]):
        lines = section(ask(memory, f"asset {asset}"), "Findings")
        for line, below in zip(lines, [*lines[1:], ""]):
            if line.startswith("- P"):
                urgent = line[2:4] in ("P1", "P2") and " open (" in line
                assert below.startswith("  - why: rule P") == urgent, line
                if urgent:
                    row = line.rsplit("[", 1)[1].split(",")[0]
                    assert below.endswith(f"[{row}, source]")
        for found in data(memory, f"asset {asset}")["answer"]["findings"]["list"]:
            assert found["reason"]["source"] == found["source"]
            assert found["reason"]["predicate"] == "priority_reason"


def test_the_reason_of_another_assessment_is_never_used():
    w = world(
        analysis(1, 1, rule_reason="OLD REASON"),
        analysis(2, 2, final_priority="P1", rule_reason=None),
    )
    text = w.ask("asset asset-1")
    assert why(text) == [NO_REASON] and "OLD REASON" not in text
    before = w.ask("asset asset-1 --as-of 2027-01-10T06:01Z")
    assert why(before) == [
        "  - why: rule P2: OLD REASON; guard: agrees with rule floor [cve.analyses#1, source]"
    ]
    # P1 first; each line keeps its own
    changes = why(w.ask(SINCE))
    assert changes[0] == NO_REASON and "OLD REASON" in changes[1]


def test_p3_p4_and_retired_ones_show_it_only_in_json():
    w = world(
        analysis(1, 1, final_priority="P3"),
        analysis(2, 1, host_id="asset-2", final_priority="P4"),
        analysis(3, 1, host_id="asset-3", final_priority="P1"),
        events=[event(1, "retired", "not_affected", run_id=2, host_id="asset-3")],
    )
    assert why(w.ask("cve CVE-2026-1001")) == []
    found = w.data("cve CVE-2026-1001")["answer"]["findings"]["list"]
    assert [(f["state"], f["reason"]["source"]) for f in found] == [
        ("open", "cve.analyses#1"),
        ("open", "cve.analyses#2"),
        ("retired", "cve.analyses#3"),
    ]
    assert found[0]["reason"] | {"known_at": ""} == {
        "predicate": "priority_reason",
        "subject": {"kind": "cve", "key": "CVE-2026-1001"},
        "object": {"kind": "asset", "key": "asset-1"},
        "value": {
            "rule_reason": "CVSS 7.5 >= 7.0",
            "guard_reasons": ["agrees with rule floor"],
        },
        "untrusted_text": {},
        "origin": "code",
        "tier": "source",
        "source": "cve.analyses#1",
        "known_at": "",
        "valid_from": None,
        "valid_until": None,
    }


def test_a_clamped_lowering_names_no_control():
    w = world(
        analysis(
            1,
            1,
            rule_priority="P1",
            final_priority="P2",
            guard_result="corrected",
            guard_reasons=["lowered P1 -> P4 exceeds one level", "clamped to P2"],
        )
    )
    (line,) = why(w.ask("asset asset-1"))
    assert line.startswith(
        "  - why: rule P1: CVSS 7.5 \\>= 7.0; guard: lowered P1 -\\> P4 exceeds one level; clamped "
        "to P2; lowered by the model from P1, its reasoning is not in the memory ("
    )
    assert "control" not in line


def test_reasons_are_printed_inert():
    evil = "zone=<b>x</b>\n# [a](https://evil.example/x)"
    w = world(analysis(1, 1, rule_reason=evil, guard_reasons=[evil]))
    shown = r"zone=\<b\>x\</b\> \# \[a\](https:\//evil.example/x)"
    for question in ("asset asset-1", "cve CVE-2026-1001", SINCE):
        (line,) = why(w.ask(question))
        assert line == (
            f"  - why: rule P2: {shown}; guard: {shown} [cve.analyses#1, source]"
        )


# ---------------------------------------------------------------- tiers


def test_the_reason_is_source_and_the_filter_counts_it():
    w = world(analysis(1, 1))
    (found,) = w.data("asset asset-1")["answer"]["findings"]["list"]
    assert (found["tier"], found["reason"]["tier"]) == ("unconfirmed", "source")

    question = "asset asset-1 --tier unconfirmed"
    text = w.ask(question)
    assert "- P2 CVE-2026-1001 on asset-1" in text and "why" not in text
    assert "Only unconfirmed facts. Hidden: 1.\n" in text
    (found,) = w.data(question)["answer"]["findings"]["list"]
    assert (found["reason"], found["reason_hidden"]) == (None, True)

    text = w.ask("asset asset-1 --tier source,approved")
    assert "why" not in text and "CVSS 7.5" not in text
    assert "Hidden: 1, and 1 more that depend on a hidden one.\n" in text


# ---------------------------------------------------------------- changes


def test_changes_show_the_reason_with_its_assessment():
    w = world(analysis(1, 1, final_priority="P1"), analysis(2, 1, host_id="asset-2"))
    text = w.ask(SINCE)
    assert section(text, "New facts")[:1] == [
        "2 assessed on, assessments: 1 P1, 1 P2, 0 P3, 0 P4"
    ]
    lines = [x for x in text.splitlines() if x.lstrip().startswith("- ")]
    assert lines[1] == (
        "  - why: rule P2: CVSS 7.5 \\>= 7.0; guard: agrees with rule floor; raised by the model "
        "from P2, its reasoning is not in the memory [cve.analyses#1, source]"
    )
    assert len(lines) == 4 and lines[3].endswith("[cve.analyses#2, source]")
    facts = w.data(SINCE)["answer"]["facts"]
    assert [(f["predicate"], f["reason"]["source"]) for f in facts] == [
        ("assessed_on", "cve.analyses#1"),
        ("assessed_on", "cve.analyses#2"),
    ]


@pytest.mark.parametrize(
    ("tiers", "hidden", "shown"),
    [
        ("source", {"facts": 1, "depending": 1}, 0),
        ("unconfirmed", {"facts": 1, "depending": 0}, 1),
        ("approved", {"facts": 2, "depending": 0}, 0),
    ],
)
def test_changes_count_what_is_hidden(tiers, hidden, shown):
    w = world(analysis(1, 1))
    found = w.data(f"{SINCE} --tier {tiers}")
    assert found["hidden"] == hidden and len(found["answer"]["facts"]) == shown
    assert "why" not in w.ask(f"{SINCE} --tier {tiers}")


# ---------------------------------------------------------------- overview


def test_the_first_lines_of_the_sample(memory):
    lines = section(ask(memory, "overview"), P1)
    expected = [
        ("CVE-2026-145705 on bkp-01", "2026-12-16"),
        ("CVE-2026-145705 on scada-01", "2026-12-16"),
        ("CVE-2026-105519 on bkp-01", "2026-12-10"),
        ("CVE-2026-105519 on scada-01", "2026-12-10"),
        ("CVE-2026-111497 on scada-01", "2026-10-27"),
    ]
    for line, (pair, day) in zip(lines, expected):
        assert line.startswith(f"- {pair}: ") and f"KEV since {day} [" in line
    assert [", in CISA KEV since " in x for x in lines[:30]] == [True] * 16 + [
        False
    ] * 14


def test_the_json_has_the_same_order_and_the_counts(memory):
    answer = data(memory, "overview")["answer"]
    listed = answer["open_p1"]
    kev = [i["properties"]["value"]["kev_added"] for i in listed]
    assert len(listed) == 65 and None not in kev[:16] and set(kev[16:]) == {None}
    assert kev[:16] == sorted(kev[:16], reverse=True)
    scores = [i["properties"]["value"]["cvss"] for i in listed[16:]]
    assert scores == sorted(scores, reverse=True)
    assert answer["p1"] == {
        "in_kev": 16,
        "kev_not_known_or_hidden": 0,
        "raised_by_model": 26,
    }
    shown = section(ask(memory, "overview"), P1)[:30]
    assert [x[2:].split(":")[0] for x in shown] == [
        f"{i['subject']['key']} on {i['object']['key']}" for i in listed[:30]
    ]


def test_order_and_ties():
    p1 = {"final_priority": "P1"}
    ids = {n: f"CVE-2026-100{n}" for n in range(1, 9)}
    at = utc(2027, 1, 10, 6)
    w = world(
        # no. 8 has no properties at all
        analysis(1, 1, cve_id=ids[8], created_at=utc(2027, 1, 12), **p1),
        analysis(2, 1, cve_id=ids[1], created_at=at, **p1),  # no score
        analysis(3, 1, cve_id=ids[2], created_at=at, **p1),  # 7.0
        analysis(4, 1, cve_id=ids[3], created_at=at, **p1),  # 9.0, older
        analysis(5, 1, cve_id=ids[4], created_at=utc(2027, 1, 11), **p1),  # 9.0, newer
        analysis(6, 1, cve_id=ids[5], created_at=at, **p1),  # KEV, older date
        analysis(7, 1, cve_id=ids[6], created_at=at, **p1),  # KEV, newer date, 5.0
        analysis(9, 1, cve_id=ids[7], created_at=at, host_id="b", **p1),
        analysis(10, 1, cve_id=ids[7], created_at=at, host_id="a", **p1),  # 6.0
        cves=[
            cve_row(None, cve_id=ids[1]),
            cve_row(7.0, cve_id=ids[2]),
            cve_row(9.0, cve_id=ids[3]),
            cve_row(9.0, cve_id=ids[4]),
            cve_row(9.9, cve_id=ids[5], kev_added=date(2026, 5, 1)),
            cve_row(5.0, cve_id=ids[6], kev_added=date(2026, 6, 1)),
            cve_row(6.0, cve_id=ids[7], kev_added=date(2026, 6, 1)),
        ],
    )
    lines = section(w.ask("overview"), P1)
    assert [x.split(" on ")[0][-1] + x.split(" on ")[1][0] for x in lines] == [
        *("7a", "7b", "6a", "5a"),
        *("4a", "3a", "2a", "1a", "8a"),
    ]
    assert lines[7].startswith(
        f"- {ids[1]} on asset-1: no CVSS score, not in CISA KEV [cve.cves#{ids[1]}, source]; "
        "raised to P1 by the model from P2, guard passed ["
    )
    assert lines[8] == (
        f"- {ids[8]} on asset-1: CVSS and KEV not known at that time; raised to P1 by the model from "
        "P2, guard passed [cve.analyses#1, unconfirmed]"
    )
    assert section(w.ask("overview"), "Open findings")[2] == (
        "4 of 9 open P1 are in CISA KEV; KEV date not known or hidden for 1 of 9 open P1; 9 were "
        "raised to P1 by the model"
    )


def test_a_hidden_kev_date_never_reads_as_not_in_kev(memory):
    text = ask(memory, "overview --tier unconfirmed")
    lines = section(text, P1)[:30]
    assert all(": CVSS and KEV hidden; " in x for x in lines)
    assert "not in CISA KEV" not in text and "are in CISA KEV" not in text
    assert (
        "\nKEV date not known or hidden for 64 of 64 open P1; 26 were raised " in text
    )
    # by time and ids alone: the first place would say that a hidden date exists
    listed = data(memory, "overview --tier unconfirmed")["answer"]["open_p1"]
    assert {(i["properties"], i["properties_hidden"]) for i in listed} == {(None, True)}
    order = [i["known_at"] for i in listed]
    assert order == sorted(order, reverse=True)


def test_the_values_are_those_known_at_that_time():
    w = world(analysis(1, 1, final_priority="P1"), cves=[cve_row(7.5)])
    changed = cve_row(9.8, kev_added=date(2027, 1, 19), updated_at=utc(2027, 1, 19))
    w.cves = [changed]
    w.sync()
    assert "CVSS 9.8, in CISA KEV since 2027-01-19" in w.ask("overview")
    before = w.ask("overview --as-of 2027-01-18T00:00Z")
    assert "CVSS 7.5, not in CISA KEV" in before and "9.8" not in before
    early = w.ask("overview --as-of 2027-01-10T06:01Z")
    assert "\n0 of 1 open P1 are in CISA KEV; 1 were raised to P1 by the model" in early


def test_review_and_deferred_are_kept_in_the_overview():
    w = world(
        analysis(
            1,
            1,
            final_priority="P1",
            rule_priority="P1",
            guard_result="rejected",
            needs_review=True,
            deferred=True,
        ),
        cves=[cve_row()],
    )
    assert section(w.ask("overview"), P1) == [
        (
            "- CVE-2026-1001 on asset-1: CVSS 7.5, not in CISA KEV [cve.cves#CVE-2026-1001, source]; P1 "
            "by the rule, model output rejected, rule priority shown, needs review, deferred "
            "[cve.analyses#1, unconfirmed]"
        )
    ]


# ---------------------------------------------------------------- MCP


def test_no_answer_is_over_the_limit(memory):
    server = tools(lambda: opened(memory), Lines()).server()
    assets = [a["asset"] for a in data(memory, "overview")["answer"]["assets"]]
    assert len(assets) == 15
    sizes = {
        a: len(text_of(in_memory(server, "about_asset", {"asset_id": a})))
        for a in assets
    }
    assert max(sizes, key=sizes.__getitem__) == "fw-ot-01"
    assert 20_000 < sizes["fw-ot-01"] < MAX_ANSWER
    with running(tools(lambda: opened(memory), Lines())) as url:
        calls = [*CALLS, *(as_call(q) for q in QUESTIONS)]
        answers = [text_of(r) for r in over_http(url, calls)[1]]
    assert len(answers) == 18
    assert all(len(a) < MAX_ANSWER and "answer was cut" not in a for a in answers)


# ---------------------------------------------------------------- nothing the model wrote

MARKERS = {
    "rejected_output": {"rationale": "QX-REJECTED"},
    "model_error": "QX-ERROR",
    "cited_fields": ["QX-FIELD"],
    "compensating_control": "QX-CONTROL",
}


def test_no_text_of_the_model_reaches_an_answer():
    """Rows as the CVE agent stores them, read as the sample is."""
    reasons = {
        "rejected": [
            "no usable model output (QX-ERROR)",
            "identity mismatch: model answered for QX-ID / QX-ID, expected a / b",
            "invalid priority 'QX-PRIORITY'",
            "mentions CVE ids that are not in the evidence: QX-CVE",
        ],
        "corrected": ["cited control 'QX-CONTROL' is not listed for asset-1"],
        "passed": ["cited_fields not in the input: QX-FIELD"],
    }
    base = next(r for r in seed_rows()["analyses"] if r["id"] == 1174)
    rows = [
        base
        | {
            "id": n,
            "host_id": f"asset-{n}",
            "guard_result": result,
            "rationale": "QX-RATIONALE",
            "evidence": base["evidence"] | MARKERS | {"guard_reasons": texts},
        }
        for n, (result, texts) in enumerate(reasons.items(), 1)
    ]
    w = world(*(_analysis(r) for r in rows))
    assert "QX-" not in repr(w.facts)
    for question in (
        "overview",
        "cve CVE-2025-22226",
        *(f"asset asset-{n}" for n in (1, 2, 3)),
        SINCE,
    ):
        assert "QX-" not in w.ask(question) + w.ask(question + " --json")


def test_no_rationale_of_the_sample_is_in_an_answer(memory):
    written = {
        r["rationale"] for r in seed_rows()["analyses"] if r["model"] != "rule-only"
    }
    assert len(written) > 170
    assets = [a["asset"] for a in data(memory, "overview")["answer"]["assets"]]
    text = " ".join(
        ask(memory, f"{q} --json")
        for q in ("overview", SINCE, *map("asset {}".format, assets))
    )
    assert not [r for r in written if json.dumps(r)[1:-1] in text]


def test_explain_is_named_for_state_and_history_only(memory):
    lines = [x for x in why(ask(memory, "asset fw-ot-01")) if "explain" in x]
    assert len(lines) == 10
    for x in lines:
        assert (
            "its reasoning is not in the memory (the dashboard shows it for the latest assessment; "
            "state and history: `python -m cve_triage.explain CVE-"
        ) in x
