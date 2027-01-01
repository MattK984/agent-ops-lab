"""The control register (Q-2.7-03): complete, checked by a person, and without a claim that a requirement is met."""

import re
from datetime import date
from pathlib import Path
from typing import Any

import yaml

from cve_triage import explain

TEXT = Path(explain.__file__).with_name("controls.yaml").read_text("utf-8")
R: dict[str, Any] = yaml.safe_load(TEXT)
REFERENCES = [(c["id"], r) for c in R["controls"] for r in c["references"]]


def test_three_controls_22_references_and_seven_tests():
    assert [c["id"] for c in R["controls"]] == ["C-15", "C-03", "C-07"]
    assert len(REFERENCES) == 22
    assert [t["id"] for t in R["tests"]] == [
        *("T-15-01", "T-15-02", "T-15-03", "T-03-01", "T-03-02", "T-07-01", "T-07-02")
    ]
    # every test belongs to exactly one control
    used = [t for c in R["controls"] for t in c["tests"]]
    assert used == [t["id"] for t in R["tests"]]


def test_a_person_checked_it():
    assert R["version"] == 1
    assert R["reviewed_by"] == "maintainer"
    assert R["reviewed_on"] == date(2027, 1, 1)


def test_every_control_and_test_is_complete():
    for c in R["controls"]:
        for key in ("name", "goal", "scope", "owner_role", "gap"):
            assert c[key].strip(), (c["id"], key)
    for t in R["tests"]:
        for key in ("name", "passed", "failed", "missing"):
            assert t[key].strip(), (t["id"], key)


def test_every_reference_names_its_edition_its_reason_and_its_gap():
    for control, r in REFERENCES:
        where = (control, r["ref"])
        assert r["edition"] in R["editions"], where
        assert r["relation"] in ("direct", "supporting"), where
        assert r["basis"] in ("full_text", "summary", "title_only"), where
        assert r["why"].strip() and r["gap"].strip(), where
    refs = [(control, r["edition"], r["ref"]) for control, r in REFERENCES]
    assert len(set(refs)) == len(refs)


def test_bsi_references_name_the_grundschutz_successor_or_say_there_is_none():
    for control, r in REFERENCES:
        where = (control, r["ref"])
        assert ("successor" in r) == (r["edition"] == "bsi_2023"), where
        assert ("level" in r) == (r["edition"] == "bsi_2023"), where
        for s in r.get("successor", []):
            assert s["source"] in ("bsi_draft", "own"), where


def test_iec_text_was_not_read_and_the_register_says_so():
    for control, r in REFERENCES:
        if r["edition"] in ("iec_2_1", "iec_3_3"):
            assert r["basis"] == "title_only" and r["title"], (control, r["ref"])


def test_no_score_and_no_claim_of_conformity():
    assert not re.search(
        r"%|\bcompliant\b|\bcertified\b|\bconform", TEXT, re.IGNORECASE
    )
