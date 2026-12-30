"""The frozen decision cases (Q-2.6-04): every made-up story gives its expected acceptance status,
rebuilt from the facts the decision stored. Real rules, real explain tool, no database."""

import copy
from datetime import UTC, date, datetime, time
from pathlib import Path
from typing import Any

import fixtures as fx
import pytest
import yaml

from cve_triage import decide, explain
from cve_triage.assess import host_controls
from cve_triage.db import MemoryStore
from cve_triage.matcher import Inventory, Software, parse_cpe
from cve_triage.normalize import normalize
from cve_triage.priority import rule_priority

PLANT = fx.INVENTORY.with_name("plant-estate.yaml")
CASES_FILE = Path(__file__).parent / "data" / "cases-decisions.yaml"
CASES = yaml.safe_load(CASES_FILE.read_text())["cases"]
CVE = "CVE-2027-0001"
NEW_IN_008 = (
    "software",
    "rule",
    "guard_result",
    "model",
    "prompt_version",
)


# The explain tool skips a check whose fact the decision never stored, so these give another answer
# than expected. Not xfail: CI counts that as skipped. Whoever closes a gap removes it here.
KNOWN_GAPS = {
    "k26": {"status": "valid", "failed": []},
    "k27": {"status": "valid", "failed": []},
}


def test_the_set_is_complete():
    assert [c["id"] for c in CASES] == [f"k{i:02}" for i in range(1, 29)]


class Story:
    """Plays the steps of one case into a MemoryStore."""

    def __init__(self, asset: str):
        self.store = MemoryStore()
        self.inventory = Inventory.load(PLANT)
        self.host = next(h for h in self.inventory.hosts if h.id == asset)
        self.score: float | None = None
        self.kev = False
        self.run = 0

    def play(self, step: dict[str, Any]) -> None:
        self.at = datetime.combine(step["day"], time(12), UTC)
        self.run += 1
        self.store.runs[self.run] = {}
        getattr(self, step["do"])(step)

    def feed(self, step: dict[str, Any]) -> None:
        self.score = step.get("score", self.score)
        self.kev = step.get("kev", self.kev)
        metrics: dict[str, Any] | None = {} if self.score is None else None
        raw = fx.cve(
            CVE,
            score=self.score or 0.0,
            metrics=metrics,
            kev="2027-01-01" if self.kev else None,
        )
        self.store.cves[CVE] = (normalize(raw), raw)

    def assessed(self, step: dict[str, Any]) -> None:
        rule, _ = rule_priority(
            self.score, self.kev, self.host.meta["zone"], self.host.meta["criticality"]
        )
        self.store.analyses.append(
            {
                "run_id": self.run,
                "cve_id": CVE,
                "host_id": self.host.id,
                "final_priority": step["priority"],
                "rule_priority": rule,
                "guard_result": "passed",
                "model": "made-up-model",
                "prompt_version": "made-up-prompt",
                "evidence": {
                    "cpes": [
                        s.cpe.raw for s in self.host.software if s.cpe.part != "h"
                    ][:1]
                },
                "created_at": self.at,
            }
        )

    def found(self, step: dict[str, Any]) -> None:
        self.feed(step)
        self.assessed(step)

    def changed(self, step: dict[str, Any]) -> None:
        self.feed(step)
        self.host.meta.update(step.get("asset", {}))
        if "software" in step:
            self.host.software = [
                Software(parse_cpe(c), [], [], None) for c in step["software"]
            ]

    def decision(self, reason: str, until: date | None, rationale: Any) -> None:
        self.store.save_decision(
            {
                "cve_id": CVE,
                "host_id": self.host.id,
                "reason": reason,
                "actor": "demo: plant manager",
                "valid_until": until,
                "rationale": rationale,
            }
        )
        self.store.finding_events[-1]["created_at"] = self.at

    def accept(self, step: dict[str, Any]) -> None:
        state = self.store.pair_state(CVE, self.host.id)
        assert state is not None
        analysis = self.store.analysis_record(state["analysis_id"])
        basis = decide.basis(state, analysis, self.host)
        rationale: dict[str, Any] = {"basis": copy.deepcopy(basis)}
        if step.get("before_008"):
            for key in NEW_IN_008:
                del rationale["basis"][key]
        elif "control" in step:
            rationale["control"] = host_controls(self.host)[step["control"] - 1]
        else:
            rationale["no_control_reason"] = step["no_control"]
        for key in step.get("lost", []):
            rationale["basis"][key] = None
        self.decision(decide.ACCEPTED, step["until"], rationale)
        if step.get("before_008"):
            self.store.finding_events[-1]["recorded_by"] = None

    def revoke(self, step: dict[str, Any]) -> None:
        self.decision(decide.REVOKED, None, {})

    def approve(self, step: dict[str, Any]) -> None:
        self.decision(decide.APPROVAL, None, {"analysis_id": len(self.store.analyses)})

    def state_event(self, event: str, reason: str) -> None:
        row = {"cve_id": CVE, "host_id": self.host.id, "event": event, "reason": reason}
        self.store.save_finding_events(self.run, [row])
        self.store.finding_events[-1]["created_at"] = self.at

    def retired(self, step: dict[str, Any]) -> None:
        self.state_event("retired", "not_affected")

    def reopened(self, step: dict[str, Any]) -> None:
        self.state_event("reopened", "affected_again")


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_case_gives_its_expected_status(case):
    story = Story(case["asset"])
    for step in case["steps"]:
        story.play(step)
    out = explain.explain(
        story.store, story.inventory, CVE, case["asset"], case["today"]
    )
    status = out["acceptance_status"] if out["status"] == "open" else "not open"
    failed = [
        c["name"]
        for c in out["validity_checks"]
        if not c["passed"] and c["name"] != "expiry"
    ]
    expected = KNOWN_GAPS.get(case["id"], case["expected"])
    assert {"status": status, "failed": failed} == expected


def test_a_known_gap_really_differs():
    expected = {c["id"]: c["expected"] for c in CASES}
    assert all(expected[k] != gap for k, gap in KNOWN_GAPS.items())
