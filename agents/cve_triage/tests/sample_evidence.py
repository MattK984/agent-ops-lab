"""The sample evidence pack of docs/cve-triage/sample-evidence-pack.md: a made-up case on fw-ot-01, without a database.

uv run python tests/sample_evidence.py          > ../../docs/cve-triage/sample-evidence-pack.md
uv run python tests/sample_evidence.py --json   # the JSON it is made from
"""

import hashlib
import json
import sys
from dataclasses import replace
from datetime import date

from evidence_support import played, signed
from test_decision_cases import CVE

from cve_triage import evidence

ASSET = "fw-ot-01"
STEPS = [
    {"day": date(2027, 1, 11), "do": "found", "score": 7.2, "priority": "P2"},
    {"day": date(2027, 1, 12), "do": "accept", "until": date(2027, 2, 12)},
    {"day": date(2027, 1, 28), "do": "changed", "kev": True},
    {"day": date(2027, 1, 28), "do": "assessed", "priority": "P1"},
    {"day": date(2027, 1, 29), "do": "revoke"},
    {"day": date(2027, 1, 30), "do": "accept", "until": date(2027, 3, 20)},
    {"day": date(2027, 2, 3), "do": "changed", "score": 8.1},
    {"day": date(2027, 2, 3), "do": "assessed", "priority": "P1"},
]
TEXT = {
    "options": ["Patch now: needs a plant stop", "Wait for the March window"],
    "risk": "An attacker in the OT management network could take over the firewall",
    "synthetic": True,
}


def sample():
    """Accepted, revoked, accepted again. Then the score went up, and the last record is not signed yet."""
    steps = [{**s, "control": 1} if s["do"] == "accept" else s for s in STEPS]
    facts = played(ASSET, steps, date(2027, 2, 4), more=TEXT)
    assert facts.cve_id == CVE and facts.ledger is not None
    return replace(facts, signatures=signed(facts.ledger, 1, 2))


def sample_json() -> bytes:
    return evidence.as_json(evidence.build(sample(), evidence.REGISTER.read_bytes()))


def sample_markdown() -> str:
    data = sample_json()
    return evidence.render(json.loads(data), hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    out = sample_json().decode() if "--json" in sys.argv else sample_markdown()
    sys.stdout.write(out)
