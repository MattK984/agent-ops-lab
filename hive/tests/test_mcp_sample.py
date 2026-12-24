"""Appendix A of the spec (PROJ-17), through the sample script."""

import subprocess
import sys

import pytest
from mcp_helpers import CHAT
from sample_hive import HERE


@pytest.fixture(scope="module")
def answers():
    done = subprocess.run(
        [sys.executable, str(HERE / "sample_mcp.py")],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert (done.returncode, done.stderr) == (0, "")
    assert CHAT not in done.stdout
    return done.stdout.split("\n===== ")


@pytest.mark.parametrize(
    ("number", "parts"),
    [
        (
            1,
            [
                "65 P1, 403 P2, 760 P3, 19 P4 open; 15 assets",
                "- fw-ot-01: ",
                ": 18 P1, 11 P2, ",
                ": 11 P1, 24 P2, ",
                ": 10 P1, 307 P2, ",
                ": 10 P1, 1 P2, ",
            ],
        ),
        (
            2,
            [
                "\n10 P1, 1 P2, 6 P3, 1 P4 open\n",
                "- d03.txt: advisory",
                "sent by Lindtal Remote Services",
            ],
        ),
        (3, ["- P2 CVE-2025-22226 on srv-virt-01, open ", "[cve.analyses#254, "]),
        (4, ["- P1 CVE-2025-22226 on srv-virt-01, open ", "[cve.analyses#1174, "]),
        (5, ["- d03.txt: ", "- d12.txt: ", "- mes-01: ", "- ra-gw-01: "]),
        (6, ["\n\nnot found in the memory"]),
        (7, ["\n\ntool error: cve_id must look like CVE-2024-39570\n"]),
        (8, ["\n\ntool error: since: '2027-01-18' has no time zone; "]),
    ],
)
def test_appendix_a(answers, number, parts):
    assert answers[number].startswith(f"{number}. ")
    for part in parts:
        assert part in answers[number], part


def test_one_log_line_per_question(answers):
    results = [
        x.split(" result=")[1].split(" ")[0] for x in answers[9].split("\n")[2:-1]
    ]
    assert results == ["ok"] * 5 + ["not-found"] + ["refused"] * 2
