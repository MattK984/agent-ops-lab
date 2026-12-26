"""intake.sh with a fake Docker, and what compose.yaml promises."""

import subprocess

import yaml
from support import ROOT

COMPOSE = yaml.safe_load((ROOT / "compose.yaml").read_text("utf-8"))
SERVICES = COMPOSE["services"]


def test_intake_sh():
    done = subprocess.run(
        ["bash", str(ROOT / "tests" / "test_intake_sh.sh")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert " 0 failed" in done.stdout


def test_own_project_and_one_local_port():
    assert COMPOSE["name"] == "document-intake-demo"
    ports = {name: s["ports"] for name, s in SERVICES.items() if "ports" in s}
    assert ports == {"review": ["127.0.0.1:4030:4030"]}
    assert not any("restart" in s or "container_name" in s for s in SERVICES.values())


def test_the_worker_has_no_way_out():
    assert COMPOSE["networks"]["internal"] == {"internal": True}
    networks = {name: s["networks"] for name, s in SERVICES.items()}
    assert networks == {
        "database": ["internal"],
        "setup": ["internal"],
        "worker": ["internal"],
        "review": ["internal", "page"],
    }


def test_both_programs_are_locked_down_and_know_one_password():
    for name, password in (
        ("worker", "INTAKE_WORKER_PASSWORD"),
        ("review", "INTAKE_REVIEW_PASSWORD"),
    ):
        s = SERVICES[name]
        assert s["read_only"] is True and s["cap_drop"] == ["ALL"]
        assert s["security_opt"] == ["no-new-privileges:true"] and s["mem_limit"]
        values = [v for v in s["environment"].values() if "PASSWORD" in v]
        assert values == [f"${{{password}:-}}"]
        assert s["environment"]["LANGSMITH_TRACING"] == "false"
        assert s["environment"]["LANGCHAIN_TRACING_V2"] == "false"
    assert "\nUSER intake\n" in (ROOT / "Dockerfile").read_text("utf-8")


def test_the_template_imports_nothing_from_the_rest_of_the_repo():
    for path in [*(ROOT / "src").rglob("*.py"), *(ROOT / "packs").rglob("*.py")]:
        text = path.read_text("utf-8")
        for other in ("doc_triage", "cve_triage", "news_digest", "hive"):
            assert f"import {other}" not in text and f"from {other}" not in text
