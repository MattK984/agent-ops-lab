"""intake.sh with a fake Docker, and what compose.yaml promises."""

import re
import subprocess

import yaml
from support import ROOT

COMPOSE = yaml.safe_load((ROOT / "compose.yaml").read_text("utf-8"))
SERVICES = COMPOSE["services"]
REAL_COMPOSE = yaml.safe_load((ROOT / "compose.real.yaml").read_text("utf-8"))
REAL = REAL_COMPOSE["services"]
SCRIPT = (ROOT / "intake.sh").read_text("utf-8")
KEYS = ("ANTHROPIC_API_KEY", "LANGSMITH_API_KEY")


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
    networks = {n: s.get("networks", s.get("network_mode")) for n, s in SERVICES.items()}  # fmt: skip
    assert networks == {
        "database": ["internal"],
        "setup": ["internal"],
        "worker": ["internal"],
        "history": ["internal"],
        "eval": "none",
        "eval-model": "bridge",
        "review": ["internal", "page"],
    }


def test_real_use_gives_key_and_way_out_to_the_reader_only():
    assert REAL_COMPOSE["name"] == "document-intake-real"
    assert {n for n, s in REAL.items() if "networks" in s} == {"worker"}
    assert REAL["worker"]["networks"] == ["provider"]
    assert REAL_COMPOSE["networks"] == {"provider": None}
    for key in KEYS:
        with_key = {
            f"{file}:{name}"
            for file, services in (("demo", SERVICES), ("real", REAL))
            for name, s in services.items()
            if key in s.get("environment", {})
        }
        assert with_key == {"demo:eval-model", "real:worker"}


def test_every_program_knows_its_mode_and_the_inbox_is_read_only():
    for name in ("worker", "history", "review", "eval", "eval-model"):
        environment = SERVICES[name]["environment"]
        assert (environment["INTAKE_MODE"], environment["INTAKE_CLOCK"]) == ("demo", "2027-03-01T08:00")  # fmt: skip
    assert set(REAL) == {"worker", "history", "review"}
    for name, s in REAL.items():
        assert (s["environment"]["INTAKE_MODE"], s["environment"]["INTAKE_CLOCK"]) == ("real", "")  # fmt: skip
        assert s["image"] == "document-intake-real:local", name
    assert REAL["worker"]["volumes"] == ["./inbox:/inbox:ro"]


def test_the_script_knows_exactly_the_settings_of_the_example_file():
    text = (ROOT / ".env.example").read_text("utf-8")
    listed = set(re.findall(r"^([A-Z_]+)=", text, re.MULTILINE))
    loaded = set(" ".join(re.findall(r'load_settings "([A-Z_ ]+)"', SCRIPT)).split())
    assert listed == loaded and len(listed) == 8
    # a copy that is not filled in counts as missing, and nothing is traced
    values = dict(re.findall(r"^([A-Z_]+)=(.*)$", text, re.MULTILINE))
    assert values.pop("LANGSMITH_TRACING") == "false"
    assert set(values.values()) == {""}


def test_settings_and_documents_of_the_user_stay_out_of_git_and_the_image():
    for file in (".gitignore", ".dockerignore"):
        lines = (ROOT / file).read_text("utf-8").splitlines()
        listed = {line.rstrip("/") for line in lines}
        assert {".env", "inbox", ".intake"} <= listed, file


def test_the_programs_are_locked_down_and_know_one_password():
    for name, password in (
        ("worker", "INTAKE_WORKER_PASSWORD"),
        ("history", "INTAKE_WORKER_PASSWORD"),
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
