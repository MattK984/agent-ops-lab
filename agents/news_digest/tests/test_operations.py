"""The files around the package: CI draft, Compose service, sources."""

import re
from pathlib import Path

import pytest
import yaml

from news_digest.sources import load_sources

REPO = Path(__file__).resolve().parents[3]
ACTIVE = REPO / ".github" / "workflows" / "news-digest.yml"
WORKFLOW = ACTIVE if ACTIVE.exists() else REPO / "ci" / "news-digest.yml"
COMPOSE = yaml.safe_load((REPO / "compose.yaml").read_text())
PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")


@pytest.fixture(scope="module")
def workflow():
    return yaml.safe_load(WORKFLOW.read_text())


def test_ci_jobs(workflow):
    assert set(workflow["jobs"]) == {
        "news-lint",
        "news-typecheck",
        "news-test",
        "news-test-postgres",
        "news-image",
    }


def test_ci_is_pinned_read_only_and_without_secrets(workflow):
    steps = [s for j in workflow["jobs"].values() for s in j["steps"]]
    uses = [s["uses"] for s in steps if "uses" in s]
    assert uses and all(PINNED.match(u) for u in uses)
    assert workflow["permissions"] == {"contents": "read"}
    assert "secrets." not in WORKFLOW.read_text()


def test_ci_postgres_matches_compose(workflow):
    job = workflow["jobs"]["news-test-postgres"]
    image = job["services"]["postgres"]["image"]
    assert image == COMPOSE["services"]["postgres"]["image"]


def test_compose_service():
    s = COMPOSE["services"]["news-digest"]
    assert (s["profiles"], s["read_only"], s["cap_drop"]) == (["jobs"], True, ["ALL"])
    assert (s["mem_limit"], s["cpus"]) == ("384m", 0.5)
    assert "ports" not in s and "env_file" not in s
    assert not any(":?" in str(v) for v in s["environment"].values())
    assert not {"POSTGRES_PASSWORD", "NVD_API_KEY"} & set(s["environment"])


def test_new_settings_are_in_the_example():
    example = (REPO / ".env.example").read_text()
    for name in ("DB", "AGENT_USER", "AGENT_PASSWORD", "LLM", "LLM_MODEL", "LLM_CAP"):
        assert re.search(rf"^NEWS_{name}=", example, re.MULTILINE), name


def test_the_seven_sources():
    sources = load_sources()
    assert [s.id for s in sources] == [
        "cisa-ics",
        "cert-vde",
        "bsi-press",
        "dragos-ai",
        "securityweek-ot",
        "industrial-cyber",
        "iiot-world",
    ]
    assert all(s.url.startswith("https://") for s in sources)
    assert [s.id for s in sources if s.kind == "advisory"] == ["cisa-ics", "cert-vde"]
    assert [s.id for s in sources if s.language == "de"] == ["bsi-press"]
