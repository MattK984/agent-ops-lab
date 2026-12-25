"""The files around the package: CI draft, Compose services, settings."""

import re

import pytest
import yaml
from support import REPO

ACTIVE = REPO / ".github" / "workflows" / "doc-triage.yml"
WORKFLOW = ACTIVE if ACTIVE.exists() else REPO / "ci" / "doc-triage.yml"
COMPOSE = yaml.safe_load((REPO / "compose.yaml").read_text())
SERVICES = COMPOSE["services"]
PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")


@pytest.fixture(scope="module")
def workflow():
    return yaml.safe_load(WORKFLOW.read_text())


def test_ci_jobs(workflow):
    assert set(workflow["jobs"]) == {
        "docs-lint",
        "docs-typecheck",
        "docs-test",
        "docs-test-postgres",
        "docs-image",
    }


def test_ci_is_pinned_read_only_and_without_secrets(workflow):
    steps = [s for j in workflow["jobs"].values() for s in j["steps"]]
    uses = [s["uses"] for s in steps if "uses" in s]
    assert uses and all(PINNED.match(u) for u in uses)
    assert workflow["permissions"] == {"contents": "read"}
    assert "secrets." not in WORKFLOW.read_text()


def test_ci_postgres_matches_compose(workflow):
    job = workflow["jobs"]["docs-test-postgres"]
    assert job["services"]["postgres"]["image"] == SERVICES["postgres"]["image"]


@pytest.mark.parametrize(
    ("name", "profile", "memory"),
    [("doc-triage", "jobs", "384m"), ("doc-approver", "approver", "128m")],
)
def test_compose_services(name, profile, memory):
    s = SERVICES[name]
    assert (s["profiles"], s["read_only"], s["cap_drop"]) == ([profile], True, ["ALL"])
    assert s["mem_limit"] == memory
    assert s["security_opt"] == ["no-new-privileges:true"]
    assert "ports" not in s and "env_file" not in s
    assert not any(":?" in str(v) for v in s["environment"].values())
    assert "POSTGRES_PASSWORD" not in str(s["environment"])
    assert all(v.endswith(":ro") for v in s.get("volumes", []))


def test_the_triage_job_cannot_log_in_as_the_approver():
    environment = SERVICES["doc-triage"]["environment"]
    assert environment["PGPASSWORD"] == "${DOCS_AGENT_PASSWORD:-}"
    assert "DOCS_APPROVER_PASSWORD" not in str(environment)


def test_the_memory_is_optional_and_only_for_the_triage_job():
    job, approver = SERVICES["doc-triage"], SERVICES["doc-approver"]
    assert job["environment"]["DOCS_MEMORY_URL"] == "${DOCS_MEMORY_URL:-}"
    assert job["environment"]["DOCS_MEMORY_TOKEN"] == "${DOCS_MEMORY_TOKEN:-}"
    assert "DOCS_MEMORY" not in str(approver["environment"])
    assert "HIVE" not in str(
        job["environment"]
    )  # no token of another client, no database role
    assert list(job["depends_on"]) == ["postgres"]  # nothing starts the server for it
    assert set(job["networks"]) & set(SERVICES["hive-mcp"]["networks"])
    assert "DOCS_MEMORY" not in (REPO / "ops" / "run-job.sh").read_text()


def test_the_approver_has_no_model_and_no_tracing_key():
    environment = SERVICES["doc-approver"]["environment"]
    assert environment["PGPASSWORD"] == "${DOCS_APPROVER_PASSWORD:-}"
    assert not re.search("ANTHROPIC|LANGSMITH|DOCS_AGENT|FINDINGS", str(environment))


def test_settings_are_in_the_example():
    example = (REPO / ".env.example").read_text()
    used = str([SERVICES[n] for n in ("doc-triage", "doc-approver")])
    names = set(re.findall(r"\$\{(DOCS_\w+)", used))
    assert len(names) == 15
    for name in names:
        assert re.search(rf"^{name}=", example, re.MULTILINE), name
