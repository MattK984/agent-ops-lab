"""PROJ-6: the CI workflow file keeps its five checks and its security properties.

Reads .github/workflows/ci.yml once the maintainer has moved it there, else the staged ci/ci.yml.
"""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[3]
ACTIVE = REPO / ".github" / "workflows" / "ci.yml"
STAGED = REPO / "ci" / "ci.yml"
JOBS = {"lint", "typecheck", "test", "test-postgres", "shell"}
PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")


def workflow_path() -> Path:
    return ACTIVE if ACTIVE.exists() else STAGED


@pytest.fixture(scope="module")
def text() -> str:
    return workflow_path().read_text()


@pytest.fixture(scope="module")
def workflow(text: str) -> dict[Any, Any]:
    # YAML parses the key `on` as True; triggers are not asserted here.
    doc = yaml.safe_load(text)
    assert isinstance(doc, dict)
    return doc


def uses_values(node: Any) -> list[str]:
    if isinstance(node, dict):
        found = [v for k, v in node.items() if k == "uses" and isinstance(v, str)]
        return found + [u for v in node.values() for u in uses_values(v)]
    if isinstance(node, list):
        return [u for v in node for u in uses_values(v)]
    return []


def test_workflow_file_exists():
    assert workflow_path().is_file(), f"neither {ACTIVE} nor {STAGED} exists"


def test_job_ids_are_the_five_checks(workflow):
    assert set(workflow["jobs"]) == JOBS


def test_every_action_is_pinned_to_a_full_commit_sha(workflow):
    uses = uses_values(workflow["jobs"])
    assert uses, "no actions found"
    unpinned = [u for u in uses if not PINNED.match(u)]
    assert not unpinned, f"actions not pinned to a 40-char commit SHA: {unpinned}"


def test_token_is_read_only(workflow):
    assert workflow["permissions"] == {"contents": "read"}


def test_no_secrets_referenced(text):
    assert "secrets." not in text


def test_postgres_job_uses_the_compose_image(workflow):
    compose = yaml.safe_load((REPO / "compose.yaml").read_text())
    compose_image = compose["services"]["postgres"]["image"]
    ci_image = workflow["jobs"]["test-postgres"]["services"]["postgres"]["image"]
    assert ci_image == compose_image
