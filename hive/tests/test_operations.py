"""The files around the package: supplier list, CI draft, Compose services, settings, no model."""

import re

import pytest
import yaml
from sample_hive import HERE, REPO

ACTIVE = REPO / ".github" / "workflows" / "hive.yml"
DRAFT = REPO / "ci" / "hive.yml"  # until the maintainer has moved it
WORKFLOW = DRAFT if DRAFT.exists() else ACTIVE
SERVICES = yaml.safe_load((REPO / "compose.yaml").read_text())["services"]
PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
SPEC = REPO / "features/PROJ-16-one-shared-memory-for-all-agents-hive-mind-1/spec.md"


@pytest.fixture(scope="module")
def workflow():
    return yaml.safe_load(WORKFLOW.read_text())


def test_the_supplier_list_is_appendix_a_verbatim():
    appendix = SPEC.read_text().split("### Appendix A")[1].split("```yaml\n")[1]
    assert (HERE.parent / "suppliers.yaml").read_text() == appendix.split("```")[0]


def test_ci_jobs(workflow):
    assert set(workflow["jobs"]) == {
        "hive-lint",
        "hive-typecheck",
        "hive-test",
        "hive-test-postgres",
        "hive-image",
    }


def test_ci_is_pinned_read_only_and_without_secrets(workflow):
    steps = [s for j in workflow["jobs"].values() for s in j["steps"]]
    uses = [s["uses"] for s in steps if "uses" in s]
    assert uses and all(PINNED.match(u) for u in uses)
    assert workflow["permissions"] == {"contents": "read"}
    assert "secrets." not in WORKFLOW.read_text()


def test_ci_postgres_matches_compose_and_sets_every_database(workflow):
    job = workflow["jobs"]["hive-test-postgres"]
    assert job["services"]["postgres"]["image"] == SERVICES["postgres"]["image"]
    used = set(
        re.findall(r"TEST_HIVE_\w*DATABASE_URL", (HERE / "test_db_pg.py").read_text())
    )
    assert len(used) == 4
    assert used <= {name for s in job["steps"] for name in s.get("env", {})}
    standards = (REPO / "CODING_STANDARDS.md").read_text()
    assert all(name in standards for name in used)


@pytest.mark.parametrize("name", ["hive", "hive-ask"])
def test_compose_services(name):
    s = SERVICES[name]
    assert (s["profiles"], s["read_only"], s["cap_drop"]) == (["jobs"], True, ["ALL"])
    assert (s["mem_limit"], s["cpus"]) == ("256m", 0.5)
    assert s["security_opt"] == ["no-new-privileges:true"]
    assert "ports" not in s and "env_file" not in s
    environment = str(s["environment"])
    assert ":?" not in environment
    assert not re.search(
        "ANTHROPIC|OPENAI|LANGSMITH|TELEGRAM|BOT_TOKEN|POSTGRES_PASSWORD", environment
    )
    assert all(v.endswith(":ro") for v in s.get("volumes", []))
    assert s["image"] == SERVICES["hive"]["image"]


def test_the_mcp_service():
    s = SERVICES["hive-mcp"]
    assert (s["profiles"], s["container_name"]) == (["mcp"], "agent-ops-hive-mcp")
    assert s["image"] == SERVICES["hive"]["image"]
    assert s["command"] == ["python", "-m", "hive.mcp_server"]
    assert s["ports"] == ["127.0.0.1:4020:8000"]
    assert (s["restart"], s["read_only"]) == ("unless-stopped", True)
    assert (s["cap_drop"], s["security_opt"]) == (
        ["ALL"],
        ["no-new-privileges:true"],
    )
    assert (s["mem_limit"], s["cpus"]) == ("192m", 0.5)
    assert "/healthz" in s["healthcheck"]["test"][-1]
    assert "env_file" not in s and "volumes" not in s
    assert set(s["environment"]) == {
        *("HOME", "HIVE_MCP_TOKENS", "HIVE_MCP_HOSTS"),
        *("PGHOST", "PGPORT", "PGUSER", "PGPASSWORD", "PGDATABASE"),
    }
    assert ":?" not in str(s["environment"])


def test_no_other_service_gets_a_token():
    assert [n for n, s in SERVICES.items() if "HIVE_MCP" in str(s)] == ["hive-mcp"]


def test_ci_starts_the_image_and_asks_over_http(workflow):
    job = workflow["jobs"]["hive-test-postgres"]
    steps = "\n".join(s.get("run", "") for s in job["steps"])
    for part in (
        "docker build -t hive:ci hive",
        "python -m hive.mcp_server",
        "PGUSER=hive_reader",
        "memory_overview",
    ):
        assert part in steps


@pytest.mark.parametrize("name", ["hive-ask", "hive-mcp"])
def test_the_readers_get_no_other_password(name):
    environment = SERVICES[name]["environment"]
    assert environment["PGPASSWORD"] == "${HIVE_READER_PASSWORD:-}"
    assert not re.search("WRITER|SOURCE", str(environment))
    assert "READER" not in str(SERVICES["hive"]["environment"])


def test_the_inventory_is_always_the_plant():
    environment = SERVICES["hive"]["environment"]
    assert environment["CVE_INVENTORY"] == "/app/inventory/plant-estate.yaml"


def test_settings_are_in_the_example():
    example = (REPO / ".env.example").read_text()
    names = set(re.findall(r"\$\{(HIVE_\w+)", str(SERVICES)))
    assert names == {
        *("HIVE_DB", "HIVE_MCP_TOKENS", "HIVE_MCP_HOSTS"),
        *(
            f"HIVE_{r}_{w}"
            for r in ("WRITER", "READER", "SOURCE")
            for w in ("USER", "PASSWORD")
        ),
    }
    for name in ("HIVE_MCP_TOKENS", "HIVE_MCP_HOSTS"):
        assert f"\n{name}=\n" in example
    for name in names:
        assert re.search(rf"^{name}=", example, re.MULTILINE), name


def test_no_model_call_and_no_embeddings():
    code = "\n".join(p.read_text() for p in (HERE.parent / "src").rglob("*.py"))
    code += (REPO / "db/hive/001_schema.sql").read_text()
    imports = re.findall(r"^\s*(?:from|import) (\w+)", code, re.MULTILINE)
    assert not set(imports) & {
        *("anthropic", "openai", "langchain", "langchain_anthropic", "langgraph"),
        *("langsmith", "fastembed", "httpx", "requests", "urllib", "doc_triage"),
    }
    assert not re.search(r"vector\(|<=>|embedding", code)
    runtime = (
        (HERE.parent / "pyproject.toml").read_text().split("[dependency-groups]")[0]
    )
    assert re.findall(r'^    "([a-z]+)', runtime, re.MULTILINE) == [
        "mcp",
        "psycopg",
        "pyyaml",
        "tzdata",
    ]
