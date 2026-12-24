"""The MCP server on the sample data, without a database. Starts it on a free port of this computer, asks the
questions of Appendix A (PROJ-17) through an MCP client and prints the answers:

    uv run python tests/sample_mcp.py

The data and the fixed clock are those of sample_hive.py; the token is made up."""

from __future__ import annotations

import io
import sys
from contextlib import redirect_stderr
from pathlib import Path
from typing import Any

if __name__ == "__main__":
    import os

    HERE = Path(__file__).resolve().parent
    sys.path[:0] = [
        str(HERE),
        str(HERE.parents[1] / "agents" / "doc_triage" / "tests"),
    ]
    os.environ["LANGSMITH_TRACING"] = "false"

from mcp_helpers import Lines, opened, over_http, running, text_of, tools
from sample_hive import sample_memory

CALLS: list[tuple[str, dict[str, Any]]] = [
    ("memory_overview", {}),
    ("about_asset", {"asset_id": "ra-gw-01"}),
    ("about_cve", {"cve_id": "CVE-2025-22226", "as_of": "2026-12-22T13:00Z"}),
    ("about_cve", {"cve_id": "CVE-2025-22226"}),
    ("about_supplier", {"id_or_name": "Lindtal Remote Services"}),
    ("about_asset", {"asset_id": "pump-99"}),
    ("about_cve", {"cve_id": "drop table"}),
    ("what_changed", {"since": "2027-01-18"}),
]
ERRORS = [False] * 6 + [True] * 2


def main() -> int:
    with redirect_stderr(
        io.StringIO()
    ):  # the log lines of the jobs that fill the sample
        memory = sample_memory()
    lines = Lines()
    with running(tools(lambda: opened(memory), lines)) as address:
        version, answers = over_http(address, CALLS)
    print(f"MCP {version} at {address}/mcp\n")
    for number, ((name, given), result) in enumerate(zip(CALLS, answers), 1):
        print(f"===== {number}. {name} {given or ''}".rstrip() + "\n")
        print(("tool error: " if result.is_error else "") + text_of(result).rstrip())
        print()
    print("===== log of the server\n")
    print("\n".join(lines))
    return 0 if [r.is_error for r in answers] == ERRORS else 1


if __name__ == "__main__":
    sys.exit(main())
