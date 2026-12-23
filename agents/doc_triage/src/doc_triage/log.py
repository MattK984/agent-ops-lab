"""One line per event on stderr: what the operator reads in `journalctl` or `docker logs`."""

import sys


def log(text: str) -> None:
    print(f"doc-triage: {' '.join(text.split())}", file=sys.stderr, flush=True)
