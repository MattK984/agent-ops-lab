"""One line per event on stderr: what the operator reads in `journalctl` or `docker logs`."""

import sys

from hive.text import clean


def log(text: str) -> None:
    print(f"hive: {clean(text)}", file=sys.stderr, flush=True)
