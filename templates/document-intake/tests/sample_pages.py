"""The review page without a database, for a look in a browser.

uv run python tests/sample_pages.py <folder>     # writes the pages as HTML files
uv run python tests/sample_pages.py --serve      # or: the working page on 127.0.0.1:4030, in memory"""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from pathlib import Path

from support import ADDRESS, CLOCK, CODE, PACK, Page, run_folder, signed_in

from intake.store import MemoryStore


def write(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    store = MemoryStore()
    run_folder(store)
    page: Page = signed_in(store, reviewer="Demo reviewer")
    pages = {"list.html": "/"} | {
        f"{p.document_name.removesuffix('.txt')}.html": f"/proposal/{p.id}"
        for p in store.proposals()
    }
    for name, path in pages.items():
        (folder / name).write_text(page.client.get(path).text, "utf-8")
        print(folder / name)


def serve() -> None:
    import uvicorn

    from intake.web.app import create_app

    store = MemoryStore()
    run_folder(store, now=datetime.now(UTC))
    app = create_app(store, PACK, clock=CLOCK, code=CODE, reviewer="Demo reviewer")
    print(f"{ADDRESS}/code?code={CODE}  (in memory, stop with Ctrl-C)", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=4030, log_level="warning", ws="none")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    serve() if sys.argv[1] == "--serve" else write(Path(sys.argv[1]))
