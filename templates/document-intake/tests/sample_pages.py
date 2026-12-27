"""The review page without a database, for a look in a browser.

uv run python tests/sample_pages.py <folder>     # writes the pages as HTML files
uv run python tests/sample_pages.py --serve      # or: the working page on 127.0.0.1:4030, in memory
uv run python tests/sample_pages.py --serve-real # the page of real use, with made answers. No model is called"""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from pathlib import Path

from support import (
    ADDRESS,
    ALL_DOCUMENTS,
    CLOCK,
    CODE,
    DOCUMENTS,
    PACK,
    MadeReader,
    Page,
    run_folder,
    signed_in,
)

from intake.answer import Reader, StoredAnswers
from intake.mode import DEMO, REAL, Mode
from intake.store import MemoryStore


def write(
    folder: Path, documents: Path = ALL_DOCUMENTS, answers: Reader | None = None
) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    store = MemoryStore()
    run_folder(store, documents, answers or StoredAnswers.of(PACK))
    page: Page = signed_in(store, reviewer="Demo reviewer")
    pages = {"list.html": "/"} | {
        f"{p.document_name.removesuffix('.txt')}.html": f"/proposal/{p.id}"
        for p in store.proposals()
    }
    for name, path in pages.items():
        (folder / name).write_text(page.client.get(path).text, "utf-8")
        print(folder / name)


def serve(mode: Mode) -> None:
    import uvicorn

    from intake.web.app import create_app

    store, now = MemoryStore(), datetime.now(UTC)
    if mode.real:
        reader: Reader = MadeReader({"c05.txt": "the model gave no answer in time"})
        run_folder(store, DOCUMENTS, reader, now=now, mode=mode)
    else:
        run_folder(store, ALL_DOCUMENTS, StoredAnswers.of(PACK), now=now)
    app = create_app(
        store, PACK, mode=mode, clock=None if mode.real else CLOCK, code=CODE,
        reviewer="Kim Muster" if mode.real else "Demo reviewer",
    )  # fmt: skip
    print(f"{ADDRESS}/code?code={CODE}  (in memory, stop with Ctrl-C)", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=4030, log_level="warning", ws="none")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    modes = {"--serve": DEMO, "--serve-real": REAL}
    if sys.argv[1] in modes:
        serve(modes[sys.argv[1]])
    else:
        write(Path(sys.argv[1]))
