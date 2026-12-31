"""The review page: list, one proposal, download, code entry. Rendered here, without any script.

    python -m intake.web.app        # or: ./intake.sh review [--real]

The handlers call the store directly although they are async: there is one reviewer, and so one decision
runs after the other."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import psycopg
from jinja2 import Environment, PackageLoader, StrictUndefined
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from intake import dates, decide, guard, settings
from intake.answer import source_text
from intake.mode import Mode
from intake.pack import BY_HAND, DATETIME, Pack
from intake.store import Proposal, ReviewStore, passages
from intake.text import visible
from intake.web.access import CODE_PATH, COOKIE, Access, Gate, Session

PORT = 4030
HOSTS = (f"127.0.0.1:{PORT}", f"localhost:{PORT}")
MAX_FORM = 20_000  # bytes
DEFAULT_CODE_FILE = "/tmp/access-code"

VERDICT_TEXT = {
    "approve": "Approved",
    "reject": "Rejected",
    "take_over": "Taken over",
}


def _banner(mode: Mode, clock: datetime | None) -> str:
    if mode.real or clock is None:
        return "Real use: answers come from a model and can be wrong. Made-up documents only."
    return (
        f"Demo: all data is made up. The demo clock stands at {clock:%A, %B} {clock.day}, {clock:%Y, %H:%M}. "
        "Only the rules use it."
    )


class Pages:
    """The templates, and the headers that fit them."""

    def __init__(self, pack: Pack, mode: Mode, clock: datetime | None):
        self._env = Environment(
            loader=PackageLoader("intake.web"),
            autoescape=True,
            undefined=StrictUndefined,
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self._env.filters["visible"] = visible
        self._env.filters["real_time"] = dates.show_real
        style = self._env.loader.get_source(self._env, "style.css")[0]  # type: ignore[union-attr]
        self._env.globals.update(
            style=style,
            pack_title=pack.title,
            banner=_banner(mode, clock),
            verdict_text=VERDICT_TEXT,
        )
        digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
        self.headers = {
            "Content-Security-Policy": (
                f"default-src 'none'; style-src 'sha256-{digest}'; form-action 'self'; "
                "base-uri 'none'; frame-ancestors 'none'"
            ),
            "X-Content-Type-Options": "nosniff",
            # not no-referrer: with it a browser sends "Origin: null" with every form of this page
            "Referrer-Policy": "same-origin",
            "Cache-Control": "no-store",
        }

    def html(self, name: str, status: int = 200, **values: Any) -> HTMLResponse:
        return HTMLResponse(self._env.get_template(name).render(values), status)

    def message(self, status: int, title: str, text: str) -> Response:
        return self.html("message.html", status, title=title, text=text)


def _shown_value(kind: str, value: str) -> str:
    return value.replace("T", " ") if kind == DATETIME else value


def view_of(pack: Pack, p: Proposal, now: datetime, mode: Mode) -> dict[str, Any]:
    """What the template of one proposal needs."""
    step = pack.step(p.next_step)
    rows = []
    for f in pack.fields_of(p.facts["doc_type"]):
        given = p.facts["fields"].get(f.name)
        value = _shown_value(f.kind, given["value"]) if given else None
        if given and given["value"] == f.unquoted_choice:
            value = given["value"].replace("_", " ")
        rows.append(
            {
                "label": f.label,
                "value": value,
                "missing": "not answered" if f.always else "not in the document",
                "passages": passages(given) if given else [],
                "note": f.note if given else "",
            }
        )
    blocked = decide.why_not_approve(pack, p, now, mode)
    return {
        "p": p,
        "by_hand": p.next_step == BY_HAND,
        "step_label": step.label if step else "By hand",
        "step_meaning": step.meaning
        if step
        else "Nothing is proposed. A person takes care of this document.",
        "source": source_text(
            p.source, p.guard_result != guard.NO_ANSWER, stored=not mode.real
        ),
        "note": p.facts.get("note"),
        "rows": rows,
        "notes": [f"{r['label']}: {r['note']}" for r in rows if r["note"]],
        "entries_label": pack.entries_label,
        "blocked": blocked if p.next_step != BY_HAND else None,
    }


async def _form(request: Request) -> dict[str, str]:
    """The fields of a small form, the first value of each."""
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_FORM:
            raise HTTPException(413)
    try:
        fields = parse_qs(
            body.decode("ascii"), keep_blank_values=True, max_num_fields=20
        )
    except ValueError:
        raise HTTPException(400) from None
    return {name: values[0] for name, values in fields.items()}


def _now() -> datetime:
    return datetime.now(UTC)


def create_app(
    store: ReviewStore,
    pack: Pack,
    *,
    mode: Mode,
    clock: datetime | None,
    code: str,
    reviewer: str,
    now: Callable[[], datetime] = _now,
) -> Gate:
    pages = Pages(pack, mode, clock)
    access = Access(code)

    def proposal_page(
        session: Session, p: Proposal, status: int = 200, problem: str | None = None,
        reason: str = "",
    ) -> Response:  # fmt: skip
        token = session.new_token(p.id) if p.decision is None else None
        values = view_of(pack, p, now(), mode)
        return pages.html(
            "proposal.html", status, token=token, problem=problem, reason=reason,
            reviewer=reviewer, **values,
        )  # fmt: skip

    def find(request: Request) -> Proposal:
        number = request.path_params["number"]
        found = store.proposal(number) if number <= decide.LARGEST_ID else None
        if found is None:
            raise HTTPException(404)
        return found

    async def code_form(request: Request) -> Response:
        """Opening the link only fills in the form. Nothing starts before it is sent."""
        return pages.html(
            "code.html", code=request.query_params.get("code", "")[:200], problem=None
        )

    async def send_code(request: Request) -> Response:
        given = (await _form(request)).get("code", "")
        locked = access.locked
        key = access.sign_in(given)
        if key is None:
            problem = (
                f"Too many wrong codes. {mode.review} starts the page again with a new one."
                if locked
                else "This code is wrong. A new start of the page makes a new code."
            )
            return pages.html(
                "code.html", 429 if locked else 401, code="", problem=problem
            )
        response = RedirectResponse("/", 303)
        response.set_cookie(COOKIE, key, httponly=True, samesite="strict", path="/")
        return response

    async def proposals(request: Request) -> Response:
        found = store.proposals()
        cards = [view_of(pack, p, now(), mode) for p in found]
        return pages.html(
            "list.html",
            waiting=[c for c in cards if c["p"].decision is None],
            decided=[c for c in cards if c["p"].decision is not None],
            refused_files=store.refused_files(),
        )

    async def one_proposal(request: Request) -> Response:
        return proposal_page(request.scope["session"], find(request))

    async def send_decision(request: Request) -> Response:
        session: Session = request.scope["session"]
        number = request.path_params["number"]
        form = await _form(request)
        if not session.use_token(form.get("token", ""), number):
            return pages.message(
                403,
                "Nothing was decided",
                "This form was used already or is too old. Open the proposal again.",
            )
        reason = form.get("reason", "")
        outcome = decide.decide(
            store,
            pack,
            now(),
            mode=mode,
            proposal_id=number,
            proposal_hash=form.get("hash", ""),
            verdict=form.get("verdict", ""),
            person=reviewer,
            reason=reason,
        )
        if outcome.stored:
            return RedirectResponse(f"/proposal/{number}", 303)
        return proposal_page(session, find(request), 409, outcome.problem, reason)

    async def download(request: Request) -> Response:
        p = find(request)
        if p.released_at is None or p.draft is None or not p.intact:
            return pages.message(
                404, "No download", "Only an approved draft can be downloaded."
            )
        return Response(
            p.draft.encode(),
            media_type="text/plain",
            headers={
                "Content-Disposition": f'attachment; filename="proposal-{p.id}.txt"'
            },
        )

    async def http_error(request: Request, exc: Exception) -> Response:
        status = exc.status_code if isinstance(exc, HTTPException) else 500
        text = {404: "There is nothing at this address."}.get(
            status, "This request can't be handled."
        )
        return pages.message(status, "Not found" if status == 404 else "Refused", text)

    async def no_database(request: Request, exc: Exception) -> Response:
        return pages.message(
            503,
            "No connection to the database",
            f"Run {mode.review}, sign in again and check what is stored.",
        )

    app = Starlette(
        routes=[
            Route("/", proposals),
            Route(CODE_PATH, code_form),
            Route(CODE_PATH, send_code, methods=["POST"]),
            Route("/proposal/{number:int}", one_proposal),
            Route("/proposal/{number:int}/decision", send_decision, methods=["POST"]),
            Route("/proposal/{number:int}/draft", download),
        ],
        exception_handlers={
            HTTPException: http_error,
            psycopg.OperationalError: no_database,
        },
    )
    # outside everything else, so an error page gets the headers too
    return Gate(
        app, access, HOSTS, pages.headers, pages.message,
        f"Open the link that {mode.start} or {mode.review} has printed.")  # fmt: skip


def write_code(path: Path, code: str) -> None:
    """For ./intake.sh, which reads it there. It appears in no log."""
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(code + "\n")


def main() -> None:
    import uvicorn

    from intake import db

    mode = settings.mode_from_env()
    pack = settings.pack_from_env()
    clock = settings.clock_from_env(mode)
    reviewer = settings.reviewer_from_env(mode)
    store = db.PostgresReviewStore(db.start(db.REVIEW, mode))
    code = secrets.token_urlsafe(18)
    app = create_app(store, pack, mode=mode, clock=clock, code=code, reviewer=reviewer)
    write_code(Path(os.getenv("INTAKE_CODE_FILE") or DEFAULT_CODE_FILE), code)
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=PORT,
        access_log=False,  # the query of the link holds the code
        log_level="warning",
        proxy_headers=False,
        server_header=False,
        ws="none",
    )


if __name__ == "__main__":
    main()
