"""The draft: fixed English templates, filled from checked facts. The model never writes one, so its
summary does not appear here. Plain text, one line per value."""

from __future__ import annotations

from doc_triage import decide
from doc_triage.briefing import Known, draft_block
from doc_triage.decide import AssetFact, Decision, Facts, FindingFact
from doc_triage.intake import Document
from doc_triage.text import clean

HEADER = "Synthetic demo document"
NOT_CHECKED = "findings not checked"
NOT_ASSESSED = "not assessed by the CVE agent"
NOT_NAMED = "not stated in the document"


def finding_text(f: FindingFact) -> str:
    """ "P2, open" with the CVE agent's next step, if that agent would show it."""
    if f.state == "open":
        action = f". Next step of the CVE agent: {clean(f.action)}" if f.action else ""
        return f"{f.priority}, open{action}"
    return "retired" if f.state == "retired" else NOT_ASSESSED


def local_time(value: str | None) -> str:
    return (value or "").replace("T", " ")


def _quoted(facts: Facts, name: str) -> str:
    f = facts.fields.get(name)
    return f'"{clean(f.quote or "")}"' if f else NOT_NAMED


def _asset_names(facts: Facts) -> str:
    return ", ".join(a.id for a in facts.assets)


def _asset_block(a: AssetFact, facts: Facts) -> list[str]:
    lines = [
        f"{a.id}: {a.role}",
        f"  Zone: {a.zone}",
        f"  Owner: {a.owner}",
        f"  Patch window: {a.patch_window}",
        f"  Vendor approval: {'required' if a.vendor_approval else 'not required'}",
        f"  Installed version: {'; '.join(a.installed)}",
        f"  Affected versions, from the notice: {_quoted(facts, 'affected_versions')}",
    ]
    lines += [
        f"  {f.cve}: {finding_text(f)}" for f in facts.findings if f.asset == a.id
    ]
    if not facts.findings_checked:
        lines += [f"  {cve}: {NOT_CHECKED}" for cve in facts.cves]
    return lines


def _source(document: Document) -> list[str]:
    return [f"Source document: {clean(document.name)}", f"SHA-256: {document.sha256}"]


def _ticket(d: Document, facts: Facts, known: Known | None) -> list[str]:
    lines = [f"Ticket: supplier security notice for {_asset_names(facts)}", ""]
    lines += [
        f"CVE ids in the notice: {', '.join(facts.cves) or 'none'}",
        "",
        "Assets",
        "",
    ]
    for a in facts.assets:
        lines += [*_asset_block(a, facts), ""]
    return [
        *lines,
        *draft_block(known, facts.cves),
        "From the notice, word for word",
        "",
        f"Sender: {_quoted(facts, 'sender')}",
        f"Product: {_quoted(facts, 'product')}",
        f"Fix: {_quoted(facts, 'fix')}",
        "",
        "Please compare the installed version with the affected versions. This ticket does not say whether",
        "an asset is affected.",
        "",
        *_source(d),
    ]


def _reply(facts: Facts, organisation: str, body: list[str]) -> list[str]:
    company = facts.value("company")
    return [
        f"Dear {clean(company)}," if company else "Dear partner,",
        "",
        *body,
        "",
        "Kind regards",
        clean(organisation),
    ]


def _grant(facts: Facts, organisation: str) -> list[str]:
    assets = [f"Asset: {a.id}, {a.role}" for a in facts.assets]
    return _reply(
        facts,
        organisation,
        [
            "we agree to your request for remote access:",
            "",
            f"Person: {clean(facts.value('person') or '')}",
            *assets,
            (
                f"Time: {local_time(facts.value('start'))} to {local_time(facts.value('end'))} "
                "(Europe/Berlin)"
            ),
            "",
            (
                "Please connect through our remote access server. The shift lead enables the account for "
                "this session only."
            ),
        ],
    )


def _ask(facts: Facts, organisation: str, decision: Decision) -> list[str]:
    return _reply(
        facts,
        organisation,
        [
            (
                "we can't decide on your request for remote access yet. Please send it again with these "
                "points corrected:"
            ),
            "",
            *[f"- {p}" for p in decision.problems],
        ],
    )


def _decline(facts: Facts, organisation: str, decision: Decision) -> list[str]:
    return _reply(
        facts,
        organisation,
        [
            "we can't agree to your request for remote access. The rule that applies:",
            "",
            *[f"- {p}" for p in decision.problems],
            "",
            (
                "You are welcome to ask for a single session of at most 8 hours: with the name of the person, "
                "the asset, the purpose, start and end, through our remote access server."
            ),
        ],
    )


def _note(d: Document, title: str, decision: Decision, block: list[str]) -> list[str]:
    return [title, "", f"Reason: {decision.rule}", "", *block, *_source(d)]


def render(
    shown_id: str,
    document: Document,
    facts: Facts,
    decision: Decision,
    organisation: str,
    known: Known | None = None,
) -> str:
    """`shown_id` is the proposal id, or "dry run". What the shared memory knows goes only into the drafts
    that stay in the plant (ticket, note); a reply to a supplier never gets it."""
    step = decision.next_step
    if step == decide.TICKET:
        body = _ticket(document, facts, known)
    elif step == decide.GRANT:
        body = _grant(facts, organisation)
    elif step == decide.ASK:
        body = _ask(facts, organisation, decision)
    elif step == decide.DECLINE:
        body = _decline(facts, organisation, decision)
    elif step == decide.NO_ACTION:
        body = _note(document, "Note for the file: no action", decision, [])
    else:
        body = _note(
            document,
            "Note for the file: handle this document by hand",
            decision,
            draft_block(known, facts.cves),
        )
    return "\n".join([f"{HEADER} · proposal {shown_id}", "", *body]) + "\n"
