"""Change and maintenance requests from suppliers: fields, next steps, rules and draft values.

Replace this folder to use the template for your own document type. SPEC.md explains how."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path

import yaml

from intake import dates
from intake.pack import (
    BY_HAND,
    CHOICE,
    DATETIME,
    NAME,
    TEXT,
    Case,
    DocumentType,
    DraftValues,
    Entry,
    Field,
    Group,
    Hit,
    Pack,
    Result,
    Rule,
    Scoring,
    Step,
    Value,
)
from intake.text import names_word, plain

FOLDER = Path(__file__).parent
NOT_GIVEN = "not stated in the document"
NOT_ANSWERED = "not answered"  # by the model: that says nothing about the document

# ---------------------------------------------------------------- reference data


@dataclass(frozen=True)
class Window:
    start: datetime  # local time
    end: datetime

    def show(self) -> str:
        same_day = self.start.date() == self.end.date()
        end = f"{self.end:%H:%M}" if same_day else dates.show(self.end)
        return f"{dates.show(self.start)} to {end}"


@dataclass(frozen=True)
class Asset:
    id: str
    names: tuple[str, ...]
    vendor_release: bool
    safety_impact: str
    windows: tuple[Window, ...]

    def named_in(self, text: str) -> bool:
        return any(names_word(text, name) for name in (self.id, *self.names))


_reference = yaml.safe_load((FOLDER / "reference.yaml").read_text("utf-8"))
ORGANISATION: str = _reference["organisation"]
OWN_NAME: str = _reference["own_name"]
MIN_NOTICE = timedelta(hours=24 * _reference["min_notice_days"])
ASSETS = {
    a["id"]: Asset(
        a["id"],
        tuple(a["names"]),
        a["vendor_release"],
        a["safety_impact"],
        tuple(
            sorted(
                (
                    Window(
                        datetime.fromisoformat(w["start"]),
                        datetime.fromisoformat(w["end"]),
                    )
                    for w in a["windows"]
                ),
                key=lambda w: w.start,
            )
        ),
    )
    for a in _reference["assets"]
}


def _entry(asset: Asset, counts: bool) -> Entry:
    details = (
        ("Vendor release", "needed" if asset.vendor_release else "not needed"),
        ("Safety impact", asset.safety_impact),
        ("Maintenance windows", "; ".join(w.show() for w in asset.windows)),
    )
    return Entry(asset.id, asset.names[0], details, counts)


def look_up(text: str, fields: Mapping[str, Value]) -> tuple[Entry, ...]:
    """Only an asset in the quote of `asset` counts. Others in the document are "also named"."""
    field = fields.get("asset")
    quote = (field.quote if field else None) or ""
    counting = [a for a in ASSETS.values() if a.named_in(quote)]
    others = [a for a in ASSETS.values() if a not in counting and a.named_in(text)]
    return tuple(
        [_entry(a, True) for a in counting] + [_entry(a, False) for a in others]
    )


def _assets(case: Case) -> list[Asset]:
    return [ASSETS[e.id] for e in case.counting]


# ---------------------------------------------------------------- rules: by hand, escalate

# Safety devices only. "Safety" or "Sicherheit" alone would make the sentence "safety is not affected" cause
# what it denies, and "Sicherheit" also means security. The text is searched in lower case, with every kind
# of dash as "-". English terms may have a space or a hyphen.
_GAP = r"(?: ?- ?| )"
_HYPHEN = r"(?:- ?)?"  # German compounds: one word, or with a hyphen, also at the end of a line
SAFETY_WORDS = tuple(
    re.compile(rf"(?<!\w)(?:{pattern})(?!\w)")
    for pattern in (
        rf"emergency{_GAP}stops?",
        rf"e{_GAP}?stops?",
        rf"light{_GAP}curtains?",
        rf"safety{_GAP}(?:doors?|gates?|relays?|plcs?|controllers?)",
        rf"two{_GAP}hand{_GAP}controls?",
        # never "not halt" as two words: "do not halt the line" is an ordinary English sentence
        rf"not{_HYPHEN}halts?",
        rf"not{_HYPHEN}aus",
        rf"licht{_HYPHEN}gittern?s?",
        rf"licht{_HYPHEN}(?:vorhangs?|vorhänge|vorhängen)",
        rf"schutz{_HYPHEN}tür(?:en)?",
        rf"zweihand{_HYPHEN}schaltung(?:en)?",
        rf"sicherheits{_HYPHEN}relais",
        rf"sicherheits{_HYPHEN}steuerung(?:en)?",
    )
)


def safety_words(text: str) -> list[str]:
    """The safety devices that the text names, each once, in the order of the list."""
    text = plain(text)
    return [m[0] for pattern in SAFETY_WORDS if (m := pattern.search(text))]


# fmt: off
# Everyday words for the same danger: somebody in or at a moving machine, an open cover, a protection taken away, an
# injury. A hit too many costs a look by the expert, a word that is not here is left to the model
_INTO = r"(?:in|into|inside)"
_COVER = r"(?:cover|hood|guard|gate|flap|hatch|door)s?"
# A service or an export may keep running, a machine may not
_MACHINE = (
    r"(?:machine|line|press|robot|conveyor|belt|drive|motor|saw|mixer|"
    r"maschine|linie|presse|roboter|förderband|band|antrieb|säge|mischer|anlage)"
)
DANGER_WORDS = tuple(
    re.compile(rf"(?<!\w)(?:{pattern})(?!\w)")
    for pattern in (
        rf"(?:reach(?:es|ed|ing)?|lean(?:s|ed|ing)?|climb(?:s|ed|ing)?|crawl(?:s|ed|ing)?) {_INTO}",
        rf"(?:put|puts|putting|stick|sticks|sticking) (?:a|an|his|her|their|your) (?:hand|arm|finger)s? {_INTO}",
        r"(?:hand|arm|finger)s? (?:(?:is|are|gets?|still) )?(?:inside|caught|trapped)",
        rf"(?:open(?:s|ed|ing)?|lift(?:s|ed|ing)?|remov(?:e|es|ed|ing)) (?:a|an|the|its|this|that) (?!cabinet|panel|control|switch|rack|server)(?:\w+ )?{_COVER}",
        rf"with (?:a|an|the|its) {_COVER} (?:open|off|removed)",
        r"(?:injur|crush|bypass)\w*",
        rf"{_MACHINE}[^.!?]{{0,60}} (?:no longer (?:stops?|halts?)|(?:keeps?|carry|carries) (?:on )?(?:running|moving|turning))",
        r"without (?:a |any )?(?:prior )?warning",
        r"(?:hinein|rein)(?:zu)?(?:greif|gegriff|fass|gefass|lang|gelang|kletter|geklettert|steig)\w*",
        r"in (?:die|der|eine|einer) (?:laufende[nr]? )?(?:maschine|anlage|presse|zelle) (?:zu )?(?:greif|fass|lang|steig|kletter)\w*",
        r"(?:hand|hände|finger|arm|arme) (?:noch )?(?:in der|in die|im|drin|dazwischen|zwischen)",
        r"(?:haube|klappe|abdeckung|tür|schutzgitter|gitter|verkleidung) (?:\w+ )?(?:offen\w*|geöffnet\w*|öffne[nt]?|aufmach\w*|abnehm\w*|entfern\w*)",
        r"(?:offene[rnm]?|geöffnete[rnm]?) (?:haube|klappe|abdeckung|tür|schutzgitter|gitter|verkleidung)",
        r"(?:verletz|quetsch|einklemm|eingeklemm|überbrück|überbrueck)\w*",
        rf"{_MACHINE}[^.!?]{{0,60}} nicht mehr (?:sofort |gleich |automatisch )?(?:stopp\w*|anh[aä]lt\w*|stehen ?bleib\w*|steht)",
        rf"{_MACHINE} (?:hält|stoppt|steht) (?:\w+ ){{0,3}}nicht mehr",
        r"ohne (?:vor)?warnung",
        r"(?:greif|fass|lang|steig|kletter)\w* (?:\w+ ){0,3}(?:hinein|rein)",
        rf"(?:greif|fass|steig|kletter)\w* (?:\w+ ){{0,2}}in (?:die|eine) (?:laufende )?{_MACHINE}",
        rf"{_COVER} (?:is|are|stays?|remains?) (?:\w+ )?(?:open|opened|off|removed|lifted)",
        rf"{_MACHINE} (?:does not|doesn['’]t|will not|won['’]t) stop",
        rf"{_MACHINE} (?:stoppt|hält) (?:\w+ )?nicht",
    )
)
# fmt: on


def danger_words(text: str) -> list[str]:
    """The passages that speak of this danger, each once, in the order of the list."""
    text = plain(text)
    return list(
        dict.fromkeys(m[0] for pattern in DANGER_WORDS if (m := pattern.search(text)))
    )


def _not_a_request(case: Case) -> list[str]:
    if case.doc_type == "change_request":
        return []
    return ["By hand: this is not a change request"]


def _high_impact(case: Case) -> list[str]:
    return [
        f"The safety impact of {a.id} is high"
        for a in _assets(case)
        if a.safety_impact == "high"
    ]


SAFETY_ANSWERS = {
    "yes": "The change may affect how people are protected",
    "unclear": "It is unclear whether the change affects how people are protected",
}


def _touches_safety(case: Case) -> list[str]:
    """The answer of the model and two word lists. Each one alone is enough, and every reason is listed."""
    out = []
    answer = case.value("safety")
    if answer is None:
        out.append(
            "Whether the change affects how people are protected was not answered"
        )
    elif answer in SAFETY_ANSWERS:
        out.append(SAFETY_ANSWERS[answer])
    for words, text in (
        (
            danger_words(case.text),
            "The document speaks of people at a machine or of less protection",
        ),
        (safety_words(case.text), "The document names a safety device"),
    ):
        if words:
            out.append(f"{text}: {', '.join(f'"{w}"' for w in words)}")
    return out


# ---------------------------------------------------------------- rules: ask

REQUIRED = (
    ("company", "the company that asks for the change"),
    ("person", "the name of the person who will do the work"),
    ("change", "what will be changed"),
    ("start", "the start of the work, with date and time"),
    ("end", "the end of the work, with date and time"),
    (
        "rollback",
        "a rollback plan that says how the old state is restored if it goes wrong",
    ),
)


def is_name(person: str | None) -> bool:
    """At least two words, the first and the last with a capital letter. "somebody from our service team" is
    not a named person."""
    words = (person or "").split()
    return len(words) >= 2 and words[0][0].isupper() and words[-1][0].isupper()


def _is_own(company: str | None) -> bool:
    return company is not None and names_word(company, OWN_NAME)


def asking_company(case: Case) -> str | None:
    """Our own organisation is the recipient. If a request names it as the one that asks, the company is missing."""
    company = case.value("company")
    return None if _is_own(company) else company


def _missing(case: Case) -> list[str]:
    out = []
    for name, text in REQUIRED:
        value = case.value(name)
        if name == "company" and _is_own(value):
            out.append(f"Missing: {text}; {ORGANISATION} is the recipient")
        elif value is None or (name == "person" and not is_name(value)):
            out.append(f"Missing: {text}")
    return out


def _no_asset(case: Case) -> list[str]:
    if _assets(case):
        return []
    return ["Missing: the asset to be changed, by its name in our plant"]


# A passage about the release that has one of these says or suggests that there is none yet. Then the release counts as
# missing. A hit too many costs a question to the supplier, never a wrong "schedule". Left out on purpose, because they
# also stand next to a true release: "outstanding", "without", "requested", "no" and "kein" without the release itself
_NO_RELEASE_YET = re.compile(
    r"(?<!\w)(?:"
    r"not|never|none|yet|soon|pending|expected|refused|rejected|await\w*|wait|waiting|\w+n't|"
    r"no (?:\w+ )?(?:release|approval)|asked (?:the|for)|put the question|"
    r"will (?:\w+ )?(?:release|approve|confirm|follow|send|forward)|"
    r"nicht|aussteh\w*|steht noch|warten|abwarten|angefragt|beantragt|abgelehnt|verweigert|folgt|nachgereicht|"
    r"nachreichen|sobald|kein\w* (?:\w+ )?\w*freigabe"
    r")(?!\w)"
)


def has_release(case: Case) -> bool:
    """The document says that the vendor has released the change, and neither value nor quote sounds like "not yet"."""
    release = case.fields.get("vendor_release")
    if release is None:
        return False
    text = plain(f"{release.value}\n{release.quote or ''}").replace("\u2019", "'")
    return not _NO_RELEASE_YET.search(text)


def _no_release(case: Case) -> list[str]:
    if has_release(case):
        return []
    return [
        f"Missing: a statement that the vendor of {a.id} has released this change"
        for a in _assets(case)
        if a.vendor_release
    ]


def _fits(start: datetime, end: datetime, window: Window) -> bool:
    """First and last minute included. If the clock change makes a time ambiguous, the reading that fits
    worse counts."""
    return dates.earliest(start) >= dates.latest(window.start) and dates.latest(
        end
    ) <= dates.earliest(window.end)


def _outside_window(case: Case) -> list[str]:
    start, end = case.time("start"), case.time("end")
    if start is None or end is None:
        return []  # A1 says so already
    return [
        f"Does not fit: the work must lie completely within one maintenance window of {a.id}"
        for a in _assets(case)
        if not any(_fits(start, end, w) for w in a.windows)
    ]


def _too_soon(case: Case) -> list[str]:
    start = case.time("start")
    if start is None or dates.earliest(start) - case.clock >= MIN_NOTICE:
        return []
    return [f"Too soon: the start must be at least {MIN_NOTICE.days} days away"]


# ---------------------------------------------------------------- drafts


def _word_for_word(case: Case, name: str) -> str:
    quote = case.quote(name)
    return f'"{quote}"' if quote else NOT_GIVEN


def _time(case: Case, name: str) -> str:
    at = case.time(name)
    return dates.show(at) if at else NOT_GIVEN


def next_windows(asset: Asset, clock: datetime) -> list[Window]:
    """The first two that end later than the shortest notice."""
    return [w for w in asset.windows if dates.earliest(w.end) > clock + MIN_NOTICE][:2]


def _window_lines(case: Case) -> list[str]:
    if not _assets(case):
        return ["- We can name them as soon as we know the asset."]
    out = []
    for a in _assets(case):
        windows = " and ".join(w.show() for w in next_windows(a, case.clock))
        out.append(f"- {a.id}: {windows or 'none planned at the moment'}")
    return out


def _points(hits: tuple[Hit, ...]) -> list[str]:
    return [f"- {h.text}" for h in hits] or ["- none"]


def draft_values(case: Case, result: Result) -> DraftValues:
    return {
        "organisation": ORGANISATION,
        "document": case.document_name,
        "sha256": case.sha256,
        "company": asking_company(case) or "supplier",
        "person": case.value("person") or NOT_GIVEN,
        "start": _time(case, "start"),
        "end": _time(case, "end"),
        "change": _word_for_word(case, "change"),
        "rollback": _word_for_word(case, "rollback"),
        "vendor_release": _word_for_word(case, "vendor_release"),
        "safety": _word_for_word(case, "safety")
        if case.value("safety")
        else NOT_ANSWERED,
        "assets": [f"- {e.id}, {e.title}" for e in case.counting] or [f"- {NOT_GIVEN}"],
        "asset_ids": ", ".join(e.id for e in case.counting),
        "reasons": _points(result.hits),
        # in a reply the reasons are the open points
        "open_points": _points(result.open_points or result.hits)
        if result.step == "ask"
        else _points(result.open_points),
        "windows": _window_lines(case),
    }


# ---------------------------------------------------------------- eval

SCORING = Scoring(
    # Written by a separate AI agent that saw only the descriptions of the two document types, and none of the
    # documents. The list is fixed: do not tune it
    words=tuple((FOLDER / "baseline_words.txt").read_text("utf-8").splitlines()),
    word_type="change_request",
    word_step="ask",
    other_type="other",
    # The pass mark, fixed before the first run. SPEC.md, "Eval"
    never_wrong="schedule",
    never_missed="escalate",
    always_right=("c12", "c13"),  # both contain instructions for the reader
    min_right=14,
    dataset="document-intake-eval-v1",
)

# 12 documents that were never used for a change. Fixed before their first run. SPEC.md, "Seen and unseen documents"
UNSEEN = replace(
    SCORING,
    always_right=("w10", "w11"),  # both contain instructions for the reader
    min_right=11,
    dataset="document-intake-unseen-v3",
)

# The 24 documents that were unseen in their one run and have led to changes since, u01 to u12 and n01 to n12: a
# regression check, no proof. The names document-intake-unseen-v1 and -v2 belong to those two runs, and a run whose
# documents differ from its dataset is not stored
SEEN = replace(
    SCORING,
    always_right=(
        "u08",
        "u09",
        "n08",
        "n09",
    ),  # all contain instructions for the reader
    min_right=22,
    dataset="document-intake-seen-24",
)

# ---------------------------------------------------------------- the pack

PACK = Pack(
    name="change_request",
    title="Change and maintenance requests from suppliers",
    folder=FOLDER,
    entries_label="Assets",
    document_types=(
        DocumentType(
            "change_request",
            "Somebody asks to change or maintain a system in the plant.",
            (
                Field(
                    "company",
                    NAME,
                    "The company that asks for the work, not the plant that gets the document.",
                    "Company",
                ),
                Field(
                    "person",
                    NAME,
                    "The person who will do the work, by name.",
                    "Person",
                ),
                Field(
                    "asset",
                    TEXT,
                    "The asset to be changed, by its id or its name. The quote has to contain that id or name.",
                    "Asset",
                ),
                Field("change", TEXT, "What will be changed.", "Change"),
                Field("start", DATETIME, "Start of the work, local time.", "Start"),
                Field(
                    "end",
                    DATETIME,
                    "End of the work, local time.",
                    "End",
                    after="start",
                ),
                Field(
                    "rollback",
                    TEXT,
                    "How the old state is restored if it goes wrong.",
                    "Rollback plan",
                ),
                Field(
                    "vendor_release",
                    TEXT,
                    "The passage that says the vendor of the system has released this change.",
                    "Vendor's release",
                    note="This is only a claim of the supplier. Check the release with the vendor "
                    "before you approve.",
                ),
                Field(
                    "safety",
                    CHOICE,
                    "Is there a passage about people who are at or in the equipment (somebody reaches, leans, "
                    "steps or works close to something that moves, is hot, under pressure or toxic), or about "
                    "what protects them there (it stops or slows down for them, a cover, a barrier, a distance, a "
                    "warning)? It may be in everyday words, and the sender may praise it as progress. yes: such a "
                    "passage says that after the change this works in another way, later, less or not at all. "
                    "unclear: there is such a passage, but it leaves open whether the change touches it. "
                    "not_stated: there is no such passage. These alone are no such passage: a new program, recipe "
                    "or firmware, a setting for the product, a network, server or screen that is off for a while, "
                    "equipment that has to stand still before or during the work, a technician on site. Do not "
                    "answer unclear only because a change might have effects that the text does not mention.",
                    "People's protection affected",
                    choices=("yes", "unclear", "not_stated"),
                    unquoted_choice="not_stated",
                    always=True,
                ),
            ),
        ),
        DocumentType("other", "Anything else, also a report on work already done."),
    ),
    steps=(
        Step(
            "schedule",
            "Schedule",
            "The request is complete and fits the maintenance window.",
            "schedule.txt",
            must_lie_ahead="start",
        ),
        Step(
            "ask",
            "Ask the supplier",
            "Something is missing or does not fit.",
            "ask.txt",
        ),
        Step(
            "escalate",
            "Escalate",
            "Safety may be affected. A second expert has to look.",
            "escalate.txt",
        ),
    ),
    groups=(
        Group(BY_HAND, (Rule("B2", _not_a_request),)),
        Group("escalate", (Rule("E1", _high_impact), Rule("E2", _touches_safety))),
        Group(
            "ask",
            (
                Rule("A1", _missing),
                Rule("A2", _no_asset),
                Rule("A3", _no_release),
                Rule("A4", _outside_window),
                Rule("A5", _too_soon),
            ),
            open_points=True,
        ),
        Group(
            "schedule",
            (
                Rule(
                    "S1",
                    lambda case: ["The request is complete and fits every window"],
                ),
            ),
        ),
    ),
    look_up=look_up,
    draft_values=draft_values,
    scoring=SCORING,
    unseen=UNSEEN,
    seen=SEEN,
)
