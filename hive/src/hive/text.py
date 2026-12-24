"""Text from outside: compare it, check it, print it so that it can't do anything.

The image contains only `hive`, so three rules are copies. hive/tests/test_text.py checks that they behave
like the originals."""

from __future__ import annotations

import re
import unicodedata

# Copy of URL_RE in cve_triage/priority.py: the CVE agent withholds an action with a URL
_URL_TLDS = (
    "com|net|org|io|info|biz|co|me|app|dev|xyz|top|site|online|ru|cn|de|eu|uk|us|gov|edu"
    "|invalid|example|test|local"
)
_URL_RE = re.compile(
    rf"https?://|\bwww\.|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:{_URL_TLDS})/", re.IGNORECASE
)
# Copy of _MD_SPECIAL in cve_triage/explain.py
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>#|!&~])")
# Markdown also turns bare addresses into links: https://…, www.…, name@host
_AUTOLINK = re.compile(r"(?<=:)/(?=/)|(?<=www)\.|@", re.IGNORECASE)


def contains_url(text: str | None) -> bool:
    return bool(_URL_RE.search(text or ""))


def collapse(text: str) -> str:
    """Every run of whitespace, also line breaks, as one space."""
    return " ".join(text.split())


def clean(text: str) -> str:
    """Copy of `clean` in doc_triage/text.py: one line, without control and invisible characters (they
    can reverse or hide text on the screen)."""
    return "".join(
        c for c in collapse(text) if unicodedata.category(c) not in ("Cc", "Cf")
    )


def plain(text: object) -> str:
    """Copy of `plain` in cve_triage/explain.py: one line, Markdown and HTML characters escaped."""
    return _MD_SPECIAL.sub(r"\\\1", " ".join(str(text).split()))


def inert(text: object) -> str:
    """How text from outside is printed: `plain`, and no bare address that Markdown would link."""
    return _AUTOLINK.sub(lambda m: "\\" + m[0], plain(clean(str(text))))


def address(url: str) -> str:
    """A web address to read or copy, as code: never a link."""
    return "`" + clean(url).replace("`", "%60") + "`"
