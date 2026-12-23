"""Read one RSS 2.0 feed into items. Feed text is untrusted: parsed with defusedxml, HTML removed,
and only ever used as text."""

from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit, urlunsplit
from xml.etree.ElementTree import Element, ParseError

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import fromstring

EXCERPT_CHARS = 1500
TITLE_CHARS = 300  # a longer title is cut, so that one item can't fill the message
URL_CHARS = (
    2000  # a longer link is not a usable article address (and too long for the index)
)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
# Linear on hostile input: a tag never spans another "<"
_TAG_RE = re.compile(r"<(/?)([a-zA-Z][a-zA-Z0-9]*|[!?])[^<>]*>")
_INLINE = {"a", "abbr", "b", "code", "em", "font", "i", "mark", "s", "small"} | {
    "span",
    "strong",
    "sub",
    "sup",
    "u",
}
_FOOTER = " appeared first on "


class FeedError(RuntimeError):
    """The document is not a readable RSS feed."""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


@dataclass(frozen=True)
class FeedItem:
    title: str
    url: str
    url_key: str
    published: datetime | None  # UTC; None if the feed has no readable date
    excerpt: str
    cves: tuple[str, ...]


def clean(text: str) -> str:
    """Control characters out, whitespace collapsed to single spaces."""
    text = "".join(
        c if c.isspace() or unicodedata.category(c) not in ("Cc", "Cs") else " "
        for c in text
    )
    return " ".join(text.split())


def strip_html(text: str, drop_code: bool = True) -> str:
    """Plain text of an HTML fragment. Content of script and style is dropped with `drop_code`."""
    out: list[str] = []
    pos = 0
    skip: str | None = None
    for m in _TAG_RE.finditer(text):
        name = m.group(2).lower()
        if skip is None:
            out.append(text[pos : m.start()])
            if name not in _INLINE:
                out.append(" ")
            if drop_code and not m.group(1) and name in ("script", "style"):
                skip = name
        elif m.group(1) and name == skip:
            skip = None
        pos = m.end()
    if skip is None:
        out.append(text[pos:])
    return clean(html.unescape("".join(out)))


def drop_wordpress_footer(text: str) -> str:
    """WordPress feeds end every description with "The post … appeared first on …"."""
    end = text.rfind(_FOOTER)
    start = text.rfind("The post ", 0, end) if end >= 0 else -1
    return text[:start].rstrip() if start >= 0 else text


def find_cves(text: str) -> tuple[str, ...]:
    return tuple(sorted({m.upper() for m in CVE_RE.findall(text)}))


def url_key(url: str) -> str:
    """The identity of an article: lower-case host, no fragment, no utm_* parameters, no trailing
    slash. Raises ValueError for anything but an http(s) address with a host."""
    p = urlsplit(url)
    scheme = p.scheme.lower()
    if scheme not in ("http", "https") or not p.hostname:
        raise ValueError("not a web address")
    query = "&".join(
        q for q in p.query.split("&") if q and not q.lower().startswith("utm_")
    )
    return urlunsplit((scheme, p.netloc.lower(), p.path.rstrip("/"), query, ""))


def parse_date(text: str | None) -> datetime | None:
    """RFC 822 (also with a two-digit year) or ISO 8601, as UTC."""
    text = (text or "").strip()
    for parse in (parsedate_to_datetime, datetime.fromisoformat):
        try:
            d = parse(text)
            return (d if d.tzinfo else d.replace(tzinfo=UTC)).astimezone(UTC)
        except (ValueError, TypeError, IndexError, OverflowError):
            continue
    return None


def _item(node: Element) -> FeedItem | None:
    title = strip_html(node.findtext("title") or "", drop_code=False)
    url = (node.findtext("link") or "").strip()
    try:
        key = url_key(url)
    except ValueError:
        return None
    if not title or len(url) > URL_CHARS or re.search(r"\s", url):
        return None
    text = strip_html(node.findtext("description") or "")
    return FeedItem(
        title=title if len(title) <= TITLE_CHARS else title[: TITLE_CHARS - 1] + "…",
        url=url,
        url_key=key,
        published=parse_date(node.findtext("pubDate")),
        # CVE ids come from the whole text, before the excerpt is cut
        excerpt=drop_wordpress_footer(text)[:EXCERPT_CHARS].rstrip(),
        cves=find_cves(f"{title} {text}"),
    )


def parse_feed(body: bytes) -> list[FeedItem]:
    """Every item with a title and a web link, in feed order."""
    try:
        root = fromstring(body)
    except DefusedXmlException:
        raise FeedError("unsafe-xml") from None
    except (ParseError, ValueError, LookupError):
        raise FeedError("broken-xml") from None
    if root.tag != "rss" or root.find("channel") is None:
        raise FeedError("not-rss")
    return [i for i in (_item(n) for n in root.iterfind("channel/item")) if i]
