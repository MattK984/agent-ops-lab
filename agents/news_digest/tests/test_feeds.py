"""Parser, URL key and dates, one made-up feed per trait of the real ones (spec section 1)."""

from datetime import UTC, datetime

import pytest
from support import at, entry, feed

from news_digest.feeds import (
    FeedError,
    drop_wordpress_footer,
    parse_date,
    parse_feed,
    strip_html,
    url_key,
)

LINK = "https://a.test/1"


def one(*args, **kw):
    (item,) = parse_feed(feed(entry(*args, **kw)))
    return item


def test_two_digit_year():
    item = one("T", LINK, "Thu, 17 Dec 26 12:00:00 +0000")
    assert item.published == datetime(2026, 12, 17, 12, tzinfo=UTC)


@pytest.mark.parametrize(
    ("text", "want"),
    [
        ("Mon, 21 Dec 2026 10:00:00 +0100", at(21)),
        ("Mon, 21 Dec 2026 09:00:00 GMT", at(21)),
        ("2026-12-21T09:00:00Z", at(21)),
        ("2026-12-21T09:00:00", at(21)),
        ("soon", None),
        ("", None),
        (None, None),
        ("Mon, 99 Dec 2026 10:00:00 +0000", None),
        ("0001-01-01T00:00:00+14:00", None),
    ],
)
def test_dates(text, want):
    assert parse_date(text) == want


def test_large_html_description_keeps_late_cve_and_short_excerpt():
    filler = "<p>word <b>bold</b></p>" * 60_000  # over 1 MB, as at CISA
    item = one("T", LINK, at(21), filler + "<td>cve-2026-7777</td>")
    assert len(filler) > 1_000_000
    assert item.cves == ("CVE-2026-7777",)
    assert item.excerpt.startswith("word bold word bold")
    assert 1490 < len(item.excerpt) <= 1500


def test_cve_ids_from_title_and_text():
    item = one("Fix for CVE-2026-1001", LINK, at(21), "CVE-2026-20002, CVE-2026-1001")
    assert item.cves == ("CVE-2026-1001", "CVE-2026-20002")


def test_html_and_whitespace_removed():
    text = "<style>p{}</style><p>One</p>\n\n<p>two&nbsp;<i>th</i>ree</p><script>x()</script>"
    assert strip_html(text) == "One two three"


def test_wordpress_footer_removed():
    item = one(
        "T",
        LINK,
        at(21),
        '<p>Teaser.</p><p>The post <a href="x">T</a> appeared first on <a>Site</a>.</p>',
    )
    assert item.excerpt == "Teaser."
    assert (
        drop_wordpress_footer("The post office was hit.") == "The post office was hit."
    )


def test_title_entities():
    assert one("Safety &#038; AI &#8217;26", LINK, at(21)).title == "Safety & AI ’26"


def test_title_markup_is_text():
    assert one("<b>Plant</b> <script>x</script>", LINK, at(21)).title == "Plant x"


def test_unusable_items_are_skipped():
    body = feed(
        entry("", LINK, at(21)),
        entry("No link", "", at(21)),
        entry("Script link", "javascript:alert(1)", at(21)),
        entry("Long link", "https://a.test/" + "x" * 2000, at(21)),
        entry("Good", LINK, at(21)),
    )
    assert [i.title for i in parse_feed(body)] == ["Good"]


def test_long_title_is_cut():
    assert len(one("x" * 5000, LINK, at(21)).title) == 300


@pytest.mark.parametrize(
    ("body", "kind"),
    [
        (b"<rss><channel>", "broken-xml"),
        (b"", "broken-xml"),
        (b"<html><body/></html>", "not-rss"),
        (
            b'<!DOCTYPE r [<!ENTITY a "x"><!ENTITY b "&a;&a;">]><rss><channel>&b;</channel></rss>',
            "unsafe-xml",
        ),
    ],
)
def test_bad_documents(body, kind):
    with pytest.raises(FeedError) as e:
        parse_feed(body)
    assert e.value.kind == kind


@pytest.mark.parametrize(
    "url",
    [
        "https://A.test/x",
        "https://a.test/x/",
        "https://a.test/x#part",
        "https://a.test/x?utm_source=rss&utm_medium=feed",
        "https://a.test/x/?UTM_campaign=1#top",
    ],
)
def test_url_key_same_article(url):
    assert url_key(url) == "https://a.test/x"


def test_url_key_keeps_what_matters():
    assert (
        url_key("https://a.test/X?id=1&utm_a=2&b=%20") == "https://a.test/X?id=1&b=%20"
    )
    for bad in ("ftp://a.test/x", "/x", "https://", "mailto:a@b.test"):
        with pytest.raises(ValueError):
            url_key(bad)
