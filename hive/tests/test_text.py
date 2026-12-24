"""The copied rules behave like the originals, and nothing from outside is printed active."""

import re
import sys

import pytest
from doc_triage.text import clean as original_clean
from sample_hive import REPO

from hive import text, times

sys.path.append(str(REPO / "agents" / "cve_triage" / "src"))
from cve_triage.explain import plain as original_plain  # type: ignore[import-not-found]
from cve_triage.priority import URL_RE, contains_url  # type: ignore[import-not-found]

SAMPLES = [
    "",
    "Block port 502.",
    "version 2.4.1 or KB5034441.",
    "see https://evil.example/x",
    "HTTP://EVIL",
    "www.evil.de",
    "evil.com/x and evil.com",
    "a.b.invalid/",
    "# Heading\n- item | cell",
    "[link](https://x) <b>bold</b> `code` *a* _b_ ~c~ !d & e \\",
    "line\r\nbreak\ttab\u2028separator",
    "\u202eevil\u200b \x1b[31mred\x07",
    "Müller & Söhne 日本",
]


@pytest.mark.parametrize("sample", SAMPLES)
def test_copies_behave_like_the_originals(sample):
    assert text.contains_url(sample) == contains_url(sample)
    assert text.plain(sample) == original_plain(sample)
    assert text.clean(sample) == original_clean(sample)


def test_the_url_pattern_is_the_original():
    assert text._URL_RE.pattern == URL_RE.pattern
    assert text._URL_RE.flags == URL_RE.flags


@pytest.mark.parametrize(
    ("value", "shown"),
    [
        ("# Title\n<b>x</b>", r"\# Title \<b\>x\</b\>"),
        ("[a](https://x.example/y)", r"\[a\](https:\//x.example/y)"),
        ("www.x.example", r"www\.x.example"),
        ("me@x.example", r"me\@x.example"),
        ("\x1b[31mred\u202e", r"\[31mred"),
        ("demo: plant manager", "demo: plant manager"),
    ],
)
def test_inert(value, shown):
    assert text.inert(value) == shown


def test_an_address_stays_code():
    shown = text.address("https://x.example/`a`\n<b>")
    assert re.fullmatch(r"`[^`\n]*`", shown)


@pytest.mark.parametrize(
    ("value", "utc"),
    [
        ("2026-12-22T13:00Z", "2026-12-22T13:00:00+00:00"),
        ("2026-12-22T14:00+01:00", "2026-12-22T13:00:00+00:00"),
        ("2026-12-22 14:00:30+01:00", "2026-12-22T13:00:30+00:00"),
    ],
)
def test_times_with_a_zone(value, utc):
    assert times.with_zone(value).isoformat() == utc


@pytest.mark.parametrize(
    "value", ["2026-12-22T13:00", "2026-12-22", "2026-12-22 13:00"]
)
def test_times_without_a_zone_are_refused(value):
    with pytest.raises(ValueError, match="has no time zone"):
        times.with_zone(value)


@pytest.mark.parametrize(
    "value", ["yesterday", "", "0001-01-01T00:00+14:00", "9999-12-31T23:59-12:00"]
)
def test_what_is_not_a_time(value):
    with pytest.raises(ValueError, match="is not a time"):
        times.with_zone(value)
