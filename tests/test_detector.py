import re

import pytest

from pasteval.detector import Match, find_matches
from pasteval.rules import Rule


def spans(text: str) -> list[str]:
    """The pieces of `text` that were detected, for readable assertions."""
    return [text[m.start:m.end] for m in find_matches(text)]


@pytest.mark.parametrize(
    "text, expected",
    [
        ("alex@example.com", ["alex@example.com"]),
        ("Mail alex@example.com.", ["alex@example.com"]),  # sentence period
        ("<alex@example.com>", ["alex@example.com"]),
        ("mailto:alex@example.com", ["alex@example.com"]),
        ("first.last+tag@mail.example.co.uk", ["first.last+tag@mail.example.co.uk"]),
        ("a@example.com,b@example.org", ["a@example.com", "b@example.org"]),
        ("USER_1@EXAMPLE.COM", ["USER_1@EXAMPLE.COM"]),
    ],
)
def test_emails_are_detected(text: str, expected: list[str]) -> None:
    assert spans(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "no sensitive data here",
        "@handle on social media",
        "user@localhost",            # no dot in the domain
        "user@example",              # no top-level domain
        "user@example.c",            # top-level domain too short
        "user@.com",
        "user@-example.com",
        "price is 5@ each",
        "a @ b.com",
        "decorator @app.route",
        "git@",
    ],
)
def test_incomplete_or_lookalike_text_is_not_detected(text: str) -> None:
    assert spans(text) == []


def test_matches_are_in_text_order_with_normalized_key() -> None:
    matches = find_matches("B@Example.com then a@example.com")
    assert [(m.start, m.rule_name, m.key) for m in matches] == [
        (0, "EMAIL", "b@example.com"),
        (19, "EMAIL", "a@example.com"),
    ]


def test_repr_never_contains_the_value() -> None:
    (match,) = find_matches("alex@example.com")
    assert "alex" not in repr(match)
    assert "example.com" not in repr(match)


# The overlap rule is tested with made-up rules so it does not depend on
# which real rules exist.
def _rule(name: str, pattern: str) -> Rule:
    return Rule(name=name, pattern=re.compile(pattern))


def _names(text: str, rules: list[Rule]) -> list[tuple[str, str]]:
    return [(m.rule_name, text[m.start:m.end]) for m in find_matches(text, rules)]


def test_overlap_earliest_start_wins() -> None:
    rules = [_rule("LATE", "cdef"), _rule("EARLY", "abcd")]
    assert _names("abcdef", rules) == [("EARLY", "abcd")]


def test_overlap_same_start_longest_wins() -> None:
    rules = [_rule("SHORT", "abc"), _rule("LONG", "abcdef")]
    assert _names("abcdef", rules) == [("LONG", "abcdef")]


def test_overlap_same_span_first_rule_wins() -> None:
    rules = [_rule("FIRST", "abc"), _rule("SECOND", "abc")]
    assert _names("abc", rules) == [("FIRST", "abc")]


def test_non_overlapping_matches_from_different_rules_are_all_kept() -> None:
    rules = [_rule("A", "aaa"), _rule("B", "bbb")]
    assert _names("bbb aaa", rules) == [("B", "bbb"), ("A", "aaa")]


def test_match_is_a_plain_value_object() -> None:
    assert Match(0, 3, "X", "abc") == Match(0, 3, "X", "abc")
