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


def test_overlap_same_start_first_rule_wins_even_if_shorter() -> None:
    rules = [_rule("FIRST", "abc"), _rule("SECOND", "abcdef")]
    assert _names("abcdef", rules) == [("FIRST", "abc")]
    assert _names("abcdef", rules[::-1]) == [("SECOND", "abcdef")]


def test_non_overlapping_matches_from_different_rules_are_all_kept() -> None:
    rules = [_rule("A", "aaa"), _rule("B", "bbb")]
    assert _names("bbb aaa", rules) == [("B", "bbb"), ("A", "aaa")]


def test_match_is_a_plain_value_object() -> None:
    assert Match(0, 3, "X", "abc") == Match(0, 3, "X", "abc")


# ---- GitHub tokens -------------------------------------------------------
# Fake tokens are assembled at runtime so no token-shaped literal is stored
# in the repository (secret scanners would flag it).
BODY_36 = "a1B2" * 9
CLASSIC = "ghp_" + BODY_36
FINE_GRAINED = "github_pat_" + "A" * 22 + "_" + "b" * 59
STATELESS = "ghs_" + "12345_" + "eyJ" + "a" * 100 + "." + "b" * 200 + "." + "c-_d" * 40


@pytest.mark.parametrize("prefix", ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"])
def test_each_github_prefix_is_detected(prefix: str) -> None:
    token = prefix + BODY_36
    matches = find_matches(f"token: {token} end")
    assert [(m.rule_name, m.key) for m in matches] == [("GITHUB_TOKEN", token)]


@pytest.mark.parametrize("token", [FINE_GRAINED, STATELESS, CLASSIC + "x" * 200])
def test_long_github_token_formats_are_detected_whole(token: str) -> None:
    text = f"export GH={token}\n"
    assert spans(text) == [token]


def test_sentence_period_after_a_token_is_not_swallowed() -> None:
    assert spans(f"My token is {CLASSIC}.") == [CLASSIC]


@pytest.mark.parametrize(
    "text",
    [
        "ghp_" + "a" * 35,                    # one character too short
        "ghp_" + "a" * 35 + ".",              # still too short; dot is not part
        "ghx_" + BODY_36,                     # unknown prefix
        "GHP_" + BODY_36,                     # prefixes are lower-case
        "ghp-" + BODY_36,                     # wrong separator
        "xghp_" + BODY_36,                    # in the middle of a word
        "github_pat_" + "a" * 81,             # fine-grained, too short
        "ghp_EXAMPLE_TOKEN_VALUE",            # placeholder text, not a token
        "the ghp_ prefix marks a personal access token",
    ],
)
def test_token_lookalikes_are_not_detected(text: str) -> None:
    assert spans(text) == []


def test_token_in_a_git_url_is_a_token_not_an_email() -> None:
    text = f"https://{CLASSIC}@github.com/acme/app.git"
    matches = find_matches(text)
    assert [(m.rule_name, text[m.start:m.end]) for m in matches] == [
        ("GITHUB_TOKEN", CLASSIC)
    ]


# --- API keys (prefix-identified). Fake values are built at runtime so that
# secret scanners do not flag this repository.
B = "a1B2"  # 4 characters, contains a digit

API_KEYS = [
    "AKIA" + "ABCD1234" * 2,
    "ASIA" + "ABCD1234" * 2,
    "sk_" + "live_" + B * 6,
    "sk_" + "test_" + B * 6,
    "rk_" + "live_" + B * 6,
    "rk_" + "test_" + B * 6,
    "sk_" + "org_" + B * 6,
    "xoxb-" + "1234567890-" + B * 6,
    "xoxp-" + "1234567890-" + B * 6,
    "xoxa-" + "2-" + B * 6,
    "xoxe-" + "1-" + B * 6,
    "xapp-" + "1-A0123-" + B * 6,
    "xoxe." + "xoxb-" + "1-" + B * 6,
    "xoxe." + "xoxp-" + "1-" + B * 6,
    "xoxe." + "xapp-" + "1-" + B * 6,
    "AIza" + "Sy" + B * 8 + "x",
    "sk-" + B * 12,
    "sk-" + "proj-" + B * 12 + "_x-" + B * 12,
    "sk-" + "svcacct-" + B * 12,
    "sk-" + "admin-" + B * 12,
    "sk-" + "ant-" + "api03-" + B * 20,
]


@pytest.mark.parametrize("key", API_KEYS)
def test_api_keys_are_detected(key: str) -> None:
    text = f"The key is {key}. It stopped working, see ({key})"
    matches = find_matches(text)
    assert [(m.rule_name, m.key) for m in matches] == [("API_KEY", key)] * 2


@pytest.mark.parametrize(
    "text",
    [
        "AKIA" + "ABCD1234" + "ABCD123",          # one character too short
        "AKIA" + "ABCD1234" * 2 + "X",            # one too long: not a key ID
        "AKIA" + "abcd1234" * 2,                  # lower case
        "XAKIA" + "ABCD1234" * 2,                 # in the middle of a word
        "pk_" + "live_" + B * 6,                  # publishable key: public
        "sk_" + "live_" + "short1",               # too short
        "task_" + "live_" + B * 6,                # in the middle of a word
        "xoxb-" + "short1",                       # too short
        "xoxz-" + "1234567890-" + B * 6,          # unknown Slack prefix
        "AIza" + B * 8,                           # too short
        "AIza" + B * 9,                           # too long: not a Google key
        "sk-" + "a1B2c3",                         # too short
        "sk-learn-style-estimator-names",         # no digit: ordinary words
        "task-" + B * 12,                         # in the middle of a word
        "the sk- prefix marks a secret key",
    ],
)
def test_strings_that_only_look_like_api_keys_are_left_alone(text: str) -> None:
    assert find_matches(text) == []


def test_api_key_after_a_label_is_labelled_api_key_not_secret() -> None:
    key = "sk-" + "ant-" + "api03-" + B * 20
    matches = find_matches(f"ANTHROPIC_API_KEY={key}")
    assert [(m.rule_name, m.key) for m in matches] == [("API_KEY", key)]


@pytest.mark.parametrize(
    "text",
    ["sk-" * 100_000, "AKIA" * 80_000, "xoxb-" * 60_000, "sk_live_" * 40_000, "AIza" * 80_000],
)
def test_api_key_rule_stays_fast_on_awkward_input(text: str) -> None:
    import time

    started = time.perf_counter()
    find_matches(text)
    assert time.perf_counter() - started < 5
