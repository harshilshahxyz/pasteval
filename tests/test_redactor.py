import re

from pasteval.redactor import redact
from pasteval.rules import Rule


def test_single_email() -> None:
    result = redact("My email is alex@example.com.")
    assert result.text == "My email is [EMAIL_1]."
    assert result.counts == {"EMAIL": 1}


def test_different_emails_get_different_placeholders() -> None:
    result = redact("a@example.com and b@example.com")
    assert result.text == "[EMAIL_1] and [EMAIL_2]"
    assert result.counts == {"EMAIL": 2}


def test_repeated_email_reuses_its_placeholder() -> None:
    result = redact("a@example.com, b@example.com, a@example.com")
    assert result.text == "[EMAIL_1], [EMAIL_2], [EMAIL_1]"
    assert result.counts == {"EMAIL": 3}


def test_emails_compare_case_insensitively() -> None:
    result = redact("Alex@Example.com / alex@example.com")
    assert result.text == "[EMAIL_1] / [EMAIL_1]"


def test_text_without_sensitive_data_is_unchanged() -> None:
    text = "Nothing to see here.\n\tJust   ordinary text @ 5pm.\n"
    result = redact(text)
    assert result.text == text
    assert result.counts == {}


def test_empty_input() -> None:
    assert redact("").text == ""


def test_multiline_formatting_is_preserved() -> None:
    text = "Hi, I'm Alex.\n  My email is alex@example.com.\r\n\r\nThanks!\n"
    expected = "Hi, I'm Alex.\n  My email is [EMAIL_1].\r\n\r\nThanks!\n"
    assert redact(text).text == expected


def test_unicode_text_is_preserved() -> None:
    text = "Привет 👋 — écris à zoé: zoe@example.com。ありがとう"
    expected = "Привет 👋 — écris à zoé: [EMAIL_1]。ありがとう"
    assert redact(text).text == expected


def test_output_is_deterministic() -> None:
    text = "b@example.com a@example.com b@example.com"
    assert redact(text) == redact(text)


def test_numbering_is_per_type_and_dropped_overlaps_use_no_number() -> None:
    rules = [
        Rule(name="PAIR", pattern=re.compile(r"cat dog")),
        Rule(name="WORD", pattern=re.compile(r"cat|dog")),  # overlaps PAIR
        Rule(name="NUM", pattern=re.compile(r"\d+")),
    ]
    result = redact("cat dog 42 dog 7 42", rules)
    # PAIR is listed first, so it beats WORD's "cat" at the same start. The
    # "dog" swallowed inside it is dropped, so the later standalone "dog" is
    # WORD_1, not WORD_2.
    assert result.text == "[PAIR_1] [NUM_1] [WORD_1] [NUM_2] [NUM_1]"
    assert result.counts == {"PAIR": 1, "NUM": 3, "WORD": 1}


TOKEN_A = "ghp_" + "a1B2" * 9
TOKEN_B = "ghp_" + "A1b2" * 9  # same letters, different case: a different token


def test_github_tokens_and_emails_are_numbered_separately() -> None:
    text = f"mail alex@example.com\ntoken {TOKEN_A}\nagain {TOKEN_A} and {TOKEN_B}\n"
    result = redact(text)
    assert result.text == (
        "mail [EMAIL_1]\n"
        "token [GITHUB_TOKEN_1]\n"
        "again [GITHUB_TOKEN_1] and [GITHUB_TOKEN_2]\n"
    )
    assert result.counts == {"EMAIL": 1, "GITHUB_TOKEN": 3}


def test_token_in_git_remote_url_keeps_the_host_readable() -> None:
    result = redact(f"origin https://{TOKEN_A}@github.com/acme/app.git (push)")
    assert result.text == "origin https://[GITHUB_TOKEN_1]@github.com/acme/app.git (push)"
