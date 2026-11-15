"""Tests for context rules: secrets recognized by what surrounds them."""

import time

import pytest

from pasteval.redactor import redact

GITHUB = "ghp_" + "a1B2" * 9

# PEM markers are assembled at runtime so that secret scanners do not flag
# this file.
BEGIN = "-----BEGIN " + "RSA PRIVATE KEY-----"
END = "-----END " + "RSA PRIVATE KEY-----"
BODY = "\n".join(["MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" * 2] * 3)


@pytest.mark.parametrize(
    "text, expected",
    [
        # .env files and shell
        ("DB_PASSWORD=hunter2xyz", "DB_PASSWORD=[SECRET_1]"),
        ("export API_KEY=abc123def456\n", "export API_KEY=[SECRET_1]\n"),
        ("AWS_SECRET_ACCESS_KEY=wJalr/K7MDENG+bPxRfi9", "AWS_SECRET_ACCESS_KEY=[SECRET_1]"),
        # YAML and prose
        ("password: Tr0ub4dor&3", "password: [SECRET_1]"),
        ("My API key: 9f8e7d6c5b4a please help", "My API key: [SECRET_1] please help"),
        ("the token: 9f8e7d6c5b4a.", "the token: [SECRET_1]."),
        # quoted values in code and JSON
        ('password = "correcthorse"', 'password = "[SECRET_1]"'),
        ("client_secret='s3cr3t-value'", "client_secret='[SECRET_1]'"),
        ('{"api_key": "abcdef"}', '{"api_key": "[SECRET_1]"}'),
        ('connect(user="app", password="hunter2xyz")', 'connect(user="app", password="[SECRET_1]")'),
        # Authorization headers
        (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.abc_DEF-123",
            "Authorization: Bearer [SECRET_1]",
        ),
        ('curl -H "authorization: bearer 0123456789abcdefghij"', 'curl -H "authorization: bearer [SECRET_1]"'),
        # passwords inside URLs
        (
            "postgres://admin:hunter2@db.example.com:5432/app",
            "postgres://admin:[SECRET_1]@db.example.com:5432/app",
        ),
        ("redis://default:p4ss@10.0.0.5:6379", "redis://default:[SECRET_1]@10.0.0.5:6379"),
    ],
)
def test_secrets_are_redacted_and_labels_stay_readable(text: str, expected: str) -> None:
    assert redact(text).text == expected


@pytest.mark.parametrize(
    "text",
    [
        # prose that merely mentions the words
        "Please reset my password: it stopped working yesterday.",
        "Password: see the wiki",
        "A token is a unit of text.",
        "The secret to good bread is time.",
        # code that handles secrets without containing one
        "password = input()",
        "password = get_password(1)",
        "token = tokens[0]",
        'api_key = os.environ["API_KEY"]',
        "secret_key = settings.SECRET_KEY",
        "login(password=password)",
        'print("token: " + token + "!")',
        # the keyword is not the end of the label
        "max_tokens: 4096tokens",
        "token_count = 12345678",
        "password_policy: min8chars",
        # template placeholders and masked values
        'password = "${DB_PASSWORD}"',
        'token = "<your-token-here>"',
        'api_key: "{{ api_key }}"',
        "password: ********",
        "postgres://admin:${PASSWORD}@db.example.com/app",
        # too short to be convincing
        "token: abc1",
        'pin_secret = "1234"',
        "bearer of bad news",
        # URLs without credentials
        "http://localhost:8080/path",
        "https://example.com/a:b@c",
    ],
)
def test_text_without_a_real_secret_is_unchanged(text: str) -> None:
    assert redact(text).text == text


def test_same_secret_gets_the_same_placeholder_across_contexts() -> None:
    text = 'PASSWORD=hunter2xyz\npassword: "hunter2xyz"\nother_password=an0ther-one\n'
    assert redact(text).text == (
        'PASSWORD=[SECRET_1]\npassword: "[SECRET_1]"\nother_password=[SECRET_2]\n'
    )


def test_a_known_token_keeps_its_specific_label() -> None:
    text = f'GITHUB_TOKEN={GITHUB}\ntoken = "{GITHUB}"\nAuthorization: Bearer {GITHUB}\n'
    assert redact(text).text == (
        "GITHUB_TOKEN=[GITHUB_TOKEN_1]\n"
        'token = "[GITHUB_TOKEN_1]"\n'
        "Authorization: Bearer [GITHUB_TOKEN_1]\n"
    )


def test_url_password_wins_over_the_email_lookalike() -> None:
    # "hunter2@db.example.com" looks like an email; it is a password + host.
    result = redact("mysql://root:hunter2@db.example.com/shop")
    assert result.text == "mysql://root:[SECRET_1]@db.example.com/shop"
    assert result.counts == {"SECRET": 1}


def test_private_key_block_is_replaced_whole() -> None:
    text = f"my key:\n{BEGIN}\n{BODY}\n{END}\nthanks\n"
    result = redact(text)
    assert result.text == "my key:\n[PRIVATE_KEY_1]\nthanks\n"
    assert result.counts == {"PRIVATE_KEY": 1}


def test_truncated_private_key_is_still_redacted() -> None:
    text = f"{BEGIN}\n{BODY}\n\nIt fails with this key, why?"
    assert redact(text).text == "[PRIVATE_KEY_1]\n\nIt fails with this key, why?"


def test_public_key_block_is_left_alone() -> None:
    text = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----\n"
    assert redact(text).text == text


def test_realistic_env_file() -> None:
    text = (
        "# local settings\n"
        "DEBUG=true\n"
        "PORT=8080\n"
        "DATABASE_URL=postgres://app:s3cretpw@localhost:5432/app\n"
        "SECRET_KEY=django-insecure-4x7k2m9p\n"
        "ADMIN_EMAIL=admin@example.com\n"
    )
    assert redact(text).text == (
        "# local settings\n"
        "DEBUG=true\n"
        "PORT=8080\n"
        "DATABASE_URL=postgres://app:[SECRET_1]@localhost:5432/app\n"
        "SECRET_KEY=[SECRET_2]\n"
        "ADMIN_EMAIL=[EMAIL_1]\n"
    )


@pytest.mark.parametrize(
    "text",
    [
        "a" * 300_000,                       # regression: URL rule was quadratic
        "password" * 40_000,
        ("-----BEGIN " + "RSA PRIVATE KEY-----\nx\n") * 1_000,
        "a@" * 100_000,
        # a log with a different session token on every line
        "".join(f"GET /items token=s{n:07d}x ok\n" for n in range(40_000)),
    ],
)
def test_awkward_large_input_stays_fast(text: str) -> None:
    started = time.perf_counter()
    redact(text)
    assert time.perf_counter() - started < 5


def test_a_learned_secret_is_redacted_wherever_else_it_appears() -> None:
    text = (
        "DB_PASSWORD=hunter2xyz\n"
        "I typed hunter2xyz by hand and it failed.\n"
        "Is (hunter2xyz) too short? Not hunter2xyzzy though.\n"
    )
    assert redact(text).text == (
        "DB_PASSWORD=[SECRET_1]\n"
        "I typed [SECRET_1] by hand and it failed.\n"
        "Is ([SECRET_1]) too short? Not hunter2xyzzy though.\n"
    )


def test_a_learned_secret_is_found_even_before_its_label() -> None:
    text = "hunter2 keeps failing.\nURL: postgres://app:hunter2@db.example.com/shop\n"
    assert redact(text).text == (
        "[SECRET_1] keeps failing.\nURL: postgres://app:[SECRET_1]@db.example.com/shop\n"
    )


def test_short_learned_secrets_are_not_searched_for_elsewhere() -> None:
    # "p4ss" is redacted in the URL, but too short to hunt for in other text.
    text = "redis://default:p4ss@cache.example.com and p4ss again"
    assert redact(text).text == "redis://default:[SECRET_1]@cache.example.com and p4ss again"
