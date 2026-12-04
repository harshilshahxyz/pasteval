"""Detection rules.

A rule is a name plus a compiled regular expression. To support a new kind of
sensitive value, add a Rule to RULES and write tests for it. Nothing else in
the application needs to change.

Order is a priority list: when two rules match text starting at the same
position, the rule listed first wins. Put specific secrets (tokens, keys)
before general patterns (email), so that a token inside
"https://<token>@github.com" is labelled as a token, not as an email.

Two kinds of rule live here:

  * Shape rules recognize a value by what it looks like (an email address, a
    token with a known prefix).
  * Context rules recognize a value by what surrounds it (the text after
    "password=", after "Bearer", or between ":" and "@" in a URL). Their
    pattern contains a group named "value"; only that part is redacted, so
    the label next to it stays readable.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass


def _unchanged(value: str) -> str:
    return value


@dataclass(frozen=True)
class Rule:
    """One kind of sensitive value.

    name:      used in the placeholder, e.g. "EMAIL" gives "[EMAIL_1]".
               Several rules may share a name (see the SECRET rules).
    pattern:   compiled regex. If it has a group named "value", only that
               group is redacted; otherwise the whole match is.
    normalize: turns a matched value into the key used to decide whether two
               matches are "the same value". Emails lower-case here so that
               Alex@Example.com and alex@example.com share one placeholder.
    """

    name: str
    pattern: re.Pattern[str]
    normalize: Callable[[str], str] = _unchanged


# --------------------------------------------------------------------------
# Email addresses, deliberately conservative (ASCII only):
#   - the local part starts with a letter or digit
#   - the domain needs at least one dot and a letter-only ending of 2+ letters
#   - the lookbehind/lookahead stop us matching the middle of a longer token
# Internationalized addresses (non-ASCII) are not detected.
_EMAIL_PATTERN = re.compile(
    r"(?<![A-Za-z0-9._%+-])"                              # not mid-token
    r"[A-Za-z0-9][A-Za-z0-9._%+-]*"                       # local part
    r"@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+"    # domain labels
    r"[A-Za-z]{2,}"                                       # top-level domain
    r"(?![A-Za-z0-9-])"                                   # domain really ends
)

EMAIL = Rule(name="EMAIL", pattern=_EMAIL_PATTERN, normalize=str.lower)


# --------------------------------------------------------------------------
# GitHub tokens. Sources (checked November 2026):
#   https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github
#   https://github.blog/changelog/2026-05-15-github-app-installation-tokens-per-request-override-header
#
# Two shapes:
#   1. ghp_ / gho_ / ghu_ / ghs_ / ghr_ followed by 36 or more characters.
#      Older tokens are exactly 36 letters/digits. Since 2026, ghs_ tokens are
#      about 520 characters and contain dots, hyphens and underscores, so we
#      follow GitHub's own advice: allow those characters and set only a
#      minimum length. The final character may not be a dot, so the full stop
#      ending a sentence is not swallowed.
#   2. github_pat_ followed by 82 or more letters/digits/underscores.
_GITHUB_TOKEN_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_])"                                  # not mid-word
    r"(?:"
    r"gh[pousr]_[A-Za-z0-9._-]{35,}[A-Za-z0-9_-]"
    r"|"
    r"github_pat_[A-Za-z0-9_]{82,}"
    r")"
)

GITHUB_TOKEN = Rule(name="GITHUB_TOKEN", pattern=_GITHUB_TOKEN_PATTERN)


# --------------------------------------------------------------------------
# API keys recognized by a vendor prefix. Only prefix-identified secrets: no
# entropy guessing. Prefixes were checked against vendor documentation in
# November 2026; lengths are minimums, because vendors change them.
#   AWS:       https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html
#   Stripe:    https://docs.stripe.com/keys
#   Slack:     https://docs.slack.dev/authentication/tokens
#   Google:    https://cloud.google.com/docs/authentication/api-keys
#   OpenAI:    https://platform.openai.com/docs/api-reference/authentication
#   Anthropic: https://docs.claude.com/en/api/overview
#
#   - AWS access key IDs: AKIA or ASIA + exactly 16 upper-case letters/digits.
#   - Stripe secret and restricted keys: sk_live_, sk_test_, rk_live_,
#     rk_test_, sk_org_. Publishable pk_ keys are public, so they are left.
#   - Slack: xoxb-, xoxp-, xoxa-, xoxe-, xapp-, and rotated tokens that start
#     with "xoxe." (for example xoxe.xoxb-).
#   - Google: AIza + exactly 35 characters.
#   - OpenAI and Anthropic: sk- followed by 20+ characters, which also covers
#     sk-proj-, sk-svcacct-, sk-admin- and sk-ant-. The value must contain a
#     digit, so a hyphenated phrase such as "sk-learn-style-estimator-names"
#     is not mistaken for a key.
_API_KEY_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_-])"                                 # not mid-word
    r"(?:"
    r"(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])"
    r"|"
    r"(?:[sr]k_(?:live|test)|sk_org)_[A-Za-z0-9_]{15,}[A-Za-z0-9]"
    r"|"
    r"(?:xoxe\.)?(?:xox[bpae]|xapp)-[A-Za-z0-9-]{19,}[A-Za-z0-9]"
    r"|"
    r"AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"
    r"|"
    r"sk-(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{19,}[A-Za-z0-9]"
    r")"
)

API_KEY = Rule(name="API_KEY", pattern=_API_KEY_PATTERN)


# --------------------------------------------------------------------------
# Private key blocks ("-----BEGIN ... PRIVATE KEY-----"). The whole block is
# replaced. If the END line is missing (a truncated paste), the BEGIN line and
# the base64 lines directly after it are still redacted. The search for the
# END line is capped at 16,000 characters (more than the largest common key)
# so that odd input cannot make the search slow.
_PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
    r"(?:"
    r"[\s\S]{0,16000}?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----"  # complete
    r"|"
    r"(?:\r?\n[A-Za-z0-9+/=]{16,}[ \t]*)*"                # truncated block
    r")"
)

PRIVATE_KEY = Rule(name="PRIVATE_KEY", pattern=_PRIVATE_KEY_PATTERN)


# --------------------------------------------------------------------------
# Context rules. All four produce [SECRET_n] placeholders.
#
# The principle is "two signals": we need a secret-looking label AND a
# secret-looking value before redacting. One signal alone is not enough,
# because ordinary writing and source code are full of the word "password".

# A label such as password, DB_PASSWORD, api_key, "client_secret", API key.
# The keyword must END the label, so "token_count" and "max_tokens" do not
# count. Then comes ":" or "=".
_LABEL = (
    r"(?<![A-Za-z0-9_.-])"
    r"[A-Za-z0-9_.-]*"
    r"(?i:password|passwd|passphrase|secret|token"
    r"|api[ _-]?key|access[ _-]?key|secret[ _-]?key|private[ _-]?key)"
    r"[\"']?\s*[:=]\s*"
)

# Characters that may appear in an unquoted secret.
_SECRET_CHARS = r"A-Za-z0-9_\-+/=.~!@#%^&*"

# password = "hunter2xyz"   /   "api_key": 'abc...'
# Quoted, 6+ characters, no spaces, not a template placeholder like
# "${TOKEN}", "<your-token>" or "{{ secret }}".
_SECRET_QUOTED = Rule(
    name="SECRET",
    pattern=re.compile(
        _LABEL
        + r"(?P<quote>[\"'])"
        + r"(?P<value>(?![<${%])[^\s\"'`]{6,})"
        + r"(?P=quote)"
    ),
)

# DB_PASSWORD=hunter2xyz   /   token: 9f8e7d6c5b4a
# Unquoted, so we are stricter: 8+ characters with at least one digit, and
# the value must end cleanly (so "password = get_password(1)" is left alone).
_SECRET_UNQUOTED = Rule(
    name="SECRET",
    pattern=re.compile(
        _LABEL
        + rf"(?P<value>(?=[{_SECRET_CHARS}]*\d)"
        + rf"[{_SECRET_CHARS}]{{7,}}[A-Za-z0-9_\-+/=~!@#%^&*])"
        + r"(?=$|[\s,;)\]}\"'.])"
    ),
)

# Authorization: Bearer eyJhbGciOi...
_SECRET_BEARER = Rule(
    name="SECRET",
    pattern=re.compile(
        r"(?<![A-Za-z0-9])(?i:bearer)\s+"
        r"(?P<value>[A-Za-z0-9._~+/=-]{20,})"
    ),
)

# postgres://admin:hunter2@db.example.com  -> only the password part.
_SECRET_URL_PASSWORD = Rule(
    name="SECRET",
    pattern=re.compile(
        r"(?<![A-Za-z0-9+.-])"             # start of the scheme, not mid-word
        r"[A-Za-z][A-Za-z0-9+.-]*://"      # scheme
        r"[^\s:/@]+:"                      # user name
        r"(?P<value>(?![<${%])[^\s:/@]+)"  # password
        r"@"
    ),
)


# Priority order: specific secrets first, general patterns last.
RULES: tuple[Rule, ...] = (
    PRIVATE_KEY,
    GITHUB_TOKEN,
    API_KEY,
    _SECRET_URL_PASSWORD,
    _SECRET_BEARER,
    _SECRET_QUOTED,
    _SECRET_UNQUOTED,
    EMAIL,
)
