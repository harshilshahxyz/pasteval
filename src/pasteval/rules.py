"""Detection rules.

A rule is a name plus a compiled regular expression. To support a new kind of
sensitive value, add a Rule to RULES and write tests for it. Nothing else in
the application needs to change.

Order matters only as a tie-breaker: when two rules match exactly the same
span of text, the rule listed first wins.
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
    pattern:   compiled regex that matches the value.
    normalize: turns a matched value into the key used to decide whether two
               matches are "the same value". Emails lower-case here so that
               Alex@Example.com and alex@example.com share one placeholder.
    """

    name: str
    pattern: re.Pattern[str]
    normalize: Callable[[str], str] = _unchanged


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

RULES: tuple[Rule, ...] = (EMAIL,)
