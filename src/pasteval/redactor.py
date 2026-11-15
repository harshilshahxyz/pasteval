"""Replace detected values with numbered placeholders."""

from collections.abc import Sequence
from dataclasses import dataclass

from pasteval.detector import find_matches
from pasteval.rules import RULES, Rule


@dataclass(frozen=True)
class RedactionResult:
    """The redacted text plus how many values of each type were replaced.

    `counts` contains only type names and numbers, never the values, so it is
    safe to show to the user.
    """

    text: str
    counts: dict[str, int]


def redact(text: str, rules: Sequence[Rule] = RULES) -> RedactionResult:
    """Return `text` with every detected value replaced by a placeholder.

    Placeholders are numbered per type in order of first appearance. The same
    value always gets the same placeholder; everything else is left untouched.
    """
    placeholders: dict[tuple[str, str], str] = {}  # (type, value) -> "[EMAIL_1]"
    next_number: dict[str, int] = {}
    counts: dict[str, int] = {}

    pieces: list[str] = []
    position = 0
    for match in find_matches(text, rules):
        identity = (match.rule_name, match.key)
        if identity not in placeholders:
            number = next_number.get(match.rule_name, 0) + 1
            next_number[match.rule_name] = number
            placeholders[identity] = f"[{match.rule_name}_{number}]"

        pieces.append(text[position:match.start])  # untouched text before it
        pieces.append(placeholders[identity])
        position = match.end
        counts[match.rule_name] = counts.get(match.rule_name, 0) + 1

    pieces.append(text[position:])  # untouched text after the last match
    return RedactionResult(text="".join(pieces), counts=counts)
