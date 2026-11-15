"""Find sensitive values in text and resolve overlapping matches."""

from collections.abc import Sequence
from dataclasses import dataclass, field

from pasteval.rules import RULES, Rule


@dataclass(frozen=True)
class Match:
    """A span of text [start, end) that one rule recognized.

    `key` holds the normalized sensitive value. It is excluded from repr() so
    that printing or logging a Match can never leak the value by accident.
    """

    start: int
    end: int
    rule_name: str
    key: str = field(repr=False)


def find_matches(text: str, rules: Sequence[Rule] = RULES) -> list[Match]:
    """Return non-overlapping matches, ordered by position in the text.

    Overlap rule: the match that starts earliest wins; on a tie the longest
    wins; on a further tie the rule listed first wins.
    """
    candidates: list[tuple[int, int, int, Match]] = []
    for priority, rule in enumerate(rules):
        for found in rule.pattern.finditer(text):
            if found.start() == found.end():
                continue  # ignore empty matches from a badly written rule
            match = Match(
                start=found.start(),
                end=found.end(),
                rule_name=rule.name,
                key=rule.normalize(found.group()),
            )
            # Sort key: earliest start, then longest (negative length), then
            # rule order.
            candidates.append(
                (match.start, -(match.end - match.start), priority, match)
            )

    candidates.sort(key=lambda item: item[:3])

    kept: list[Match] = []
    covered_up_to = 0
    for _, _, _, match in candidates:
        if match.start >= covered_up_to:
            kept.append(match)
            covered_up_to = match.end
    return kept
