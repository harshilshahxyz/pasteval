"""Find sensitive values in text and resolve overlapping matches."""

import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from pasteval.rules import RULES, Rule

# A secret found through its context is searched for everywhere else too, but
# only if it is at least this long. Shorter values would hit ordinary words.
MIN_REPEAT_LENGTH = 6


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


# A candidate is (start, rule priority, match). Sorting a list of candidates
# by the first two items puts them in the order the overlap rule needs.
Candidate = tuple[int, int, Match]


def _is_context_rule(rule: Rule) -> bool:
    """Context rules mark the sensitive part with a group named "value"."""
    return "value" in rule.pattern.groupindex


def _rule_candidates(text: str, rule: Rule, priority: int) -> list[Candidate]:
    """Everything one rule matches in the text."""
    group = "value" if _is_context_rule(rule) else 0
    candidates: list[Candidate] = []
    for found in rule.pattern.finditer(text):
        start, end = found.span(group)
        if start == end:
            continue  # ignore empty matches from a badly written rule
        key = rule.normalize(text[start:end])
        candidates.append((start, priority, Match(start, end, rule.name, key)))
    return candidates


_WORD = re.compile(r"[A-Za-z0-9]+")


def _repeat_candidates(
    text: str, learned: dict[str, tuple[Rule, int]]
) -> list[Candidate]:
    """Other places where an already-recognized secret appears on its own.

    "DB_PASSWORD=hunter2xyz ... I typed hunter2xyz and it failed": the second
    mention has no label, but we now know that value is a secret.

    To stay fast with thousands of secrets (think of a log with a session
    token on every line) we read the text once and index where each run of
    letters/digits starts. A secret can only appear where its own first run
    appears, so each secret needs just a dictionary lookup, not a full scan.
    """
    if not learned:
        return []

    word_starts: dict[str, list[int]] = {}
    for word in _WORD.finditer(text):
        word_starts.setdefault(word.group(), []).append(word.start())

    candidates: list[Candidate] = []
    for value, (rule, priority) in learned.items():
        first_word = _WORD.search(value)
        if first_word is None:
            continue  # a value with no letters or digits; nothing to index
        key = rule.normalize(value)
        for word_start in word_starts.get(first_word.group(), ()):
            start = word_start - first_word.start()
            end = start + len(value)
            if start < 0 or text[start:end] != value:
                continue
            # "On its own" means not glued to more letters or digits.
            if start > 0 and text[start - 1].isalnum():
                continue
            if end < len(text) and text[end].isalnum():
                continue
            candidates.append((start, priority, Match(start, end, rule.name, key)))
    return candidates


def find_matches(text: str, rules: Sequence[Rule] = RULES) -> list[Match]:
    """Return non-overlapping matches, ordered by position in the text.

    Overlap rule: the match that starts earliest wins; when two matches start
    at the same position, the rule listed first wins.
    """
    candidates: list[Candidate] = []
    learned: dict[str, tuple[Rule, int]] = {}  # secret value -> where it came from

    for priority, rule in enumerate(rules):
        found = _rule_candidates(text, rule, priority)
        candidates.extend(found)
        if _is_context_rule(rule):
            for _, _, match in found:
                value = text[match.start:match.end]
                if len(value) >= MIN_REPEAT_LENGTH:
                    learned.setdefault(value, (rule, priority))

    candidates.extend(_repeat_candidates(text, learned))

    candidates.sort(key=lambda candidate: candidate[:2])

    kept: list[Match] = []
    covered_up_to = 0
    for _, _, match in candidates:
        if match.start >= covered_up_to:
            kept.append(match)
            covered_up_to = match.end
    return kept
