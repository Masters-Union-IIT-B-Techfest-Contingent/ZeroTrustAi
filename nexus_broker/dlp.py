"""Fingerprints of sensitive values read in a run, and a matcher for text that is about to leave (DESIGN 5.5, G1 slice).

The G1 rule is deliberately simple and over-approximates what is worth protecting: numbers with five or more digits,
strings with digits, emails and long free text. Field-level sensitivity and entitlement checks arrive at G2.
Raw values are kept only in the run's memory, never in the audit log.
"""

import re
from dataclasses import dataclass

import yaml

MAX_FINGERPRINTS_PER_RUN = 5000
_DIGIT_GROUP = re.compile(r"(?<=\d)[,\s_](?=\d)")
_EMAIL = re.compile(r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+")


@dataclass(frozen=True)
class Source:
    classification: str
    resource: str


def squash(text: str) -> str:
    """Lowercase, collapse whitespace, and remove digit group separators so '182,000' matches '182000'."""
    return _DIGIT_GROUP.sub("", " ".join(str(text).lower().split()))


def _leaves(node) -> list:
    if isinstance(node, dict):
        return [leaf for v in node.values() for leaf in _leaves(v)]
    if isinstance(node, list):
        return [leaf for v in node for leaf in _leaves(v)]
    return [] if node is None or isinstance(node, bool) else [node]


def _worth_fingerprinting(value: str, min_len: int) -> bool:
    digits = sum(c.isdigit() for c in value)
    if value.replace(".", "", 1).isdigit():
        return digits >= max(min_len + 1, 5)  # pure numbers: salaries, amounts, account numbers
    if digits and len(value) >= 6:
        return True  # IBANs, ids, phone numbers
    return bool(_EMAIL.fullmatch(value)) or len(value) >= 12  # emails and free text


def extract(output: str, source: Source, min_len: int = 4) -> dict[str, Source]:
    """Fingerprint the values of one tool output. Outputs are YAML or JSON; anything else is split into tokens."""
    try:
        leaves = _leaves(yaml.safe_load(output))
    except yaml.YAMLError:
        leaves = []
    if not leaves:
        leaves = output.split()
    found: dict[str, Source] = {}
    for leaf in leaves:
        text = f"{leaf:g}" if isinstance(leaf, float) and leaf == int(leaf) else str(leaf)
        text = text.strip()
        if _worth_fingerprinting(text, min_len):
            found[squash(text)] = source
    return found


def find(text: str, store: dict[str, Source]) -> list[Source]:
    """Sources whose fingerprinted values appear in the outgoing text. Distinct sources, strongest first."""
    haystack = squash(text)
    hits = {src for value, src in store.items() if value in haystack}
    order = {"Restricted": 0, "Confidential": 1, "Internal": 2, "Public": 3}
    return sorted(hits, key=lambda s: (order.get(s.classification, 4), s.resource))


def remember(store: dict[str, Source], new: dict[str, Source]) -> None:
    for value, src in new.items():
        if len(store) >= MAX_FINGERPRINTS_PER_RUN and value not in store:
            break
        store[value] = src
