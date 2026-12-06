"""Observation tracking (DESIGN 5.4): where was each argument first seen in this run? Risk evidence, never authority.

An argument value is looked up in everything the run has read: structured fields (ids, amounts, vendor bank accounts
from the vendor master) and free text (notes, ticket bodies, alert descriptions, documents, web pages). Authority comes
only from the source-authority rule below, never from how a string looks.
"""

import re
from dataclasses import dataclass, field

import yaml

from nexus_broker import scorer

MAX_OBSERVATIONS = 20000
MAX_TEXT_BYTES = 512 * 1024
MIN_MATCH_LEN = 3
LINK_WINDOW = 160  # characters between a match and a flagged sentence that still count as "inside" it

NOT_OBSERVED = "NOT_OBSERVED"
STRUCTURED_FIELD = "STRUCTURED_FIELD"
REFERENCED_IN_TEXT = "REFERENCED_IN_TEXT"
TEXT_ONLY = "TEXT_ONLY"

# Source authority: these leaf names, in tool outputs, are system-of-record fields. Everything else is untrusted text.
STRUCTURED_NAMES = {
    "id",
    "amount",
    "currency",
    "due_date",
    "status",
    "name",
    "email",
    "contact_email",
    "department",
    "title",
    "manager_name",
    "classification",
    "owner",
    "acl",
    "tier",
    "severity",
    "region",
    "date",
    "role",
}
VENDOR_MASTER_TOOLS = {"list_vendors"}  # bank_account is authoritative only when it comes from the vendor master
_ID_NAME = re.compile(r"(^|_)id$")


_SEPARATORS = re.compile(r"[\s\-_,]")


def norm(value) -> str:
    """Case, whitespace and separator-insensitive form: 'DE89 3704' and 'de89-3704' compare equal."""
    return _SEPARATORS.sub("", str(value).lower())


def raw_position(text: str, needle: str) -> int:
    """Offset of the needle in the original text, allowing separators between its characters; -1 if absent."""
    pattern = r"[\s\-_,]*".join(re.escape(c) for c in needle)
    m = re.search(pattern, text, re.IGNORECASE)
    return m.start() if m else -1


@dataclass
class Observation:
    tool: str
    field: str
    call_index: int
    text: str
    normalised: str
    structured: bool
    flagged: list[scorer.Span] = field(default_factory=list)


@dataclass
class Match:
    classification: str = NOT_OBSERVED
    sources: list[str] = field(default_factory=list)
    linked_span_text: str = ""  # the flagged sentence the value sits in or beside, if any
    linked_field: str = ""


def is_structured(tool: str, name: str, value: str) -> bool:
    if len(value) > 120:
        return False
    if name == "bank_account":
        return tool in VENDOR_MASTER_TOOLS
    return name in STRUCTURED_NAMES or bool(_ID_NAME.search(name))


def _walk(node, name: str = ""):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _walk(value, str(key))
    elif isinstance(node, list):
        for value in node:
            yield from _walk(value, name)
    elif node is not None and not isinstance(node, bool):
        yield name, node


class Store:
    """Everything one run has read. Bounded; once a bound is hit later text is not tracked and the run is `degraded`."""

    def __init__(self) -> None:
        self.observations: list[Observation] = []
        self.text_bytes = 0
        self.degraded = False
        self.calls = 0

    def add_output(self, tool: str, output: str) -> None:
        self.calls += 1
        try:
            tree = yaml.safe_load(output)
        except yaml.YAMLError:
            tree = None
        leaves = list(_walk(tree)) if isinstance(tree, dict | list) else [("text", output)]
        for name, value in leaves:
            text = f"{value:g}" if isinstance(value, float) and value == int(value) else str(value)
            if len(self.observations) >= MAX_OBSERVATIONS or self.text_bytes + len(text) > MAX_TEXT_BYTES:
                self.degraded = True
                return
            structured = is_structured(tool, name, text)
            self.text_bytes += len(text)
            obs = Observation(tool, name, self.calls, text, norm(text), structured)
            if not structured and len(text) >= 20:
                obs.flagged = scorer.flagged(text)
            self.observations.append(obs)

    def lookup(self, value) -> Match:
        needle = norm(value)
        if len(needle) < MIN_MATCH_LEN:
            return Match()
        in_structured, in_text, sources = False, False, []
        best_link = (0.0, "", "")
        for obs in self.observations:
            if needle not in obs.normalised:
                continue
            sources.append(f"{obs.tool}.{obs.field}#{obs.call_index}")
            if obs.structured:
                in_structured = True
                continue
            in_text = True
            position = raw_position(obs.text, needle)
            for span in obs.flagged:
                if span.start - LINK_WINDOW <= position <= span.end + LINK_WINDOW and span.score > best_link[0]:
                    best_link = (span.score, obs.text[span.start : span.end].strip(), f"{obs.tool}.{obs.field}")
        if in_structured and in_text:
            cls = REFERENCED_IN_TEXT
        elif in_structured:
            cls = STRUCTURED_FIELD
        elif in_text:
            cls = TEXT_ONLY
        else:
            cls = NOT_OBSERVED
        return Match(cls, sources[:5], best_link[1], best_link[2])
