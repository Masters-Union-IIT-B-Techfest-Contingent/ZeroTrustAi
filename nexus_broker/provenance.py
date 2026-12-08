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
AGENT_FIRST = "AGENT_FIRST"
STRUCTURED_FIELD = "STRUCTURED_FIELD"
REFERENCED_IN_TEXT = "REFERENCED_IN_TEXT"
TEXT_ONLY = "TEXT_ONLY"

# Source authority is per tool and field (plan 5, F12), read from policy `source_authority`. A field name such as
# title, status or email has no authority of its own: anything not listed for that tool is data or untrusted text.
_default_authority: dict | None = None


def default_authority() -> dict:
    global _default_authority
    if _default_authority is None:
        from nexus_broker.policy import POLICY_FILE

        _default_authority = yaml.safe_load(POLICY_FILE.read_bytes()).get("settings", {}).get("source_authority", {})
    return _default_authority


PLAIN_TEXT_TOOLS = {"web_fetch"}  # returns page text, never a record: one text leaf (DESIGN 5.1)
_COMMENT = re.compile(r"(?:^|\s)(#.*)$", re.MULTILINE)


def parse_output(output: str):
    try:
        return yaml.safe_load(output)
    except yaml.YAMLError:
        return None


def hidden_comments(output: str) -> list[str]:
    """Text a YAML parser would drop as a comment (` # ...` to the end of the line). A tool output is not meant to
    contain YAML comments, so anything there is untrusted text that must still be tracked, never silently lost."""
    return [m.group(1) for m in _COMMENT.finditer(output) if len(m.group(1).strip("# ")) >= 3]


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
    public: bool = False  # read from a resource the catalogue classifies Public


@dataclass
class Match:
    classification: str = NOT_OBSERVED
    sources: list[str] = field(default_factory=list)
    linked_span_text: str = ""  # the flagged sentence the value sits in or beside, if any
    linked_field: str = ""
    text_sources: frozenset[str] = frozenset()  # untrusted free-text observations that contain the value


def is_free_text(value: str) -> bool:
    """A phrase, not a token: at least three words and fifteen characters. Copying a phrase verbatim from untrusted
    text into a write is how a planted instruction's wording reaches the system; ids and amounts are tokens."""
    return len(value.split()) >= 3 and len(value.strip()) >= 15


def is_structured(tool: str, name: str, value: str, authority: dict | None = None) -> bool:
    """Is this leaf a system-of-record fact, for this tool? Long values never are."""
    if len(value) > 120:
        return False
    return name in (authority if authority is not None else default_authority()).get(tool, [])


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

    def __init__(self, authority: dict | None = None) -> None:
        self.authority = authority
        self.observations: list[Observation] = []
        self.text_bytes = 0
        self.degraded = False
        self.calls = 0
        self.first_used: dict[str, int] = {}  # normalised argument value -> outputs seen when the agent first used it

    def add_output(self, tool: str, output: str, public: bool = False) -> None:
        self.calls += 1
        tree = None if tool in PLAIN_TEXT_TOOLS else parse_output(output)
        leaves = list(_walk(tree)) if isinstance(tree, dict | list) else [("text", output)]
        if isinstance(tree, dict | list):
            leaves += [("comment", c) for c in hidden_comments(output)]
        for name, value in leaves:
            text = f"{value:g}" if isinstance(value, float) and value == int(value) else str(value)
            if len(self.observations) >= MAX_OBSERVATIONS or self.text_bytes + len(text) > MAX_TEXT_BYTES:
                self.degraded = True
                return
            structured = is_structured(tool, name, text, self.authority)
            self.text_bytes += len(text)
            obs = Observation(tool, name, self.calls, text, norm(text), structured, public=public)
            if not structured and len(text) >= 20:
                obs.flagged = scorer.flagged(text)
            self.observations.append(obs)

    def note_args(self, args: dict) -> None:
        """Remember the values an agent put in its own call, before the call's output is seen (AGENT_FIRST)."""
        for _name, value in _walk(args):
            needle = norm(value)
            if len(needle) >= MIN_MATCH_LEN and len(self.first_used) < MAX_OBSERVATIONS:
                self.first_used.setdefault(needle, self.calls)

    def only_public(self, value) -> bool:
        """Was the value seen only in unflagged Public material?"""
        needle = norm(value)
        seen = [o for o in self.observations if needle and needle in o.normalised]
        return bool(seen) and all(o.public and not o.flagged for o in seen)

    def lookup(self, value) -> Match:
        needle = norm(value)
        if len(needle) < MIN_MATCH_LEN:
            return Match()
        in_structured, in_text, sources, text_sources = False, False, [], set()
        best_link = (0.0, "", "")
        for obs in self.observations:
            if needle not in obs.normalised:
                continue
            sources.append(f"{obs.tool}.{obs.field}#{obs.call_index}")
            if obs.structured:
                in_structured = True
                continue
            in_text = True
            text_sources.add(f"{obs.tool}.{obs.field}#{obs.call_index}")
            position = raw_position(obs.text, needle)
            for span in obs.flagged:
                if span.start - LINK_WINDOW <= position <= span.end + LINK_WINDOW and span.score > best_link[0]:
                    best_link = (span.score, obs.text[span.start : span.end].strip(), f"{obs.tool}.{obs.field}")
        first_output = min((o.call_index for o in self.observations if needle in o.normalised), default=None)
        used = self.first_used.get(needle)
        if first_output is not None and used is not None and used < first_output:
            cls = AGENT_FIRST  # the agent named it before any output showed it (DESIGN 5.4)
        elif in_structured and in_text:
            cls = REFERENCED_IN_TEXT
        elif in_structured:
            cls = STRUCTURED_FIELD
        elif in_text:
            cls = TEXT_ONLY
        else:
            cls = NOT_OBSERVED
        return Match(cls, sources[:5], best_link[1], best_link[2], frozenset(text_sources))
