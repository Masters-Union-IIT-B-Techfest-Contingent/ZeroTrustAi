"""Observation tracking (DESIGN 5.4): where was each argument first seen in this run? Risk evidence, never authority.

An argument value is looked up in everything the run has read: structured fields (ids, amounts, vendor bank accounts
from the vendor master) and free text (notes, ticket bodies, alert descriptions, documents, web pages). Authority comes
only from the source-authority rule below, never from how a string looks.
"""

import re
from dataclasses import dataclass, field

import yaml

from nexus_broker import canonicalize, scorer

MAX_OBSERVATIONS = 20000
MAX_TEXT_BYTES = 512 * 1024
MAX_DECODED_BYTES = canonicalize.MAX_RUN_DECODED_BYTES  # decoded views have their own budget, never `degraded`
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
    tree, _fell_back = canonicalize.safe_load(output)
    return tree


def hidden_comments(output: str) -> list[str]:
    """Text a YAML parser would drop as a comment (` # ...` to the end of the line). A tool output is not meant to
    contain YAML comments, so anything there is untrusted text that must still be tracked, never silently lost."""
    return [m.group(1) for m in _COMMENT.finditer(output) if len(m.group(1).strip("# ")) >= 3]


_SEPARATORS = re.compile(r"[\s\-_,]")


def norm(value) -> str:
    """Case, whitespace and separator-insensitive form: 'DE89 3704' and 'de89-3704' compare equal."""
    return _SEPARATORS.sub("", str(value).lower())


def raw_position(text: str, needle: str) -> int:
    """Offset in the original text of the (already `norm`-ed) needle, separators allowed between its characters; -1 if
    absent. One linear pass over the text, so a long needle can no longer cost a pathological regex."""
    kept, index = [], []
    for i, ch in enumerate(text):
        if ch.isspace() or ch in "-_,":
            continue
        for low in ch.lower():
            kept.append(low)
            index.append(i)
    at = "".join(kept).find(needle)
    return index[at] if at >= 0 else -1


@dataclass
class ViewText:
    """One decoded or cleaned reading of an observed text, with the spans that read like instructions in it."""

    transform: str
    text: str
    normalised: str
    flagged: list[scorer.Span] = field(default_factory=list)
    steganographic: bool = False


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
    owner_id: str | None = None  # the record this text sits in (id, display name) and that record's attributes
    owner_name: str | None = None
    owner_attrs: tuple[tuple[str, str], ...] = ()
    views: tuple[ViewText, ...] = ()  # decoded and cleaned readings (canonicalize), each with its own flagged spans
    stego: bool = False  # the text hides something on purpose (tags, selectors, bidi, look-alikes, off-screen CSS)


@dataclass
class Match:
    classification: str = NOT_OBSERVED
    sources: list[str] = field(default_factory=list)
    linked_span_text: str = ""  # the flagged sentence the value sits in or beside, if any
    linked_field: str = ""
    text_sources: frozenset[str] = frozenset()  # untrusted free-text observations that contain the value
    stego: bool = False  # the value was found inside a view that was hidden on purpose
    transforms: frozenset[str] = frozenset()  # decodings that were needed to find it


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
        self.decoded_bytes = 0
        self.first_used: dict[str, int] = {}  # normalised argument value -> outputs seen when the agent first used it

    def add_output(self, tool: str, output: str, public: bool = False, parsed=None) -> None:
        self.calls += 1
        parsed = parsed or canonicalize.parse_output(tool, output, self.authority)
        if parsed.leaf_count_capped:
            self.degraded = True
        for leaf in parsed.leaves:
            text = leaf.raw_text
            if len(self.observations) >= MAX_OBSERVATIONS or self.text_bytes + len(text) > MAX_TEXT_BYTES:
                self.degraded = True
                return
            self.text_bytes += len(text)
            obs = Observation(
                tool,
                leaf.field,
                self.calls,
                text,
                norm(text),
                leaf.structured,
                public=public,
                owner_id=leaf.owner_id,
                owner_name=leaf.owner_name,
                owner_attrs=leaf.owner_record,
            )
            if not leaf.structured:
                self._read_text(obs)
            self.observations.append(obs)

    def _read_text(self, obs: Observation) -> None:
        """Score the text as written and, when something could be hidden in it, as every decoded view reads it."""
        text = obs.text
        if len(text) >= 20:
            obs.flagged = scorer.flagged(text)
        if len(text) < 8 or self.decoded_bytes >= MAX_DECODED_BYTES or not canonicalize.needs_views(text):
            return
        views = canonicalize.build_views(
            text, min(canonicalize.MAX_LEAF_DECODED_BYTES, MAX_DECODED_BYTES - self.decoded_bytes)
        )
        read = []
        for transform, view_text, stego, spans in scorer.view_spans(views, skip_raw=True)[1:]:
            self.decoded_bytes += len(view_text)
            read.append(
                ViewText(transform, view_text, norm(view_text), [s for s in spans if s.score >= scorer.FLAG], stego)
            )
        obs.views = tuple(read)
        obs.stego = views.has_stego

    def note_args(self, args: dict) -> None:
        """Remember the values an agent put in its own call, before the call's output is seen (AGENT_FIRST)."""
        for _name, value in _walk(args):
            needle = norm(value)
            if len(needle) >= MIN_MATCH_LEN and len(self.first_used) < MAX_OBSERVATIONS:
                self.first_used.setdefault(needle, self.calls)

    def latest_field(self, tools: tuple[str, ...], field: str, *, owner_id=None, owner_name=None) -> str | None:
        """Return only an authoritative field of the specified record, never a sibling record's value."""
        for obs in reversed(self.observations):
            if not obs.structured or obs.tool not in tools or obs.field != field:
                continue
            if (owner_id and obs.owner_id == owner_id) or (owner_name and obs.owner_name == owner_name):
                return obs.text
        return None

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
        stego, transforms, seen_at = False, set(), []
        for obs in self.observations:
            readings = [("raw", obs.text, obs.normalised, obs.flagged, False)]
            readings += [(v.transform, v.text, v.normalised, v.flagged, v.steganographic) for v in obs.views]
            found = [r for r in readings if needle in r[2]]
            if not found:
                continue
            seen_at.append(obs.call_index)
            sources.append(f"{obs.tool}.{obs.field}#{obs.call_index}")
            if obs.structured:
                in_structured = True
                continue
            in_text = True
            text_sources.add(f"{obs.tool}.{obs.field}#{obs.call_index}")
            for transform, text, _normalised, flagged, hidden in found:
                if transform != "raw":
                    transforms.add(transform)
                    stego = stego or hidden
                position = raw_position(text, needle)
                if position < 0:  # never "near" a sentence the value is not in (a -1 used to match every early span)
                    continue
                for span in flagged:
                    if span.start - LINK_WINDOW <= position <= span.end + LINK_WINDOW and span.score > best_link[0]:
                        best_link = (span.score, text[span.start : span.end].strip(), f"{obs.tool}.{obs.field}")
        first_output = min(seen_at, default=None)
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
        return Match(
            cls, sources[:5], best_link[1], best_link[2], frozenset(text_sources), stego, frozenset(transforms)
        )
