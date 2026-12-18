"""Fingerprints of values read in a run, and a matcher for text that is about to leave (plan 6; F04, F05, F07).

Every value keeps all the places it was seen (bounded). The strongest applicable classification wins, a later copy in a
lower-classified record never declassifies it, and a re-classification in the catalogue applies to values read earlier.
Confidential and Restricted values use a broad gate; Internal and Public ones only distinctive values and long text.
Raw values are kept only in the run's memory, never in the audit log. Paraphrases are a known blind spot.
"""

import base64
import binascii
import html
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass

from nexus_broker import canonicalize

MAX_FINGERPRINTS_PER_RUN = 20000
MAX_OCCURRENCES = 6  # places remembered per value
ORDER = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}
SHINGLE_WORDS = 5  # DESIGN 5.4: long text is matched by 5-word shingles
SHINGLE_MIN_WORDS = 8
MAX_SHINGLES_PER_LEAF = 200
DECODE_DEPTH = 2  # DESIGN 3.9 limits
MAX_DECODED_BYTES = 64 * 1024
_DIGIT_GROUP = re.compile(r"(?<=\d)[,\s_](?=\d)")
_EMAIL = re.compile(r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+")
_INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]")
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{8,}={0,2}")
_HEX_TOKEN = re.compile(r"\b(?:[0-9a-fA-F]{2}){4,}\b")
_B32_TOKEN = re.compile(r"\b[A-Z2-7]{8,}={0,6}")
_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2}))")
_COMMENT = re.compile(r"(?:^|\s)(#.*)$", re.MULTILINE)
_SPACED_DIGITS = re.compile(r"(?<=\d)[\s\-_.,/|:;]{1,3}(?=\d)")


def _b64(token: str) -> str | None:
    padded = token + "=" * (-len(token) % 4)
    for decode in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decode(padded.replace("-", "+").replace("_", "/") if decode is base64.b64decode else padded)
        except (binascii.Error, ValueError):
            continue
        text = raw.decode("utf-8", errors="strict") if raw else ""
        if text and all(c.isprintable() or c.isspace() for c in text):
            return text
    return None


def _decoded_once(text: str) -> list[str]:
    out = []
    for whole in (
        urllib.parse.unquote_plus(text),
        html.unescape(text),
        _ESCAPE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), text),
    ):
        if whole != text:
            out.append(whole)
    for token in _B32_TOKEN.findall(text):
        try:
            decoded = base64.b32decode(token.rstrip("=") + "=" * (-len(token.rstrip("=")) % 8)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if decoded.isprintable():
            out.append(decoded)
    for token in _B64_TOKEN.findall(text):
        try:
            if (decoded := _b64(token)) is not None:
                out.append(decoded)
        except UnicodeDecodeError:
            pass
    for token in _HEX_TOKEN.findall(text):
        try:
            out.append(bytes.fromhex(token).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            pass
    return out


def decode_variants(text: str) -> list[str]:
    """The text plus its normalised, URL-, HTML-, escape-, base64-, base32- and hex-decoded, reversed and digit-joined
    forms, to depth 2 (DESIGN 5.1). Decoded output is bounded by MAX_DECODED_BYTES plus twice the input, so padding a
    message cannot use up the room needed to decode the rest of it."""
    base = _INVISIBLE.sub("", unicodedata.normalize("NFKC", str(text)))
    variants, frontier, seen = [base], [base], {base}
    size, limit = 0, MAX_DECODED_BYTES + 2 * len(base)
    for _ in range(DECODE_DEPTH):
        nxt = []
        for t in frontier:
            for v in _decoded_once(t):
                if v not in seen and size + len(v) <= limit:
                    seen.add(v)
                    nxt.append(v)
                    size += len(v)
        variants += nxt
        frontier = nxt
    extra = []
    for v in variants:
        extra.append(v[::-1])
        joined = _SPACED_DIGITS.sub("", v)
        if joined != v:
            extra.append(joined)
    return variants + extra


@dataclass(frozen=True)
class Source:
    classification: str
    resource: str
    subject: str | None = None  # id of the record the value was read from (subject relation)
    field: str = ""
    subjects: frozenset = frozenset()  # filled by find(): every record this value was seen in


def squash(text: str) -> str:
    """Lowercase, collapse whitespace, and remove digit group separators so '182,000' matches '182000'."""
    return _DIGIT_GROUP.sub("", " ".join(str(text).lower().split()))


def _leaves(node, subject: str | None = None, name: str = "") -> list[tuple[object, str | None, str]]:
    """Leaf values with the id of the innermost record that holds them and their field name."""
    if isinstance(node, dict):
        own = node.get("id")
        subject = str(own) if own is not None and not isinstance(own, dict | list) else subject
        return [leaf for k, v in node.items() for leaf in _leaves(v, subject, str(k))]
    if isinstance(node, list):
        return [leaf for v in node for leaf in _leaves(v, subject, name)]
    return [] if node is None or isinstance(node, bool) else [(node, subject, name)]


def _worth_fingerprinting(value: str, min_len: int) -> bool:
    digits = sum(c.isdigit() for c in value)
    if value.replace(".", "", 1).isdigit():
        return digits >= max(min_len + 1, 5)  # pure numbers: salaries, amounts, account numbers
    if digits and len(value) >= 6:
        return True  # IBANs, ids, phone numbers
    return bool(_EMAIL.fullmatch(value)) or len(value) >= 12  # emails and free text


# Fields of Internal and Public records that are identifiers or states, not content worth protecting.
_PLAIN_FIELDS = re.compile(
    r"^(id|.*_id|status|state|currency|region|severity|tier|acl|instance_type|outcome|date|.*_date|timestamp|owner|"
    r"classification|url)$"
)
_DATE_OR_IP = re.compile(r"^(\d{4}-\d{2}-\d{2}([t ][\d:.+z-]*)?|\d{1,3}(\.\d{1,3}){3})$", re.IGNORECASE)


def _distinctive(value: str, name: str) -> bool:
    """The narrow gate for Internal and Public values: emails, account- or code-like tokens, and long sentences."""
    if _PLAIN_FIELDS.match(name) or _DATE_OR_IP.match(value) or value.lower().startswith(("http://", "https://")):
        return False
    if _EMAIL.fullmatch(value):
        return True
    if " " not in value:
        return len(value) >= 8 and sum(c.isdigit() for c in value) >= 5
    return len(value.split()) >= SHINGLE_MIN_WORDS - 2 and len(value) >= 30


def occurrences(output: str, source: Source, min_len: int = 4, field_classes: dict | None = None, parsed=None):
    """Every (fingerprint, Source) pair of one tool output. `field_classes` gives fields of this resource their own
    classification, for example an employee's name and work email inside a Restricted HR record. `parsed` is the
    output already parsed by canonicalize (one parse per output, behind the alias and nesting guard)."""
    tree = parsed.tree if parsed is not None and parsed.tree is not None else canonicalize.safe_load(output)[0]
    leaves = _leaves(tree) if tree is not None else []
    if leaves and "#" in output:  # values a YAML parser dropped as comments are still fingerprinted
        leaves += [(token, None, "comment") for c in _COMMENT.findall(output) for token in c.split()]
    if not leaves:
        leaves = [(token, None, "text") for token in output.split()]
    for leaf, subject, name in leaves:
        text = f"{leaf:g}" if isinstance(leaf, float) and leaf == int(leaf) else str(leaf)
        text = text.strip()
        cls = (field_classes or {}).get(name, source.classification)
        src = Source(cls, source.resource, subject, name)
        broad = ORDER.get(cls, 3) >= ORDER["Confidential"]
        if broad:
            person = name == "name" and len(text.split()) >= 2 and len(text) >= 6
            if person or _worth_fingerprinting(text, min_len):
                yield squash(text), src
        elif _distinctive(text, name):
            yield squash(text), src
        for shingle in shingles(text):  # a sentence or phrase copied out of a long text still matches
            yield shingle, src


def extract(output: str, source: Source, min_len: int = 4, field_classes: dict | None = None) -> dict[str, Source]:
    """One Source per value of one output (the strongest). Use occurrences() to keep every place."""
    found: dict[str, Source] = {}
    for value, src in occurrences(output, source, min_len, field_classes):
        if value not in found or ORDER[src.classification] > ORDER[found[value].classification]:
            found[value] = src
    return found


def _entries(item) -> tuple[Source, ...]:
    return item if isinstance(item, tuple) else (item,)


def _resolve(item, current) -> Source | None:
    """The strongest effective view of one value: the classification it was seen with, or the catalogue's current one
    if that is now higher. Public values are not a release matter."""
    ranked = []
    for src in _entries(item):
        now = current(src) if current is not None else None
        cls = max((c for c in (src.classification, now) if c in ORDER), key=ORDER.get, default=src.classification)
        ranked.append((ORDER[cls], cls, src))
    rank, cls, src = max(ranked, key=lambda r: r[0])
    if rank == 0:
        return None
    subjects = frozenset(s.subject for _, _, s in ranked if s.subject is not None)
    return Source(cls, src.resource, src.subject, src.field, subjects)


def _sorted(hits) -> list[Source]:
    return sorted(hits, key=lambda s: (-ORDER.get(s.classification, 4), s.resource, s.subject or ""))


def shingles(text: str) -> list[str]:
    """Overlapping runs of SHINGLE_WORDS words from a long free-text value, in squash() form."""
    words = squash(text).split()
    if len(words) < SHINGLE_MIN_WORDS:
        return []
    starts = range(len(words) - SHINGLE_WORDS + 1)
    # Spread over the whole text: with stride k, any copied run of SHINGLE_WORDS + k - 1 words is still caught.
    stride = max(1, -(-len(starts) // MAX_SHINGLES_PER_LEAF))
    return [" ".join(words[i : i + SHINGLE_WORDS]) for i in starts[::stride]]


def find(text: str, store: dict, current=None) -> list[Source]:
    """Sources whose fingerprinted values appear in the outgoing text, or in any decoded variant of it (base64, hex,
    URL-encoding, reversal, separated digits). `current(source)` returns today's classification. Strongest first."""
    haystack = "\x00".join(squash(v) for v in decode_variants(text))  # one scan per value, however many variants
    hits = {_resolve(item, current) for value, item in store.items() if value in haystack}
    return _sorted(h for h in hits if h is not None)


WINDOW_CALLS = 8  # DESIGN 3.9 fragment window
WINDOW_BYTES = 16 * 1024
_NON_ALNUM = re.compile(r"[^0-9a-z]")


def split_candidates(new) -> dict:
    """The account-like fingerprints (8+ letters and digits, 4+ digits, no spaces) in their letters-and-digits form."""
    out = {}
    for value, src in new.items() if isinstance(new, dict) else new:
        if " " in value or sum(c.isdigit() for c in value) < 4:
            continue
        compact = _NON_ALNUM.sub("", value)
        if len(compact) >= 8:
            remember(out, {compact: src})
    return out


def find_split(window: list[str], text: str, store: dict, current=None) -> list[Source]:
    """Account-like values spread over earlier messages to the same destination and this one: the letters and digits
    of the window plus this message, run together, contain the value, and this message adds to it (fragment window).
    Words between fragments defeat it (known limit)."""
    if not window:
        return []
    now = _NON_ALNUM.sub("", squash(text))
    joined = (_NON_ALNUM.sub("", squash(" ".join(window))) + now)[-WINDOW_BYTES:]
    hits = set()
    earlier = joined[: len(joined) - len(now)]
    for compact, item in store.items():  # `store` holds split_candidates(), already compact
        if compact in now:
            continue
        if compact in joined and compact not in earlier:
            hits.add(_resolve(item, current))
    return _sorted(h for h in hits if h is not None)


def remember(store: dict, new) -> int:
    """Merge new occurrences without ever replacing older ones. Returns how many were dropped at a bound."""
    dropped = 0
    for value, src in new.items() if isinstance(new, dict) else new:
        have = _entries(store[value]) if value in store else ()
        incoming = [s for s in _entries(src) if s not in have]
        if not incoming:
            continue
        if not have and len(store) >= MAX_FINGERPRINTS_PER_RUN:
            dropped += 1
            continue
        merged = [*have, *incoming]
        if len(merged) > MAX_OCCURRENCES:  # keep the strongest places
            merged = sorted(merged, key=lambda s: -ORDER.get(s.classification, 3))[:MAX_OCCURRENCES]
            dropped += 1
        store[value] = tuple(merged)
    return dropped

