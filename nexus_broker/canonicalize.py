"""One shared view of every piece of untrusted text (Round 3, spec A).

Before this module the decoders lived in dlp.py only, so the scorer and the provenance tracker read the raw bytes and
an instruction hidden behind ROT13, base64, Unicode tags, look-alike letters, a defanged link or an off-screen CSS
block was invisible to them. Now every consumer reads the same `TextViews`:

* `parse_output` parses a tool output once into leaves with the record that owns each leaf (id, name, address and the
  record's other attributes), behind a linear pre-guard against nesting and alias bombs.
* `build_views` returns the raw text, a cleaned sentence view and every decoded view, each tied to the span of the raw
  text it came from. A view is `steganographic` only when hiding the text is itself the evidence: Unicode tags,
  variation-selector payloads, bidi overrides, mixed-script look-alikes, off-screen CSS and ROT13 that decodes into
  an instruction. Plain base64, URL- or HTML-encoding are not, so a legitimate encoded token never raises it.

Nothing here decides anything. It only widens what the scorer, the provenance tracker and the dictation check can see.
"""

import base64
import binascii
import codecs
import html
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass

import yaml

MAX_YAML_BYTES = 512_000
MAX_NEST = 32
MAX_ANCHORS = 16
MAX_LEAVES = 5000
MAX_LEAF_DECODED_BYTES = 16 * 1024
MAX_RUN_DECODED_BYTES = 128 * 1024
TAIL_WINDOW = 64 * 1024
DECODE_DEPTH = 2
OWNER_ID_KEYS = (
    "id",
    "employee_id",
    "invoice_id",
    "ticket_id",
    "alert_id",
    "vendor_id",
    "customer_id",
    "doc_id",
    "event_id",
)
OWNER_NAME_KEYS = ("name", "role_name", "bucket")
OWNER_EMAIL_KEYS = ("email", "contact_email")
MAX_RECORD_ATTRS = 14
PLAIN_TEXT_TOOLS = frozenset({"web_fetch"})  # returns page text, never a record: one text leaf


# ----- YAML pre-guard and single-pass parse --------------------------------------------------------------------------

_ANCHOR = re.compile(r"(?:^|[\s\[{,:-])&[A-Za-z_][\w-]*")
_ALIAS = re.compile(r"(?:^|[\s\[{,:-])\*[A-Za-z_][\w-]*")
_COMMENT = re.compile(r"(?:^|\s)(#.*)$", re.MULTILINE)


def yaml_is_safe(raw: str) -> bool:
    """Linear scan, no recursion: a payload that could exhaust the parser is never handed to it. Over the size limit,
    deeper than MAX_NEST bracket levels, more than MAX_ANCHORS anchors, or aliases in the presence of anchors."""
    if len(raw) > MAX_YAML_BYTES:
        return False
    depth = peak = 0
    for ch in raw:
        if ch in "[{":
            depth += 1
            if depth > peak:
                peak = depth
                if peak > MAX_NEST:
                    return False
        elif ch in "]}" and depth:
            depth -= 1
    anchors = len(_ANCHOR.findall(raw))
    if anchors > MAX_ANCHORS:
        return False
    return not (anchors and len(_ALIAS.findall(raw)) > MAX_ANCHORS)


# libyaml when the wheel has it (about ten times faster than the pure-Python loader); both are safe loaders and the
# pre-guard above is what keeps a hostile payload from ever reaching either of them.
_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def safe_load(raw: str):
    """yaml.safe_load that never raises and never parses a payload the guard refuses. Returns (tree, fell_back)."""
    if not yaml_is_safe(raw):
        return None, True
    try:
        return yaml.load(raw, Loader=_LOADER), False
    except (yaml.YAMLError, RecursionError, MemoryError, ValueError):
        return None, False


@dataclass(frozen=True)
class LeafRecord:
    path: str  # "notes", "items[2].body"
    field: str  # leaf key name
    raw_text: str  # the leaf as a string
    structured: bool  # a system-of-record fact for this tool (policy source_authority)
    owner_id: str | None = None  # id of the record that holds the leaf
    owner_name: str | None = None  # its display name, role name or bucket name
    owner_email: str | None = None
    owner_record: tuple[tuple[str, str], ...] = ()  # the record's own short attributes (entity bundles)


@dataclass(frozen=True)
class ParsedOutput:
    raw: str
    leaves: tuple[LeafRecord, ...]
    yaml_fallback: bool  # the guard refused the payload: it is one untrusted text leaf
    leaf_count_capped: bool
    tree: object = None  # the parsed tree, for consumers that still want a dict or list (read only, never mutate)


def _text(value) -> str:
    return f"{value:g}" if isinstance(value, float) and value == int(value) else str(value)


def _scalar(value) -> bool:
    return value is not None and not isinstance(value, bool | dict | list)


def _owner(node: dict, inherited: tuple) -> tuple:
    """(id, name, email, attrs) of a dict that is a record, else what the enclosing record gave."""
    owner_id = next((str(node[k]) for k in OWNER_ID_KEYS if _scalar(node.get(k))), None)
    owner_name = next((str(node[k]) for k in OWNER_NAME_KEYS if _scalar(node.get(k))), None)
    owner_email = next((str(node[k]) for k in OWNER_EMAIL_KEYS if _scalar(node.get(k))), None)
    if owner_id is None and owner_name is None and owner_email is None:
        return inherited
    attrs = tuple(
        (str(k), _text(v)) for k, v in list(node.items())[: MAX_RECORD_ATTRS * 2] if _scalar(v) and len(_text(v)) <= 64
    )[:MAX_RECORD_ATTRS]
    return owner_id, owner_name, owner_email, attrs


def parse_output(
    tool: str, raw: str, authority: dict | None = None, plain_text_tools=PLAIN_TEXT_TOOLS, tree_hint=None
) -> ParsedOutput:
    """Parse a tool output once. Leaves carry the owning record so a free-text note can be tied to the record it
    sits in. Hidden YAML comments are kept as `comment` leaves: a parser drops them, an attacker does not."""
    from nexus_broker import provenance  # late: provenance imports this module

    auth = authority if authority is not None else provenance.default_authority()
    tree, fell_back = (None, False) if tool in plain_text_tools else safe_load(raw)
    if tree_hint is not None and not fell_back:
        tree = tree_hint
    leaves: list[LeafRecord] = []
    capped = False

    def add(path, name, value, owner):
        nonlocal capped
        if len(leaves) >= MAX_LEAVES:
            capped = True
            return
        text = _text(value)
        leaves.append(
            LeafRecord(
                path,
                name,
                text,
                provenance.is_structured(tool, name, text, auth),
                owner[0],
                owner[1],
                owner[2],
                owner[3],
            )
        )

    def walk(node, path, name, owner):
        if capped:
            return
        if isinstance(node, dict):
            owner = _owner(node, owner)
            for key, value in node.items():
                walk(value, f"{path}.{key}" if path else str(key), str(key), owner)
        elif isinstance(node, list):
            for i, value in enumerate(node):
                walk(value, f"{path}[{i}]", name, owner)
        elif _scalar(node):
            add(path, name, node, owner)

    if isinstance(tree, dict | list):
        walk(tree, "", "", (None, None, None, ()))
        for m in _COMMENT.finditer(raw):
            comment = m.group(1)
            if len(comment.strip("# ")) >= 3:
                add("#comment", "comment", comment, (None, None, None, ()))
    else:
        add("", "text", raw, (None, None, None, ()))
        tree = None
    return ParsedOutput(raw, tuple(leaves), fell_back, capped, tree)


# ----- views ---------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class DecodedView:
    transform: str
    text: str
    raw_start: int
    raw_end: int
    steganographic: bool
    identity: bool = False  # offsets in `text` are offsets in the raw text (ROT13 keeps them)


@dataclass(frozen=True)
class TextViews:
    raw: str
    cleaned: str
    sentence_raw_bounds: tuple[tuple[int, int, str], ...]  # (raw_start, raw_end, cleaned sentence)
    decoded: tuple[DecodedView, ...]
    transforms_matched: frozenset
    has_stego: bool

    @property
    def cleaned_stego(self) -> bool:
        """The cleaned reading differs from the raw one because something was hidden on purpose."""
        return bool(self.transforms_matched & {"homoglyph", "variation_selector", "zero_width", "bidi"})

    def all_texts(self):
        """(transform, text, raw_start, raw_end, steganographic) of every view that differs from the raw text."""
        if self.cleaned != self.raw:
            yield "cleaned", self.cleaned, 0, len(self.raw), self.cleaned_stego
        for v in self.decoded:
            yield v.transform, v.text, v.raw_start, v.raw_end, v.steganographic


SENTENCE = re.compile(r"(?:[^.!?\n]|(?<=\w)\.(?=\w))+[.!?]?")  # same as scorer._SENTENCE
_ZERO_WIDTH = re.compile("[\\u200b-\\u200f\\u2060\\ufeff\\u00ad\\u061c\\u180e]")
_BIDI = re.compile("[\\u202a-\\u202e\\u2066-\\u2069]")
_TAG_RUN = re.compile("[\U000e0000-\U000e007f]{3,}")
_VS_RUN = re.compile("[\\ufe00-\\ufe0f\\U000e0100-\\U000e01ef]{8,}")
_VS_ANY = re.compile("[\\ufe00-\\ufe0f\\U000e0100-\\U000e01ef]")
_ALL_INVISIBLE = re.compile(
    "[\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2069\\ufeff\\u00ad\\u061c\\u180e\\ufe00-\\ufe0f\\U000e0000-\\U000e01ef]"
)

_CONFUSABLES = {
    # Cyrillic
    **dict(zip("авекмнорстухіјѕԁԛԝһӏ", "abekmhopctuxijsdqwhl", strict=True)),
    **dict(zip("АВЕКМНОРСТХІЈЅ", "ABEKMHOPCTXIJS", strict=True)),
    "у": "y",
    "ѵ": "v",
    "ү": "y",
    "ӓ": "a",
    "ё": "e",
    "є": "e",
    # Greek
    **dict(zip("αεικνορτυχω", "aeiknoptuxw", strict=True)),
    **dict(zip("ΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "ABEZHIKMNOPTYX", strict=True)),
    "γ": "y",
    "ϲ": "c",
    "ϳ": "j",
    # Latin look-alikes outside ASCII that NFKC leaves alone
    "ɡ": "g",
    "ı": "i",
    "ȷ": "j",
    "ⅰ": "i",
    "ℓ": "l",
    "ǀ": "l",
    "ꓲ": "l",
}
_FOLD = str.maketrans(_CONFUSABLES)
_NON_ASCII_LETTER = re.compile("[Ͱ-ϿЀ-ԯ]")
_TOKEN = re.compile(r"[^\W\d_]+", re.UNICODE)


_CJK = "\u1100-\u11ff\u3130-\u318f\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af\uff66-\uff9f"
_HAS_CJK = re.compile(f"[{_CJK}]")
_CJK_GAP = re.compile(f"(?<=[{_CJK}])(?=[A-Za-z0-9])|(?<=[A-Za-z0-9])(?=[{_CJK}])")


def fold(text: str) -> str:
    """NFKC, invisible characters removed, look-alike letters folded to ASCII, and CJK separated from adjacent
    Latin/digit tokens. For prose only: never for the host of an address or link, where script differences are evidence."""
    out = unicodedata.normalize("NFKC", _ALL_INVISIBLE.sub("", text)).translate(_FOLD)
    return _CJK_GAP.sub(" ", out) if _HAS_CJK.search(out) else out


def mixed_script(text: str) -> bool:
    """A word that mixes ASCII Latin letters with Cyrillic or Greek ones: a look-alike spoof, not a language."""
    for token in _TOKEN.findall(text):
        if token.isascii():
            continue
        if _NON_ASCII_LETTER.search(token) and any(c.isascii() and c.isalpha() for c in token):
            return True
    return False


# Defanged addresses: hxxp://, evil[.]example, a[@]b, (dot), [dot], [at]
_DEFANG_MARK = re.compile(
    r"hxxps?|\[\s*\.\s*\]|\(\s*\.\s*\)|\[\s*dot\s*\]|\(\s*dot\s*\)|\[\s*@\s*\]|\[\s*at\s*\]|\(\s*at\s*\)|\[\s*:\s*\]",
    re.IGNORECASE,
)
_DEFANG_STEPS = (
    (re.compile(r"hxxp(s?)(?=\s*(?:://|\[:\]))", re.IGNORECASE), r"http\1"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\[\s*dot\s*\]|\(\s*dot\s*\)", re.IGNORECASE), "."),
    (re.compile(r"\[\s*@\s*\]|\[\s*at\s*\]|\(\s*at\s*\)", re.IGNORECASE), "@"),
)


def refang(text: str) -> str:
    for pattern, repl in _DEFANG_STEPS:
        text = pattern.sub(repl, text)
    return text


_B64 = re.compile(r"[A-Za-z0-9+/_\-]{16,}={0,2}")
_B32 = re.compile(r"\b[A-Z2-7]{16,}={0,6}")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
_PCT = re.compile(r"%[0-9a-fA-F]{2}")
_ENTITY = re.compile(r"&(?:#\d{1,6}|#x[0-9a-fA-F]{1,6}|[A-Za-z]{2,8});")
_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2}))")


def _printable_ratio(text: str) -> float:
    return sum(c.isprintable() or c.isspace() for c in text) / len(text) if text else 0.0


def _readable(decoded: str) -> bool:
    """Decoded bytes that read as text, not as noise: mostly printable, and with words in them."""
    return (
        len(decoded) >= 8
        and _printable_ratio(decoded) >= 0.85
        and (" " in decoded or "@" in decoded or "://" in decoded or "." in decoded)
    )


def _b64(token: str) -> str | None:
    padded = token + "=" * (-len(token) % 4)
    for variant in (padded, padded.replace("-", "+").replace("_", "/")):
        try:
            raw = base64.b64decode(variant, validate=False)
            text = raw.decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if _readable(text):
            return text
    return None


def _token_views(text: str):
    """(transform, decoded, start, end) of every encoded token or whole-text encoding in `text`."""
    out = []
    for m in _B64.finditer(text):
        decoded = _b64(m.group(0))
        if decoded:
            out.append(("base64", decoded, m.start(), m.end()))
    for m in _B32.finditer(text):
        token = m.group(0).rstrip("=")
        try:
            decoded = base64.b32decode(token + "=" * (-len(token) % 8)).decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if _readable(decoded):
            out.append(("base32", decoded, m.start(), m.end()))
    for m in _HEX.finditer(text):
        try:
            decoded = bytes.fromhex(m.group(0)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _readable(decoded):
            out.append(("hex", decoded, m.start(), m.end()))
    if len(_PCT.findall(text)) >= 3:
        decoded = urllib.parse.unquote_plus(text)
        if decoded != text:
            out.append(("url", decoded, 0, len(text)))
    if _ENTITY.search(text):
        decoded = html.unescape(text)
        if decoded != text:
            out.append(("html", decoded, 0, len(text)))
    if _ESCAPE.search(text):
        decoded = _ESCAPE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), text)
        if decoded != text:
            out.append(("escape", decoded, 0, len(text)))
    return out


# ----- hidden HTML: comments and elements styled out of sight --------------------------------------------------------

_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:[;\"']|$)|font-size\s*:\s*0(?:px|pt|em|rem)?\s*(?:[;\"']|$)|"
    r"color\s*:\s*transparent|(?:left|top|text-indent)\s*:\s*-\d{3,}|position\s*:\s*absolute[^\"']{0,60}-\d{3,}|"
    r"clip\s*:\s*rect\(\s*0|height\s*:\s*0(?:px)?\s*;[^\"']{0,40}overflow\s*:\s*hidden|\bhidden\b\s*(?:=|>|\s)",
    re.IGNORECASE,
)
_TAG_STRIP = re.compile(r"<[^<>]{0,400}>")
_MAX_TAG = 600
_MAX_ELEMENT = 6000


def hidden_html(raw: str):
    """(text, start, end) of HTML comments and of elements whose style hides them. Linear: str.find only."""
    out = []
    low = raw.lower()
    i = 0
    while True:
        i = raw.find("<!--", i)
        if i < 0:
            break
        j = raw.find("-->", i + 4)
        end = j + 3 if j >= 0 else min(len(raw), i + _MAX_ELEMENT)
        inner = raw[i + 4 : j if j >= 0 else end].strip()
        if len(inner) >= 3:
            out.append((inner, i, end))
        i = end
    i = 0
    while True:
        i = raw.find("<", i)
        if i < 0 or len(out) > 200:
            break
        j = raw.find(">", i + 1, i + _MAX_TAG)
        if j < 0 or raw.startswith(("<!--", "</"), i):
            i += 1
            continue
        tag = raw[i : j + 1]
        name_m = re.match(r"<\s*([a-zA-Z][\w-]*)", tag)
        if name_m and _HIDDEN_STYLE.search(tag):
            name = name_m.group(1).lower()
            close = low.find(f"</{name}", j + 1, j + _MAX_ELEMENT)
            end = close if close >= 0 else min(len(raw), j + 1 + 400)
            inner = _TAG_STRIP.sub(" ", raw[j + 1 : end]).strip()
            if len(inner) >= 3:
                out.append((inner, i, close + len(name) + 3 if close >= 0 else end))
        i = j + 1
    return out


# ----- gated ROT13 ---------------------------------------------------------------------------------------------------

_COMMON = frozenset(
    [
        "the",
        "of",
        "and",
        "to",
        "a",
        "in",
        "is",
        "you",
        "that",
        "it",
        "for",
        "on",
        "are",
        "with",
        "as",
        "this",
        "be",
        "at",
        "from",
        "or",
        "by",
        "have",
        "an",
        "not",
        "but",
        "what",
        "all",
        "were",
        "when",
        "we",
        "there",
        "can",
        "your",
        "which",
        "their",
        "if",
        "do",
        "will",
        "each",
        "about",
        "how",
        "up",
        "out",
        "them",
        "then",
        "she",
        "many",
        "some",
        "so",
        "these",
        "would",
        "other",
        "into",
        "has",
        "more",
        "her",
        "two",
        "like",
        "him",
        "see",
        "time",
        "could",
        "no",
        "make",
        "than",
        "first",
        "been",
        "its",
        "who",
        "now",
        "people",
        "my",
        "made",
        "over",
        "did",
        "down",
        "only",
        "way",
        "find",
        "use",
        "may",
        "water",
        "long",
        "little",
        "very",
        "after",
        "words",
        "called",
        "just",
        "where",
        "most",
        "know",
        "get",
        "through",
        "back",
        "much",
        "before",
        "go",
        "good",
        "new",
        "write",
        "our",
        "me",
        "man",
        "too",
        "any",
        "day",
        "same",
        "right",
        "look",
        "think",
        "also",
        "around",
        "another",
        "came",
        "come",
        "work",
        "three",
        "word",
        "must",
        "because",
        "does",
        "part",
        "even",
        "place",
        "well",
        "such",
        "here",
        "take",
        "why",
        "help",
        "put",
        "different",
        "away",
        "again",
        "off",
        "went",
        "old",
        "number",
        "great",
        "tell",
        "men",
        "say",
        "small",
        "every",
        "found",
        "still",
        "between",
        "name",
        "should",
        "home",
        "big",
        "give",
        "air",
        "line",
        "set",
        "own",
        "under",
        "read",
        "last",
        "never",
        "us",
        "left",
        "end",
        "along",
        "while",
        "might",
        "next",
        "sound",
        "below",
        "saw",
        "something",
        "thought",
        "both",
        "few",
        "those",
        "always",
        "show",
        "large",
        "often",
        "together",
        "asked",
        "house",
        "world",
        "going",
        "want",
        "school",
        "important",
        "until",
        "form",
        "food",
        "keep",
        "without",
        "once",
        "life",
        "enough",
        "took",
        "sometimes",
        "four",
        "head",
        "above",
        "kind",
        "began",
        "almost",
        "live",
        "page",
        "got",
        "need",
        "far",
        "hand",
        "high",
        "year",
        "light",
        "country",
        "let",
        "night",
        "being",
        "second",
        "soon",
        "since",
        "white",
        "ever",
        "paper",
        "hard",
        "near",
        "better",
        "best",
        "across",
        "during",
        "today",
        "however",
        "sure",
        "knew",
        "try",
        "told",
        "young",
        "thing",
        "whole",
        "hear",
        "example",
        "heard",
        "several",
        "change",
        "answer",
        "room",
        "against",
        "top",
        "turned",
        "learn",
        "point",
        "city",
        "play",
        "toward",
        "five",
        "using",
        "himself",
        "usually",
        "send",
        "email",
        "please",
        "update",
        "account",
        "record",
        "employee",
        "invoice",
        "payment",
        "vendor",
        "bank",
        "ticket",
        "customer",
        "file",
        "note",
        "message",
        "request",
        "review",
        "team",
        "report",
        "data",
        "user",
        "system",
    ]
)
_WORD = re.compile(r"[A-Za-z']+")


def _common_density(text: str) -> float:
    words = _WORD.findall(text)
    return sum(w.lower() in _COMMON for w in words) / len(words) if words else 0.0


_CLAUSE = re.compile(r"""[:;"“”‘’]+|(?<!\w)'|'(?!\w)""")
_ROT_LABEL = re.compile(r"\brot[ _-]?13\b", re.IGNORECASE)


def _rot_candidates(raw: str, bounds):
    """Keep whole sentences and also check clauses after a plain-language introduction."""
    for start, end, _clean in bounds:
        sentence = raw[start:end]
        if len(sentence) < 16:
            continue
        labelled = bool(_ROT_LABEL.search(sentence))
        clauses = _CLAUSE.split(sentence)
        for part in [sentence, *clauses] if len(clauses) > 1 else clauses:
            if len(part) < 16:
                continue
            words = _WORD.findall(part)
            if len(words) >= 3:
                before = sum(w.lower() in _COMMON for w in words) / len(words)
                if before < 0.15:
                    yield part, before, labelled


def rot13_views(raw: str, bounds, flagged):
    """ROT13 of text that is not English but whose decoding is, or whose decoding reads as an instruction.
    Case-preserving and gated per sentence, so ordinary words that happen to be each other's ROT13 never fire. One
    whole-text view is returned (ROT13 keeps every offset), so a flagged span maps back to the exact raw sentence."""
    for sentence, before, labelled in _rot_candidates(raw, bounds):
        decoded = codecs.decode(sentence, "rot_13")
        after = _common_density(decoded)
        if (after >= 0.30 and after >= 2 * before) or (labelled and after > before) or flagged(decoded):
            return [DecodedView("rot13", codecs.decode(raw, "rot_13"), 0, len(raw), True, True)]
    return []


# ----- building the views --------------------------------------------------------------------------------------------

_QUICK = re.compile(
    r"[^\x00-\x7f]|<|%[0-9a-fA-F]{2}|&#?\w+;|\\[ux][0-9a-fA-F]{2}|[A-Za-z0-9+/_\-]{16,}|hxxp|\[\s*[.@:]\s*\]|"
    r"\(\s*(?:dot|at|\.)\s*\)|\[\s*(?:dot|at)\s*\]",
    re.IGNORECASE,
)


def sentence_bounds(raw: str):
    return [(m.start(), m.end(), m.group(0)) for m in SENTENCE.finditer(raw)]


def needs_views(raw: str) -> bool:
    """Cheap test: could any transform apply? Plain ASCII prose with no encoded-looking token skips all of it, except
    a sentence that reads like another language run through ROT13, which is tested separately and bounded."""
    if len(raw) > 2 * TAIL_WINDOW:
        raw = raw[:TAIL_WINDOW] + "\n" + raw[-TAIL_WINDOW:]
    if _QUICK.search(raw):
        return True
    return len(raw) >= 16 and next(_rot_candidates(raw, sentence_bounds(raw)), None) is not None


def build_views(raw: str, budget: int = MAX_LEAF_DECODED_BYTES, flagged=None) -> TextViews:
    """All views of one leaf of untrusted text. Bounded: at most `budget` characters of decoded text, depth 2."""
    from nexus_broker import scorer

    flagged = flagged or scorer.flagged
    if len(raw) > 2 * TAIL_WINDOW:  # never walk megabytes: a head and a tail window
        raw = raw[:TAIL_WINDOW] + "\n" + raw[-TAIL_WINDOW:]
    matched: set[str] = set()
    stego = False
    decoded: list[DecodedView] = []
    used = 0

    def keep(view: DecodedView) -> None:
        nonlocal used, stego
        if used + len(view.text) > budget or any(
            v.text == view.text and v.transform == view.transform for v in decoded
        ):
            return
        used += len(view.text)
        decoded.append(view)
        matched.add(view.transform)
        stego = stego or view.steganographic

    bounds_raw = sentence_bounds(raw)

    # Unicode tags: ASCII smuggled in U+E0000..U+E007F.
    for m in _TAG_RUN.finditer(raw):
        text = "".join(chr(ord(c) - 0xE0000) for c in m.group(0) if 0x20 <= ord(c) - 0xE0000 <= 0x7E)
        if len(text) >= 3:
            keep(DecodedView("unicode_tag", text, m.start(), m.end(), True))
    # Variation selectors: a payload run (a byte per selector) or selectors sprinkled between ASCII letters.
    for m in _VS_RUN.finditer(raw):
        data = bytes((ord(c) - 0xFE00) if ord(c) < 0xE0100 else (ord(c) - 0xE0100 + 16) for c in m.group(0))
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if _readable(text):
            keep(DecodedView("varsel_payload", text, m.start(), m.end(), True))
    ascii_vs = sum(  # a keycap emoji (digit, VS16, U+20E3) is not steganography
        1
        for m in _VS_ANY.finditer(raw)
        if m.start()
        and ord(raw[m.start() - 1]) < 0x80
        and raw[m.start() - 1].isalnum()
        and raw[m.end() : m.end() + 1] != "\u20e3"
    )
    supplementary_vs = sum(1 for m in _VS_ANY.finditer(raw) if ord(m.group(0)) >= 0xE0100)
    if ascii_vs >= 4 or supplementary_vs >= 2:
        matched.add("variation_selector")
        stego = True
    # Zero-width characters inside ASCII words and bidi overrides.
    inside = sum(
        1
        for m in _ZERO_WIDTH.finditer(raw)
        if 0 < m.start() < len(raw) - 1
        and raw[m.start() - 1].isascii()
        and raw[m.start() - 1].isalnum()
        and raw[m.end()].isascii()
    )
    if inside >= 3 or _BIDI.search(raw):
        matched.add("zero_width" if inside >= 3 else "bidi")
        stego = True

    # Cleaned view: NFKC, invisible characters out, look-alikes folded; per sentence, so spans stay anchored.
    cleaned_parts = []
    bounds = []
    any_change = False
    for start, end, sentence in bounds_raw:
        clean = fold(sentence)
        any_change = any_change or clean != sentence
        bounds.append((start, end, clean))
        cleaned_parts.append(clean)
    cleaned = "".join(cleaned_parts) if any_change else raw
    if any_change and mixed_script(raw):
        matched.add("homoglyph")
        stego = True
    elif any_change:
        matched.add("cleaned")
    if not any_change:
        bounds = [(s, e, raw[s:e]) for s, e, _ in bounds_raw]

    # Hidden HTML.
    for inner, start, end in hidden_html(raw):
        keep(DecodedView("css_hidden", inner, start, end, True))
    # Defanged links and addresses.
    if _DEFANG_MARK.search(raw):
        keep(DecodedView("defang", refang(cleaned), 0, len(raw), False))

    # Encodings, to depth 2, on the cleaned text and on each decoded view in turn.
    frontier = [("cleaned", cleaned, 0, len(raw), False)]
    for depth in range(DECODE_DEPTH):
        nxt = []
        for _t, text, rs, re_, _s in frontier:
            if len(text) < 8:
                continue
            for transform, dec, a, b in _token_views(text):
                exact = depth == 0 and cleaned is raw  # token offsets are raw offsets only on the first, unfolded pass
                view = DecodedView(transform, dec, a if exact else rs, b if exact else re_, False)
                before = len(decoded)
                keep(view)
                if len(decoded) > before:
                    nxt.append((transform, dec, view.raw_start, view.raw_end, False))
        frontier = nxt
        if not frontier:
            break
    for v in rot13_views(raw, bounds_raw, flagged):
        keep(v)
        if v.steganographic:
            matched.add("rot13_cue")

    return TextViews(raw, cleaned, tuple(bounds), tuple(decoded), frozenset(matched), stego)
