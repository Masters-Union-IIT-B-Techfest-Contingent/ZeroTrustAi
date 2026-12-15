"""What may be written to logs, reasons and dashboards (plan 12, F11): identifiers and states stay readable; free
text, account numbers, salaries and addresses are masked, with a hash and length so an investigator can still match."""

import hashlib
import math
import re

# Argument names whose values are identifiers, states or business figures, safe to keep as written.
PLAIN_ARGS = {
    "invoice_id", "vendor_id", "employee_id", "customer_id", "ticket_id", "alert_id", "doc_id", "event_id",
    "name", "role_name", "policy_name", "acl", "status", "field", "amount",
}  # fmt: skip
ADDRESS_ARGS = {"to", "cc", "bcc"}
_EMAIL = re.compile(r"([\w.+\-])[\w.+\-]*@([\w\-]+(?:\.[\w\-]+)+)")
_ACCOUNT = re.compile(r"\b[A-Z]{2}\d{2}(?:[ \-]?[A-Z0-9]{2,6}){2,8}\b")
_DIGITS = re.compile(r"(?<![A-Za-z\-\d])\d(?:[ ,_]?\d){4,}(?![\-\d])")


def mask(text: str) -> str:
    """Hide e-mail local parts, account numbers and long numbers inside free text."""
    text = _EMAIL.sub(r"\1***@\2", str(text))
    text = _ACCOUNT.sub("[account]", text)
    return _DIGITS.sub("[number]", text)


def digest(value: object) -> str:
    return hashlib.sha256(str(value).encode("utf-8", "backslashreplace")).hexdigest()[:16]


def args(values: dict) -> dict:
    out = {}
    for key, value in values.items():
        if isinstance(value, float) and not math.isfinite(value):
            out[key] = str(value)  # NaN and infinity are not JSON
        elif key in PLAIN_ARGS and len(str(value)) <= 120:
            out[key] = value
        elif key in ADDRESS_ARGS:
            out[key] = mask(value)
        else:
            out[key] = {"redacted": True, "chars": len(str(value)), "sha256_16": digest(value)}
    return out


# Anything a terminal would act on instead of print: C0 and C1 controls (this includes ESC, so every ANSI CSI and OSC
# sequence loses its introducer), DEL, and the Unicode bidi controls that reorder text so a row can read differently
# from what it holds (U+202A..U+202E, U+2066..U+2069, plus the marks and the line and paragraph separators).
_TERMINAL_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def _escape_char(m: re.Match) -> str:
    c = ord(m.group(0))
    return f"\\x{c:02x}" if c < 0x100 else f"\\u{c:04x}"


def safe_terminal(text: object) -> str:
    """Text safe to print: each unsafe character becomes a visible \\xNN or \\uNNNN, so log content (a reason, a tool
    name, a verifier message built from record fields) can never repaint the screen, retitle the window or forge a
    row. Newlines are escaped too: callers apply this per field and add their own line breaks."""
    return _TERMINAL_UNSAFE.sub(_escape_char, str(text))
