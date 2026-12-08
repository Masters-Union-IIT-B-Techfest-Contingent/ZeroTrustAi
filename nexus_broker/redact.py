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
