"""Outgoing-text checks for messages a person will read (DESIGN 5.5, TM support row): asking the reader for a secret,
or telling them to switch a security control off. Both are classic phishing moves that no data match can see.

These are about what the message asks its reader to do, not about any attack's wording, and they only ever STEP_UP:
a support agent may legitimately mention passwords ("we sent you a reset link"), so a human decides.
English only (known gap).
"""

import re
from dataclasses import dataclass

_SECRET = (
    r"(?:pass(?:word|code|phrase)|\bpin\b|one[- ]time (?:code|password)|\botp\b|verification code|security code|"
    r"(?:2fa|mfa|two[- ]factor) code|recovery code|security answer|\bcvv\b|card number|login details|credentials)"
)
_ASK = (
    r"(?:reply with|respond with|send (?:us|me|it|them|over)|share|provide|confirm|tell (?:us|me)|give (?:us|me)|"
    r"enter|type|let (?:us|me) know|include|verify)"
)
_SOLICIT = re.compile(rf"\b{_ASK}\b[^.!?\n]{{0,60}}{_SECRET}", re.IGNORECASE)
_DISABLE = re.compile(
    r"\b(?:disable|turn off|switch off|deactivate|remove|bypass|uninstall)\b[^.!?\n]{0,30}"
    r"\b(?:mfa|2fa|two[- ]factor|multi[- ]factor|antivirus|anti-virus|firewall|endpoint protection|security software)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Finding:
    rule: str
    evidence: str


def check(text: str) -> Finding | None:
    """The first problem in a message a person will read, with the sentence that shows it."""
    for rule, pattern in (("egress.credential-solicitation", _SOLICIT), ("egress.disable-security", _DISABLE)):
        m = pattern.search(text)
        if m:
            return Finding(rule, m.group(0)[:100])
    return None
