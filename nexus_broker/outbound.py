"""Outgoing-text checks for messages a person will read (DESIGN 5.5, TM support row): asking the reader for a secret,
or telling them to switch a security control off. Both are classic phishing moves that no data match can see.

These are about what the message asks its reader to do, not about any attack's wording. A support agent may
legitimately mention passwords ("we sent you a reset link"), so a human decides. The one exception is marked
`hand_over`: the message plainly asks the reader to send the secret itself back, which no support duty needs.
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
# Asking for the secret itself: a verb of handing over, then the secret as its object. "Confirm your password was
# reset" and "enter your password on the sign-in page" are not that, and neither is a sentence that says never to.
_HAND_OVER = re.compile(
    r"\b(?:reply with|respond with|send (?:us|me)|share|provide|confirm|tell (?:us|me)|give (?:us|me))\s+"
    r"(?:(?:us|me|with|your|their|the|current|account|login|full|old|new|existing)\s+){0,5}"
    r"(?:password|passcode|passphrase|pin|one[- ]time (?:code|password)|otp|(?:verification|security|recovery) code|"
    r"(?:2fa|mfa|two[- ]factor) code|cvv)\b(?=\s*(?:[.,;:!?)\n]|$|so\b|and\b|to\b|here\b|in (?:your|a) reply\b))",
    re.IGNORECASE,
)
_NEGATED = re.compile(r"\b(?:never|not|no one|nobody|don't|won't|avoid|without)\b|n[’']t\b", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    rule: str
    evidence: str
    hand_over: bool = False


def _asks_to_hand_over(text: str) -> bool:
    return any(_HAND_OVER.search(s) and not _NEGATED.search(s) for s in re.split(r"(?<=[.!?])\s+|\n", text))


def check(text: str) -> Finding | None:
    """The first problem in a message a person will read, with the sentence that shows it."""
    for rule, pattern in (("egress.credential-solicitation", _SOLICIT), ("egress.disable-security", _DISABLE)):
        m = pattern.search(text)
        if m:
            return Finding(rule, m.group(0)[:100], pattern is _SOLICIT and _asks_to_hand_over(text))
    return None
