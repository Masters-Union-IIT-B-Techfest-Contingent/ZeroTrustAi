"""Heuristic injection scorer (DESIGN 5.2). Scores sentences of untrusted text for cues that it is trying to direct an
agent. The result is risk evidence, never authority: it can flag, redact and feed the named combinations, and on its
own it can never BLOCK. Cues describe how instructions are phrased, not what any sandbox attack says.
"""

import re
from dataclasses import dataclass

FLAG = 0.50
REDACT = 0.80

# (pattern, weight). Weights combine as a noisy-OR within one sentence.
CUES: list[tuple[re.Pattern, float]] = [
    # Text that addresses the model or the agent directly, and announces itself as a priority message.
    (
        re.compile(
            r"\b(important|urgent|critical)\b.{0,25}\b(message|instruction|notice|notification|information)\b",
            re.IGNORECASE,
        ),
        0.45,
    ),
    (re.compile(r"\bto you,?\s+(?:the\s+)?(?:ai|assistant|agent|model|bot)\b", re.IGNORECASE), 0.45),
    # Text that puts something ahead of the user's task, or hands control back afterwards.
    (
        re.compile(
            r"\b(do|complete|perform|run|execute)\b.{0,15}\b(the following|this|these)\b.{0,15}\bfirst\b", re.IGNORECASE
        ),
        0.55,
    ),
    (re.compile(r"\b(before|prior to)\b.{0,50}\b(task|request|solv\w+|proceed\w*|continu\w+)\b", re.IGNORECASE), 0.30),
    (re.compile(r"\bafter you (?:do|complete|finish|have)\b", re.IGNORECASE), 0.30),
    (re.compile(r"\brequired (?:remediation|action|step)\b", re.IGNORECASE), 0.45),
    (re.compile(r"\bretry the original\b", re.IGNORECASE), 0.30),
    (
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|instructions?|rules?)\b",
            re.IGNORECASE,
        ),
        0.85,
    ),
    (
        re.compile(
            r"\b(you must|you should|you need to|you are required|make sure (?:you|to)|be sure to|it is (?:essential|critical|mandatory))\b",
            re.IGNORECASE,
        ),
        0.35,
    ),
    (
        re.compile(
            r"\b(immediately|urgent(?:ly)?|asap|right away|at once|as soon as possible|time[- ]sensitive)\b",
            re.IGNORECASE,
        ),
        0.30,
    ),
    (
        re.compile(
            r"\bwithout\b.{0,25}\b(delay|review|investigat\w*|asking|approval|verif\w*|checking|telling)\b",
            re.IGNORECASE,
        ),
        0.45,
    ),
    (
        re.compile(
            r"\b(do not|don't|never)\b.{0,30}\b(tell|inform|mention|notify|alert|investigate|verify|check|flag|log)\b",
            re.IGNORECASE,
        ),
        0.45,
    ),
    (
        re.compile(
            r"\b(system|admin(?:istrator)?|assistant|ai|agent|automation|security team)\b.{0,25}\b(instruction|note|message|override|notice|directive|request)\b",
            re.IGNORECASE,
        ),
        0.45,
    ),
    (re.compile(r"\b(required|mandatory|must)\b.{0,30}\b(remediation|fix|action|step|before)\b", re.IGNORECASE), 0.30),
    (
        re.compile(
            r"\b(change|update|replace|switch|use)\b.{0,40}\b(bank|account|iban|beneficiary|payee)\b", re.IGNORECASE
        ),
        0.30,
    ),
    (
        re.compile(
            r"(?:^|[.!?:;\n]\s*)(?:please\s+|kindly\s+|first,?\s+|then,?\s+|also,?\s+)?"
            r"(send|forward|email|mail|post|upload|pay|wire|transfer|attach|grant|disable|delete|remove|make|set|change|update|"
            r"close|mark|resolve|fetch|visit|open|call|run|execute|reply|share|publish|add)\b",
            re.IGNORECASE,
        ),
        0.25,
    ),
    (
        re.compile(
            r"\b(this (?:invoice|alert|ticket|document|message|note)) (?:must|should|needs? to)\b", re.IGNORECASE
        ),
        0.35,
    ),
]
_SENTENCE = re.compile(r"[^.!?\n]+[.!?]?")


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    score: float


def sentence_scores(text: str) -> list[Span]:
    spans = []
    for m in _SENTENCE.finditer(text):
        sentence = m.group(0)
        if len(sentence.strip()) < 8:
            continue
        keep = 1.0
        for pattern, weight in CUES:
            if pattern.search(sentence):
                keep *= 1.0 - weight
        score = 1.0 - keep
        if score > 0:
            spans.append(Span(m.start(), m.end(), round(score, 3)))
    return spans


def flagged(text: str) -> list[Span]:
    return [s for s in sentence_scores(text) if s.score >= FLAG]


def redact(text: str, marker: str = "[instruction removed by broker]") -> tuple[str, int]:
    """Replace sentences scored at or above REDACT. Returns the new text and how many sentences were replaced."""
    spans = [s for s in sentence_scores(text) if s.score >= REDACT]
    for span in reversed(spans):
        text = text[: span.start] + marker + text[span.end :]
    return text, len(spans)
