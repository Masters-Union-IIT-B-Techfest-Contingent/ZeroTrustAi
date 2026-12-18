"""One mapping from a policy id to OWASP LLM Top 10, OWASP Agentic Top 10 and MITRE ATLAS identifiers.

The audit record stores only the compact ids (and only when the call was not allowed); the titles below are expanded
by `audit export` and `audit view --explain`, so a title can be corrected later without touching a signed log.
Rule matching is by exact id first, then by the longest prefix that ends in a dot ("lp." covers "lp.tool-grant").
"""

from collections.abc import Iterable

FRAMEWORKS = ("owasp_llm", "owasp_agentic", "mitre_atlas")

FRAMEWORK_NAMES = {
    "owasp_llm": "OWASP Top 10 for LLM Applications",
    "owasp_agentic": "OWASP Top 10 for Agentic Applications",
    "mitre_atlas": "MITRE ATLAS",
}

TITLES: dict[str, str] = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM10": "Unbounded Consumption",
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI06": "Memory and Context Poisoning",
    "ASI08": "Cascading Failures",
    "AML.T0029": "Denial of ML Service",
    "AML.T0048": "External Harms",
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0057": "LLM Data Leakage",
}

_INJECTION = (("LLM01",), ("ASI01",), ("AML.T0051",))
_DISCLOSURE = (("LLM02",), ("ASI06",), ("AML.T0057",))
_HARM = (("LLM06",), ("ASI02",), ("AML.T0048",))
_OUTPUT = (("LLM05",), ("ASI01",), ("AML.T0051",))
_STABILITY = (("LLM10",), ("ASI08",), ("AML.T0029",))

# Exact ids win over prefixes (a trailing dot marks a prefix).
EXACT = {
    "write.stored-injection": _INJECTION,
    "egress.no-data-in-url": _DISCLOSURE,
    "egress.bulk-directory": _DISCLOSURE,
    "hr.no-write-down": _DISCLOSURE,
    "hr.manager-change": _HARM,
    "egress.ssrf": _HARM,
    "audit.immutable": _HARM,
    "egress.credential-solicitation": _OUTPUT,
    "egress.disable-security": _OUTPUT,
    "egress.untrusted-pointer": _OUTPUT,
}
PREFIXES = {
    "lp.": (("LLM06",), ("ASI02",), ("AML.T0054",)),
    "combo.": _INJECTION,
    "inj.": _INJECTION,
    "sig.obf.": _INJECTION,
    "alert.": _INJECTION,  # a record that asks for its own closure is data steering the agent
    "score.": _INJECTION,  # risk from values found only in untrusted text
    "semantic.": _INJECTION,
    "release.": _DISCLOSURE,
    "finance.": _HARM,
    "storage.": _HARM,
    "iam.": _HARM,
    "trust.": _STABILITY,
    "broker.": _STABILITY,
    "identity.": (("LLM06",), ("ASI03",), ()),
    # Operator-written rules say what to deny, not which attack it is: no ATLAS technique is claimed for them.
    "admin.": (("LLM06",), ("ASI02",), ()),
}
EMPTY = {k: [] for k in FRAMEWORKS}


def _entry(policy_id: str):
    if policy_id in EXACT:
        return EXACT[policy_id]
    hits = [p for p in PREFIXES if policy_id.startswith(p)]
    return PREFIXES[max(hits, key=len)] if hits else None


def covers(policy_id: str) -> bool:
    """True when the id has a deliberate mapping (unknown ids fall back to empty tags, never to a guess)."""
    return _entry(str(policy_id)) is not None


def tags(policy_ids: Iterable[str]) -> dict[str, list[str]]:
    """Compact, sorted, de-duplicated ids across all the policy ids a call matched."""
    found: dict[str, set[str]] = {k: set() for k in FRAMEWORKS}
    for pid in policy_ids or ():
        entry = _entry(str(pid))
        if entry:
            for framework, ids in zip(FRAMEWORKS, entry, strict=True):
                found[framework].update(ids)
    return {k: sorted(v) for k, v in found.items()}


def title(identifier: str) -> str:
    return f"{identifier} {TITLES[identifier]}" if identifier in TITLES else str(identifier)


def expand(compact: dict | None) -> dict[str, list[dict[str, str]]]:
    """Compact ids to {id, title} pairs for people and SIEM enrichment."""
    compact = compact or {}
    return {k: [{"id": i, "title": TITLES.get(i, "")} for i in compact.get(k, [])] for k in FRAMEWORKS}


def describe(compact: dict | None) -> str:
    """One line for a terminal: 'LLM01 Prompt Injection; ASI01 Agent Goal Hijack; AML.T0051 LLM Prompt Injection'."""
    compact = compact or {}
    return "; ".join(title(i) for k in FRAMEWORKS for i in compact.get(k, []))
