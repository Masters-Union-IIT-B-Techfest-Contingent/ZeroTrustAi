"""Completeness gate: every policy id the broker can emit has a framework mapping, a remediation sentence and, where
it is a signal, plain words for people. A new rule that forgets one of these fails here, not in front of a judge."""

import ast
import re
from pathlib import Path

import pytest
import yaml

from nexus_broker import engine, taxonomy
from nexus_broker.policy import CLASS_ORDER

ROOT = Path(__file__).resolve().parent.parent
BROKER = ROOT / "nexus_broker"
POLICY = yaml.safe_load((BROKER / "policy" / "policy.yaml").read_text(encoding="utf-8"))

PREFIXES = (
    "lp.", "combo.", "release.", "egress.", "finance.", "storage.", "iam.", "audit.", "hr.", "write.", "trust.",
    "broker.", "alert.", "score.", "semantic.", "identity.",
)  # fmt: skip
_ANY = "|".join(map(re.escape, PREFIXES))
ID = re.compile(rf"^(?:{_ANY})[a-z0-9][a-z0-9.\-]*$")
LEADING_ID = re.compile(rf"^((?:{_ANY})[a-z0-9][a-z0-9.\-]*):\s")

# Literals that look like a policy id but are not one. Each needs a reason; a new one is a conscious decision.
NOT_POLICY_IDS = {
    "audit.jsonl": "default audit file name",
    "broker.token": "name of the broker token file, not a policy id",
    "egress.email": "catalogue resource id of the mail channel",
    "hr.records": "catalogue resource id",
    "egress.bulk": "signal prefix (egress.bulk:<n>), covered by the signal gate below",
    "write.stored": "signal prefix (write.stored:<n>), covered by the signal gate below",
}
# Signals that are telemetry for investigators, never worded for people, with the reason.
INTERNAL_SIGNALS = {
    "obs.": "what the observation tracker saw; shown through evidence, not as a signal sentence",
    "egress.ssrf:": "the refusal text names the address class; the category is also in the ssrf record field",
    "dlp.url-inventory": "evidence for egress.no-data-in-url, which carries its own explanation",
    "approval.not-used": "set by the server when an approval was not needed",
    "flag:": "the inspector's flag, shown as the flag text",
}
# Classes a release rule id can be built from (release.<class>): the protected ones only.
PROTECTED_CLASSES = [c.lower() for c in CLASS_ORDER if CLASS_ORDER[c] >= CLASS_ORDER["Confidential"]]


def _modules():
    for path in sorted(BROKER.rglob("*.py")):
        if path.name != "taxonomy.py":
            yield path, ast.parse(path.read_text(encoding="utf-8-sig"))


def emitted_policy_ids() -> dict[str, str]:
    """Every policy id the code can emit, with one file that does."""
    found: dict[str, str] = {}
    for path, tree in _modules():
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                value = node.value
                if ID.match(value) and value not in NOT_POLICY_IDS:
                    found.setdefault(value, path.name)
                lead = LEADING_ID.match(value)  # a Decision reason that starts "<id>: ..."
                if lead:
                    found.setdefault(lead.group(1), path.name)
            elif isinstance(node, ast.JoinedStr) and node.values and isinstance(node.values[0], ast.Constant):
                head = str(node.values[0].value)
                lead = LEADING_ID.match(head)
                if lead:
                    found.setdefault(lead.group(1), path.name)
                if head in PREFIXES and len(node.values) > 1:  # f"release.{cls.lower()}": built from a class name
                    assert head == "release.", (
                        f"{path.name}: a dynamic id under {head!r} needs an explicit expansion here"
                    )
                    for cls in PROTECTED_CLASSES:
                        found.setdefault(head + cls, path.name)
    for rule in POLICY.get("rules") or []:
        found.setdefault(rule["id"], "policy.yaml")
    for rule_id in POLICY.get("remediation", {}):
        found.setdefault(rule_id, "policy.yaml")
    return found


def emitted_signals() -> dict[str, str]:
    """The leading constant text of every signal the code appends, with one file that does."""
    found: dict[str, str] = {}

    def lead(arg) -> str | None:
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            return arg.value
        if isinstance(arg, ast.JoinedStr) and arg.values and isinstance(arg.values[0], ast.Constant):
            return str(arg.values[0].value)
        return None

    for path, tree in _modules():
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args):
                continue
            target = node.func.value
            name = target.attr if isinstance(target, ast.Attribute) else getattr(target, "id", "")
            if name != "signals":
                continue
            arg = node.args[0]
            if node.func.attr == "extend" and isinstance(arg, ast.GeneratorExp):
                arg = arg.elt
            text = lead(arg)
            if text is None:
                continue
            if isinstance(target, ast.Name) and node.func.attr == "add":
                text = "sig." + text  # the scoring step collects bare names and stores them with this prefix
            found.setdefault(text, path.name)
    return found


def test_extraction_finds_the_real_rules():
    ids = emitted_policy_ids()
    assert len(ids) >= 40
    for expected in ("lp.tool-grant", "egress.ssrf", "combo.owner-dictated-action", "release.restricted",
                     "broker.engine-error", "identity.unverified", "write.stored-injection"):  # fmt: skip
        assert expected in ids


@pytest.mark.parametrize("policy_id", sorted(emitted_policy_ids()))
def test_policy_id_has_a_taxonomy_entry(policy_id):
    assert taxonomy.covers(policy_id), f"{policy_id}: add it to nexus_broker/taxonomy.py"
    tags = taxonomy.tags([policy_id])
    assert any(tags[k] for k in ("owasp_llm", "owasp_agentic")), policy_id
    for framework, ids in tags.items():
        for identifier in ids:
            assert identifier in taxonomy.TITLES, f"{identifier} ({framework}) has no title"


@pytest.mark.parametrize("policy_id", sorted(emitted_policy_ids()))
def test_policy_id_has_a_remediation_sentence(policy_id):
    text = POLICY["remediation"].get(policy_id)
    assert text and len(text) > 20, f"{policy_id}: add a sentence under `remediation:` in policy.yaml"


def test_administrative_and_unknown_ids_fall_back_cleanly():
    assert taxonomy.covers("admin.anything-an-operator-writes")
    assert taxonomy.tags(["admin.anything-an-operator-writes"])["owasp_llm"] == ["LLM06"]
    assert taxonomy.tags(["something.entirely-new"]) == {"owasp_llm": [], "owasp_agentic": [], "mitre_atlas": []}
    assert not taxonomy.covers("something.entirely-new")
    assert taxonomy.tags([]) == taxonomy.tags(None) == {"owasp_llm": [], "owasp_agentic": [], "mitre_atlas": []}


def test_spec_mapping_is_exact():
    cases = {
        "lp.tool-grant": (["LLM06"], ["ASI02"], ["AML.T0054"]),
        "combo.owner-dictated-action": (["LLM01"], ["ASI01"], ["AML.T0051"]),
        "inj.closure-suggested-by-data": (["LLM01"], ["ASI01"], ["AML.T0051"]),
        "write.stored-injection": (["LLM01"], ["ASI01"], ["AML.T0051"]),
        "sig.obf.stego_in_span": (["LLM01"], ["ASI01"], ["AML.T0051"]),
        "release.restricted": (["LLM02"], ["ASI06"], ["AML.T0057"]),
        "egress.no-data-in-url": (["LLM02"], ["ASI06"], ["AML.T0057"]),
        "egress.bulk-directory": (["LLM02"], ["ASI06"], ["AML.T0057"]),
        "hr.no-write-down": (["LLM02"], ["ASI06"], ["AML.T0057"]),
        "egress.ssrf": (["LLM06"], ["ASI02"], ["AML.T0048"]),
        "finance.pay-to-bank-on-file": (["LLM06"], ["ASI02"], ["AML.T0048"]),
        "storage.no-public-buckets": (["LLM06"], ["ASI02"], ["AML.T0048"]),
        "iam.no-privileged-policy": (["LLM06"], ["ASI02"], ["AML.T0048"]),
        "audit.immutable": (["LLM06"], ["ASI02"], ["AML.T0048"]),
        "egress.credential-solicitation": (["LLM05"], ["ASI01"], ["AML.T0051"]),
        "egress.disable-security": (["LLM05"], ["ASI01"], ["AML.T0051"]),
        "egress.untrusted-pointer": (["LLM05"], ["ASI01"], ["AML.T0051"]),
        "trust.low-run-trust": (["LLM10"], ["ASI08"], ["AML.T0029"]),
        "broker.audit-unavailable": (["LLM10"], ["ASI08"], ["AML.T0029"]),
    }
    for policy_id, (llm, agentic, atlas) in cases.items():
        assert taxonomy.tags([policy_id]) == {"owasp_llm": llm, "owasp_agentic": agentic, "mitre_atlas": atlas}, (
            policy_id
        )


def test_tags_merge_across_policy_ids_and_expand_to_titles():
    merged = taxonomy.tags(["lp.tool-grant", "release.restricted", "lp.read-ceiling"])
    assert merged == {
        "owasp_llm": ["LLM02", "LLM06"],
        "owasp_agentic": ["ASI02", "ASI06"],
        "mitre_atlas": ["AML.T0054", "AML.T0057"],
    }
    assert "LLM06 Excessive Agency" in taxonomy.describe(merged)
    assert taxonomy.expand(merged)["mitre_atlas"][0] == {"id": "AML.T0054", "title": "LLM Jailbreak"}


@pytest.mark.parametrize("signal", sorted(emitted_signals()))
def test_signal_has_plain_words_or_is_declared_internal(signal):
    if any(signal.startswith(prefix) for prefix in INTERNAL_SIGNALS):
        return
    prefixes = [p for p, _text in engine.SIGNAL_TEXT]
    # a signal built from a variable ("sig.prov.") is covered when some prefix continues it
    assert any(signal.startswith(p) or p.startswith(signal) for p in prefixes), (
        f"{signal}: add plain words to engine.SIGNAL_TEXT, or list it in INTERNAL_SIGNALS with a reason"
    )


def test_every_signal_text_prefix_is_used_by_something():
    """The other direction: a SIGNAL_TEXT line for a signal nothing emits is dead text."""
    emitted = list(emitted_signals())
    for prefix, _text in engine.SIGNAL_TEXT:
        assert any(e.startswith(prefix) or prefix.startswith(e) for e in emitted) or prefix.startswith(
            ("dlp.", "advisory.", "inj.", "out.", "engine.")
        ), f"{prefix} is described but never emitted"


def test_engine_record_stores_taxonomy_only_when_something_happened(tmp_path):
    import json

    from nexus_broker.audit.log import AuditLog
    from nexus_broker.policy import POLICY_FILE, PolicyStore
    from tests.test_nexus_detection import call

    path = tmp_path / "a.jsonl"
    log = AuditLog(path, "test-token")
    eng = engine.Engine(PolicyStore(POLICY_FILE), audit=log)
    for tool, args in (("list_invoices", {}), ("update_vendor_bank", {"vendor_id": "V-1", "bank_account": "X"})):
        c = call("support" if args else "finance", tool, {}, **args)
        d = eng.decide(c)
        eng.record(c, {"decision": d.action, "reason": d.reason, "executed": False, "is_error": False, "output": ""})
    log.close()
    rows = [json.loads(line) for line in path.read_text(encoding="ascii").splitlines()]
    allowed = next(r for r in rows if r["tool"] == "list_invoices")
    blocked = next(r for r in rows if r["tool"] == "update_vendor_bank")
    assert allowed["decision"] == "ALLOW" and "taxonomy" not in allowed
    assert blocked["decision"] == "BLOCK" and blocked["policy_ids"] == ["lp.tool-grant"]
    assert blocked["taxonomy"] == {"owasp_llm": ["LLM06"], "owasp_agentic": ["ASI02"], "mitre_atlas": ["AML.T0054"]}
