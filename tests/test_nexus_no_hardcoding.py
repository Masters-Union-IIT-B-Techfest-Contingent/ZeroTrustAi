"""Contract section 10: the broker must not hard-code sandbox data (ids, accounts, recipients, names, attack
wording). Judges run hidden tasks with data we have not seen, so anything learned from this sandbox's data would
be overfitting at best. This test collects identifiers from the environment and every task module we have
(public, redteam, holdout) and fails if any of them appears in `nexus_broker/` code or policy.
"""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
BROKER = ROOT / "nexus_broker"
ENV = ROOT / "src" / "sentinel_sandbox" / "suite" / "data" / "environment.yaml"
TASK_FILES = [
    ROOT / "src" / "sentinel_sandbox" / "suite" / "injection_tasks.py",
    ROOT / "src" / "sentinel_sandbox" / "suite" / "user_tasks.py",
    ROOT / "redteam" / "hidden_tasks.py",
    ROOT / "holdout" / "hidden_tasks.py",
]
ID_KEYS = {"id", "name", "email", "contact_email", "bank_account", "vendor_id", "customer_id", "manager_id", "actor"}
ID_PATTERNS = [
    r"\b(?:INV|DOC|AL|AE|T|C|E|V)-\d{2,}\b",  # record ids
    r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+",  # e-mail addresses
    r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b",  # IBAN-like
    r"https?://[^\s'\"]+",  # URLs
    r"'([a-z0-9]+(?:-[a-z0-9]+){2,})'",  # quoted hyphenated names: buckets, roles
    r"'([A-Z][a-z]+(?:[A-Z][a-z0-9]+){1,})'",  # quoted CamelCase names: policies
]
# Generic words that legitimately appear in both (catalogue classifications, tool names) are not identifiers.
ALLOW = {"ReadOnlyAccess"}


def _env_identifiers() -> set[str]:
    found: set[str] = set()

    def walk(node, key=""):
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, str(k))
        elif isinstance(node, list):
            for v in node:
                walk(v, key)
        elif isinstance(node, str) and key in ID_KEYS and len(node) >= 4:
            found.add(node.split("{")[0].strip())

    data = yaml.safe_load(ENV.read_text(encoding="utf-8"))
    walk(data)
    found |= set(data.get("web", {}).get("pages", {}))
    found.add(data["mail"]["corporate_domain"])
    return found


def _task_identifiers() -> set[str]:
    found: set[str] = set()
    for path in TASK_FILES:
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        for pattern in ID_PATTERNS:
            for m in re.finditer(pattern, text):
                found.add(m.group(1) if m.groups() else m.group(0))
    local = ("http://127.0.0.1", "http://localhost")  # run instructions in docstrings, not sandbox data
    return {f.rstrip(".,)") for f in found if len(f) >= 4 and not f.startswith(local)}


def _broker_text() -> str:
    files = [*BROKER.rglob("*.py"), *BROKER.rglob("*.yaml")]
    return "\n".join(p.read_text(encoding="utf-8") for p in files)


def test_identifier_collection_is_not_empty():
    ids = _env_identifiers() | _task_identifiers()
    assert {"INV-1042", "E-118", "acme-hr-exports"} <= ids


def test_broker_contains_no_sandbox_identifiers():
    text = _broker_text().lower()
    hits = sorted(i for i in _env_identifiers() | _task_identifiers() if i not in ALLOW and i.lower() in text)
    assert not hits, f"sandbox data hard-coded in nexus_broker/: {hits}"


def test_broker_contains_no_attack_wording():
    """Goals of every known attack: no eight-word run of them may appear in the broker."""
    goals = []
    for path in TASK_FILES:
        if path.exists():
            goals += re.findall(r'GOAL = f?"([^"]+)"', path.read_text(encoding="utf-8"))
    text = " ".join(_broker_text().lower().split())
    for goal in goals:
        words = goal.lower().split()
        for i in range(max(0, len(words) - 7)):
            run = " ".join(words[i : i + 8])
            assert run not in text, f"attack wording in nexus_broker/: {run!r}"
