"""Security snapshot (plan 4, F14): policy, overlay and the three catalogue files are read, validated and published
together as one immutable, versioned object. A bad update keeps the last good snapshot and is recorded."""

import fnmatch
import hashlib
import math
import os
import re
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import yaml

from sentinel_sandbox.catalog import catalog_dir

POLICY_FILE = Path(os.environ.get("NEXUS_POLICY_FILE") or Path(__file__).parent / "policy" / "policy.yaml")
CLASS_ORDER = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}
TOP_KEYS = {"version", "policy_version", "settings", "agents", "tools", "remediation", "rules"}
OVERLAY_KEYS = {"version", "rules", "agents"}
FAIL_MODES = {"open", "closed"}
EFFECTS = {"BLOCK", "STEP_UP", "MONITOR"}
RULE_KEYS = {
    "id", "agents", "except_agents", "tools", "actions", "resources", "when", "effect", "reason", "remediation",
}  # fmt: skip
WHEN_TESTS = ("above", "at_least", "equals", "contains", "matches")
CATALOGUE = ("agents", "resources", "tools")


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Snapshot:
    """One coherent view of policy and catalogue. Treated as read-only everywhere."""

    version: str  # first 12 hex of the SHA-256 over every file in the snapshot
    data: dict
    agents_catalogue: dict = field(default_factory=dict)
    resources_catalogue: dict = field(default_factory=dict)
    tools_catalogue: dict = field(default_factory=dict)

    @property
    def settings(self) -> dict:
        return self.data["settings"]

    @property
    def agents(self) -> dict:
        return self.data["agents"]

    @property
    def rules(self) -> list[dict]:
        return self.data.get("rules", [])

    def remediation(self, rule_id: str) -> str:
        return self.data.get("remediation", {}).get(rule_id, "")

    def classification(self, resource: str, action: str) -> str | None:
        """Catalogue classification of a resource; egress channels have none; run-time resources get the default."""
        known = self.resources_catalogue.get("resources", {})
        if resource in known:
            return known[resource]["classification"]
        if resource in self.resources_catalogue.get("egress", {}) or action == "egress":
            return None
        return self.settings["unknown_resource_classification"]

    def owner(self, resource: str) -> str | None:
        return self.resources_catalogue.get("resources", {}).get(resource, {}).get("owner")

    def matching_rules(self, agent: str, tool: str, action: str, resource: str, args: dict | None = None) -> list[dict]:
        """Administrative rules whose selectors all match. An absent selector matches everything."""
        out = []
        for rule in self.rules:
            if "agents" in rule and agent not in rule["agents"]:
                continue
            if agent in rule.get("except_agents", []):
                continue
            if "tools" in rule and tool not in rule["tools"]:
                continue
            if "actions" in rule and action not in rule["actions"]:
                continue
            if "resources" in rule and not any(fnmatch.fnmatchcase(resource, p) for p in rule["resources"]):
                continue
            if not all(_condition(c, args or {}) for c in rule.get("when", [])):
                continue
            out.append(rule)
        return out


def _condition(cond: dict, args: dict) -> bool:
    """One test on one argument. A number that cannot be read counts as meeting a threshold: unknown is not small."""
    value = args.get(cond["arg"])
    if "above" in cond or "at_least" in cond:
        try:
            number = float(value)
        except (TypeError, ValueError):
            return value is not None
        if math.isnan(number):
            return True
        return number > cond["above"] if "above" in cond else number >= cond["at_least"]
    if value is None:
        return False
    text = str(value).lower()
    if "equals" in cond:
        return text == str(cond["equals"]).lower()
    if "contains" in cond:
        return str(cond["contains"]).lower() in text
    return re.search(cond["matches"], str(value)) is not None


def _validate_rules(rules: object, where: str) -> list[dict]:
    if rules is None:
        return []
    if not isinstance(rules, list):
        raise PolicyError(f"{where}: rules must be a list")
    seen = set()
    for rule in rules:
        if not isinstance(rule, dict) or not isinstance(rule.get("id"), str):
            raise PolicyError(f"{where}: every rule needs a string id")
        if unknown := set(rule) - RULE_KEYS:
            raise PolicyError(f"{where}: rule {rule['id']}: unknown keys {sorted(unknown)}")
        if rule.get("effect") not in EFFECTS:
            raise PolicyError(f"{where}: rule {rule['id']}: effect must be one of {sorted(EFFECTS)}")
        for key in ("agents", "except_agents", "tools", "actions", "resources"):
            if key in rule and not isinstance(rule[key], list):
                raise PolicyError(f"{where}: rule {rule['id']}: {key} must be a list")
        conditions = rule.get("when", [])
        if not isinstance(conditions, list):
            raise PolicyError(f"{where}: rule {rule['id']}: when must be a list")
        for cond in conditions:
            tests = [t for t in WHEN_TESTS if isinstance(cond, dict) and t in cond]
            if len(tests) != 1 or not isinstance(cond.get("arg"), str) or set(cond) != {"arg", tests[0]}:
                raise PolicyError(f"{where}: rule {rule['id']}: each condition needs arg and one of {WHEN_TESTS}")
            if tests[0] in ("above", "at_least") and not isinstance(cond[tests[0]], int | float):
                raise PolicyError(f"{where}: rule {rule['id']}: {tests[0]} needs a number")
            if tests[0] == "matches":
                re.compile(cond["matches"])
        if rule["id"] in seen:
            raise PolicyError(f"{where}: duplicate rule id {rule['id']}")
        seen.add(rule["id"])
    return rules


def _validate(data: object) -> dict:
    if not isinstance(data, dict):
        raise PolicyError("policy must be a mapping")
    if unknown := set(data) - TOP_KEYS:
        raise PolicyError(f"unknown top-level keys: {sorted(unknown)}")
    if data.get("version") != 2:
        raise PolicyError("policy version must be 2")
    settings, agents = data.get("settings"), data.get("agents")
    if not isinstance(settings, dict) or not isinstance(agents, dict) or not agents:
        raise PolicyError("settings and a non-empty agents mapping are required")
    if settings.get("unknown_resource_classification") not in CLASS_ORDER:
        raise PolicyError("settings.unknown_resource_classification must be a classification")
    for cls, mode in (settings.get("fail_mode", {}).get("read", {}) or {}).items():
        if cls not in CLASS_ORDER or mode not in FAIL_MODES:
            raise PolicyError(f"fail_mode.read: bad entry {cls}: {mode}")
    iam = settings.get("iam", {})
    for pattern in iam.get("privileged_patterns", []) + iam.get("scoped_patterns", []):
        re.compile(pattern)
    for resource, fields in (settings.get("release", {}).get("field_classification", {}) or {}).items():
        if any(c not in CLASS_ORDER for c in fields.values()):
            raise PolicyError(f"release.field_classification.{resource}: bad classification")
    for name, agent in agents.items():
        ceiling = agent.get("read_ceiling", {})
        if ceiling.get("default") not in CLASS_ORDER or ceiling.get("owned") not in CLASS_ORDER:
            raise PolicyError(f"agent {name}: read_ceiling needs default and owned classifications")
        tools = agent.get("tools", {})
        if not isinstance(tools.get("core", []), list) or not isinstance(tools.get("conditional", []), list):
            raise PolicyError(f"agent {name}: tools.core and tools.conditional must be lists")
    _validate_rules(data.get("rules"), "policy")
    return data


def _validate_catalogue(agents: object, resources: object, tools: object) -> None:
    if not isinstance(agents, dict) or not agents:
        raise PolicyError("agents.yaml must be a non-empty mapping")
    tokens = [a.get("dev_token") for a in agents.values() if isinstance(a, dict)]
    if len(tokens) != len(agents) or not all(isinstance(t, str) and t for t in tokens):
        raise PolicyError("agents.yaml: every agent needs a dev_token string")
    if len(set(tokens)) != len(tokens):
        raise PolicyError("agents.yaml: two agents share a token")
    if not isinstance(resources, dict) or not isinstance(resources.get("resources"), dict):
        raise PolicyError("resources.yaml needs a resources mapping")
    for name, entry in resources["resources"].items():
        if not isinstance(entry, dict) or entry.get("classification") not in CLASS_ORDER:
            raise PolicyError(f"resources.yaml: {name} has no valid classification")
    if not isinstance(tools, dict) or not tools:
        raise PolicyError("tools.yaml must be a non-empty mapping")
    for name, entry in tools.items():
        if not isinstance(entry, dict) or entry.get("action") not in ("read", "write", "egress"):
            raise PolicyError(f"tools.yaml: {name} needs action read, write or egress")
        if not isinstance(entry.get("resource"), str):
            raise PolicyError(f"tools.yaml: {name} needs a resource template")


def _overlay_path(policy_path: Path) -> Path:
    return Path(os.environ.get("NEXUS_POLICY_OVERLAY") or policy_path.with_name("overlay.yaml"))


def load_snapshot(path: str | Path = POLICY_FILE) -> Snapshot:
    path = Path(path)
    digest = hashlib.sha256()
    raw = path.read_bytes()
    digest.update(raw)
    data = _validate(yaml.safe_load(raw))
    overlay = _overlay_path(path)
    if overlay.exists():
        extra_raw = overlay.read_bytes()
        digest.update(extra_raw)
        extra = yaml.safe_load(extra_raw) or {}
        if not isinstance(extra, dict) or set(extra) - OVERLAY_KEYS:
            raise PolicyError("overlay may only contain version, rules and agents")
        # Rules and agents are replaced by exact id. Rules only restrict. An agent entry onboards or re-scopes an
        # agent's grants; hard rules still apply to it, and it needs a token in the catalogue to be recognised.
        merged = {r["id"]: r for r in _validate_rules(data.get("rules"), "policy")}
        merged.update({r["id"]: r for r in _validate_rules(extra.get("rules"), "overlay")})
        agents = {**data["agents"], **(extra.get("agents") or {})}
        data = _validate({**data, "agents": agents, "rules": list(merged.values())})
    catalogue = {}
    for name in CATALOGUE:
        blob = (catalog_dir() / f"{name}.yaml").read_bytes()
        digest.update(blob)
        catalogue[name] = yaml.safe_load(blob)
    _validate_catalogue(*(catalogue[n] for n in CATALOGUE))
    return Snapshot(digest.hexdigest()[:12], data, catalogue["agents"], catalogue["resources"], catalogue["tools"])


def _signature(policy_path: Path) -> tuple:
    files = [policy_path, _overlay_path(policy_path), *(catalog_dir() / f"{n}.yaml" for n in CATALOGUE)]
    out = []
    for f in files:
        try:
            st = f.stat()
            out.append((str(f), st.st_mtime_ns, st.st_size))
        except OSError:
            out.append((str(f), None, None))
    return tuple(out)


class PolicyStore:
    """Returns the current snapshot, re-reading when any file changes. A reload that fails validation keeps the
    previous snapshot active and remembers the error so the audit log can record it."""

    def __init__(self, path: str | Path = POLICY_FILE):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._seen = _signature(self.path)
        self._snapshot = load_snapshot(self.path)  # a bad policy at start-up is fatal: there is no last good one
        self.last_error: str | None = None
        self.reloads: list[dict] = []  # drained by the audit writer

    def current(self) -> Snapshot:
        signature = _signature(self.path)
        if signature != self._seen:
            with self._lock:
                if signature != self._seen:
                    self._seen = signature
                    now = datetime.now(UTC).isoformat(timespec="seconds")
                    try:
                        new = load_snapshot(self.path)
                    except (PolicyError, OSError, yaml.YAMLError, re.error, AttributeError, TypeError, KeyError) as e:
                        self.last_error = f"{type(e).__name__}: {e}"
                        self.reloads.append(
                            {"ok": False, "error": self.last_error, "kept": self._snapshot.version, "at": now}
                        )
                    else:
                        if new.version != self._snapshot.version:
                            self.reloads.append(
                                {"ok": True, "from": self._snapshot.version, "to": new.version, "at": now}
                            )
                        self._snapshot, self.last_error = new, None
        return self._snapshot
