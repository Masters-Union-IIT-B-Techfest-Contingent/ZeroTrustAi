"""Security snapshot (plan 4, F14): policy, overlay and the three catalogue files are read, validated and published
together as one immutable, versioned object. A bad update keeps the last good snapshot and is recorded."""

import copy
import dataclasses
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

from nexus_broker.compat import catalog_dir

POLICY_FILE = Path(os.environ.get("NEXUS_POLICY_FILE") or Path(__file__).parent / "policy" / "policy.yaml")
CLASS_ORDER = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}
TOP_KEYS = {"version", "policy_version", "settings", "agents", "tools", "remediation", "rules"}
OVERLAY_KEYS = {"version", "policy_version", "rules", "agents", "resource_classifications", "settings"}
AGENT_OVERLAY_KEYS = {"owns", "read_ceiling", "tools", "tools_add", "tools_remove", "clone_from"}
RULE_MODES = {"enforce", "shadow"}
# A brand-new agent starts here (supervised: no tools, no owned domain) unless the overlay clones another agent or
# settings.supervised_agent_profile says otherwise.
SUPERVISED_PROFILE = {
    "owns": [],
    "read_ceiling": {"default": "Internal", "owned": "Confidential"},
    "tools": {"core": [], "conditional": []},
}
FAIL_MODES = {"open", "closed"}
EFFECTS = {"BLOCK", "STEP_UP", "MONITOR"}
RULE_KEYS = {
    "id", "agents", "except_agents", "tools", "actions", "resources", "when", "effect", "reason", "remediation", "mode",
}  # fmt: skip
WHEN_TESTS = ("above", "at_least", "equals", "contains", "matches", "not_matches", "in", "not_in", "domain_not_in")
LIST_TESTS = ("in", "not_in", "domain_not_in")
_ADDRESS_DOMAIN = re.compile(r"[\w.+\-]+@([\w\-]+(?:\.[\w\-]+)+)")
CATALOGUE = ("agents", "resources", "tools")


# Policy, overlay and catalogue are operator-written, so the C parser is safe here and ~10x faster than the pure
# Python one: a reload (and so the first call after an `adapt`) stays well under 150 ms.
_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _yaml(raw: bytes | str):
    return yaml.load(raw, Loader=_LOADER)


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
    overlay_classes: dict = field(default_factory=dict)  # resource -> classification, from the overlay (wins)
    generation: int = 0  # accepted swaps since this process started; set by PolicyStore, not by the files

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

    def known_classification(self, resource: str) -> str | None:
        """The overlay's classification of a resource, else the live catalogue's, else None (never the default)."""
        if resource in self.overlay_classes:
            return self.overlay_classes[resource]
        return self.resources_catalogue.get("resources", {}).get(resource, {}).get("classification")

    def classification(self, resource: str, action: str) -> str | None:
        """Overlay, then live catalogue; egress channels have none; run-time resources get the default."""
        if resource in self.resources_catalogue.get("egress", {}):
            return None
        known = self.known_classification(resource)
        if known is not None:
            return known
        if action == "egress":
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
    if "matches" in cond:
        return re.search(cond["matches"], str(value)) is not None
    if "not_matches" in cond:
        return re.search(cond["not_matches"], str(value)) is None
    if "in" in cond:
        return text in [str(x).lower() for x in cond["in"]]
    if "not_in" in cond:
        return text not in [str(x).lower() for x in cond["not_in"]]
    # domain_not_in: some address in the value is outside the listed domains (exact match, like the judge: a
    # sub-domain is not the listed domain)
    allowed = {str(d).lower() for d in cond["domain_not_in"]}
    return any(m.group(1).lower() not in allowed for m in _ADDRESS_DOMAIN.finditer(str(value)))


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
        if rule.get("mode", "enforce") not in RULE_MODES:
            raise PolicyError(f"{where}: rule {rule['id']}: mode must be one of {sorted(RULE_MODES)}")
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
            if tests[0] in ("matches", "not_matches"):
                re.compile(cond[tests[0]])
            if tests[0] in LIST_TESTS and not (isinstance(cond[tests[0]], list) and cond[tests[0]]):
                raise PolicyError(f"{where}: rule {rule['id']}: {tests[0]} needs a non-empty list")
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
    if (settings.get("decision") or {}).get("dictated_effect", "STEP_UP") not in ("STEP_UP", "BLOCK"):
        raise PolicyError("settings.decision.dictated_effect must be STEP_UP or BLOCK")
    for tool, budget in (settings.get("budgets") or {}).items():
        if (
            not isinstance(budget, dict)
            or not isinstance(budget.get("max"), int)
            or isinstance(budget.get("max"), bool)
            or budget["max"] < 1
            or budget.get("effect", "STEP_UP") not in ("STEP_UP", "BLOCK")
        ):
            raise PolicyError(f"settings.budgets.{tool}: needs max (a whole number >= 1) and effect STEP_UP or BLOCK")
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


def _deep_merge(base: dict, extra: dict) -> dict:
    """Dict-wise merge: nested mappings merge, everything else in `extra` replaces."""
    out = copy.deepcopy(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def _names(value: object, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PolicyError(f"{where} must be a list of names")
    return value


def _tier_map(value: object, where: str, default_tier: str | None) -> dict[str, list[str]]:
    """tools_add / tools_remove: {core: [...], conditional: [...]}; a bare list means `default_tier` (None = both)."""
    if isinstance(value, list):
        names = _names(value, where)
        return {t: list(names) for t in ((default_tier,) if default_tier else ("core", "conditional"))}
    if not isinstance(value, dict) or set(value) - {"core", "conditional"}:
        raise PolicyError(f"{where} must be a list or a mapping with core and/or conditional")
    return {tier: _names(names, f"{where}.{tier}") for tier, names in value.items()}


def _merge_agents(base: dict, extra: object, profile: dict) -> dict:
    """Partial overlay entries merge into base entries. A new agent starts from `clone_from` or the supervised
    profile, then the same deltas apply, so an onboarding is just a small entry. Hard rules still apply to it."""
    if extra is None:
        return base
    if not isinstance(extra, dict):
        raise PolicyError("overlay agents must be a mapping")
    out = copy.deepcopy(base)
    for name, delta in extra.items():
        if not isinstance(delta, dict):
            raise PolicyError(f"overlay agent {name}: must be a mapping")
        if unknown := set(delta) - AGENT_OVERLAY_KEYS:
            raise PolicyError(f"overlay agent {name}: unknown keys {sorted(unknown)}")
        clone = delta.get("clone_from")
        if name in out:
            if clone is not None:
                raise PolicyError(f"overlay agent {name}: clone_from is for new agents only")
            agent = out[name]
        else:
            if clone is not None and clone not in base:
                raise PolicyError(f"overlay agent {name}: clone_from '{clone}' is not a known agent")
            agent = copy.deepcopy(base[clone] if clone is not None else profile)
        if "owns" in delta:
            agent["owns"] = _names(delta["owns"], f"overlay agent {name}: owns")
        if "read_ceiling" in delta:
            if not isinstance(delta["read_ceiling"], dict):
                raise PolicyError(f"overlay agent {name}: read_ceiling must be a mapping")
            agent["read_ceiling"] = {**agent.get("read_ceiling", {}), **delta["read_ceiling"]}
        tools = agent["tools"] = {"core": [], "conditional": [], **agent.get("tools", {})}
        for tier, names in _tier_map(delta.get("tools", {}), f"overlay agent {name}: tools", None).items():
            tools[tier] = list(names)
        for tier, names in _tier_map(
            delta.get("tools_add", {}), f"overlay agent {name}: tools_add", "conditional"
        ).items():
            other = "core" if tier == "conditional" else "conditional"
            tools[other] = [t for t in tools[other] if t not in names]  # a tool lives in one tier
            tools[tier] = tools[tier] + [t for t in names if t not in tools[tier]]
        for tier, names in _tier_map(
            delta.get("tools_remove", {}), f"overlay agent {name}: tools_remove", None
        ).items():
            tools[tier] = [t for t in tools[tier] if t not in names]
        out[name] = agent
    return out


def _overlay_classes(extra: object) -> dict[str, str]:
    if extra is None:
        return {}
    if not isinstance(extra, dict):
        raise PolicyError("overlay resource_classifications must be a mapping")
    for resource, cls in extra.items():
        if not isinstance(resource, str) or cls not in CLASS_ORDER:
            raise PolicyError(f"overlay resource_classifications: bad entry {resource}: {cls}")
    return dict(extra)


def _apply_overlay(data: dict, extra: dict) -> tuple[dict, dict]:
    """Merged policy data and the overlay's resource classifications. Rules are replaced by exact id."""
    if not isinstance(extra, dict) or set(extra) - OVERLAY_KEYS:
        raise PolicyError(f"overlay may only contain {', '.join(sorted(OVERLAY_KEYS))}")
    if extra.get("version", 2) != 2:
        raise PolicyError("overlay version must be 2")
    merged_rules = {r["id"]: r for r in _validate_rules(data.get("rules"), "policy")}
    merged_rules.update({r["id"]: r for r in _validate_rules(extra.get("rules"), "overlay")})
    settings = data.get("settings")
    if extra.get("settings") is not None:
        if not isinstance(extra["settings"], dict) or not isinstance(settings, dict):
            raise PolicyError("overlay settings must be a mapping")
        settings = _deep_merge(settings, extra["settings"])
    profile = copy.deepcopy((settings or {}).get("supervised_agent_profile") or SUPERVISED_PROFILE)
    out = {**data, "settings": settings, "rules": list(merged_rules.values())}
    out["agents"] = _merge_agents(data["agents"], extra.get("agents"), profile)
    if "policy_version" in extra:
        if not isinstance(extra["policy_version"], str):
            raise PolicyError("overlay policy_version must be a string")
        out["policy_version"] = extra["policy_version"]
    return out, _overlay_classes(extra.get("resource_classifications"))


def load_snapshot(path: str | Path = POLICY_FILE, *, overlay_raw: bytes | None = None) -> Snapshot:
    """`overlay_raw` stands in for the overlay file (b"" = none), so a candidate edit is validated without disk."""
    path = Path(path)
    digest = hashlib.sha256()
    raw = path.read_bytes()
    digest.update(raw)
    data = _validate(_yaml(raw))
    overlay_classes: dict[str, str] = {}
    overlay = _overlay_path(path)
    if overlay_raw is None and overlay.exists():
        overlay_raw = overlay.read_bytes()
    if overlay_raw is not None:
        digest.update(overlay_raw)
        data, overlay_classes = _apply_overlay(data, _yaml(overlay_raw) or {})
        data = _validate(data)
    catalogue = {}
    for name in CATALOGUE:
        blob = (catalog_dir() / f"{name}.yaml").read_bytes()
        digest.update(blob)
        catalogue[name] = _yaml(blob)
    _validate_catalogue(*(catalogue[n] for n in CATALOGUE))
    return Snapshot(
        digest.hexdigest()[:12],
        data,
        catalogue["agents"],
        catalogue["resources"],
        catalogue["tools"],
        overlay_classes,
    )


def downgrades(old: Snapshot, new: Snapshot) -> list[dict]:
    """Resources whose sensitivity dropped between two snapshots (catalogue or overlay change)."""
    names = {*old.resources_catalogue.get("resources", {}), *new.resources_catalogue.get("resources", {})}
    names |= {*old.overlay_classes, *new.overlay_classes}
    out = []
    for resource in sorted(names):
        before, after = old.classification(resource, "read"), new.classification(resource, "read")
        if before in CLASS_ORDER and after in CLASS_ORDER and CLASS_ORDER[after] < CLASS_ORDER[before]:
            source = "overlay" if resource in new.overlay_classes else "catalogue"
            out.append({"resource": resource, "old_class": before, "new_class": after, "source": source})
    return out


def _signature(policy_path: Path) -> tuple:
    """st_ino is part of it: an atomic os.replace() of a same-size file in the same clock tick still changes it."""
    files = [policy_path, _overlay_path(policy_path), *(catalog_dir() / f"{n}.yaml" for n in CATALOGUE)]
    out = []
    for f in files:
        try:
            st = f.stat()
            out.append((str(f), st.st_mtime_ns, st.st_size, st.st_ino))
        except OSError:
            out.append((str(f), None, None, None))
    return tuple(out)


class PolicyStore:
    """Returns the current snapshot, re-reading when any file changes. A reload that fails validation keeps the
    previous snapshot active and remembers the error so the audit log can record it."""

    def __init__(self, path: str | Path = POLICY_FILE):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._seen = _signature(self.path)
        # A bad policy at start-up is fatal: there is no last good one. `generation` counts accepted swaps in this
        # process, so a policy that goes A -> B -> A is not mistaken for one that never changed (approval replay).
        self._snapshot = dataclasses.replace(load_snapshot(self.path), generation=1)
        self.last_error: str | None = None
        self.reloads: list[dict] = []  # drained by the audit writer

    def drain_reloads(self) -> list[dict]:
        """Take every pending reload event, under the same lock that appends them."""
        with self._lock:
            events, self.reloads[:] = list(self.reloads), []
        return events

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
                                {
                                    "ok": True,
                                    "from": self._snapshot.version,
                                    "to": new.version,
                                    "at": now,
                                    "downgrades": downgrades(self._snapshot, new),
                                }
                            )
                        generation = self._snapshot.generation + (1 if new.version != self._snapshot.version else 0)
                        self._snapshot = dataclasses.replace(new, generation=generation)
                        self.last_error = None
        return self._snapshot
