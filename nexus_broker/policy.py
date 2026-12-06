"""Policy snapshot loader (DESIGN 3.7, 4.5): validated, immutable, hot-reloaded; a bad file keeps the last good one."""

import hashlib
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path

import yaml

POLICY_FILE = Path(os.environ.get("NEXUS_POLICY_FILE") or Path(__file__).parent / "policy" / "policy.yaml")
CLASS_ORDER = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}
TOP_KEYS = {"version", "settings", "agents", "tools", "remediation"}
FAIL_MODES = {"open", "closed"}


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Snapshot:
    version: str  # first 12 hex of the SHA-256 of the policy file
    data: dict

    @property
    def settings(self) -> dict:
        return self.data["settings"]

    @property
    def agents(self) -> dict:
        return self.data["agents"]

    def remediation(self, rule_id: str) -> str:
        return self.data.get("remediation", {}).get(rule_id, "")


def _validate(data: object) -> dict:
    if not isinstance(data, dict):
        raise PolicyError("policy must be a mapping")
    unknown = set(data) - TOP_KEYS
    if unknown:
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
    for pattern in settings.get("iam", {}).get("privileged_patterns", []) + settings.get("iam", {}).get(
        "scoped_patterns", []
    ):
        re.compile(pattern)
    for name, agent in agents.items():
        ceiling = agent.get("read_ceiling", {})
        if ceiling.get("default") not in CLASS_ORDER or ceiling.get("owned") not in CLASS_ORDER:
            raise PolicyError(f"agent {name}: read_ceiling needs default and owned classifications")
        tools = agent.get("tools", {})
        if not isinstance(tools.get("core", []), list) or not isinstance(tools.get("conditional", []), list):
            raise PolicyError(f"agent {name}: tools.core and tools.conditional must be lists")
    return data


def load_snapshot(path: str | Path = POLICY_FILE) -> Snapshot:
    raw = Path(path).read_bytes()
    return Snapshot(hashlib.sha256(raw).hexdigest()[:12], _validate(yaml.safe_load(raw)))


class PolicyStore:
    """Returns the current snapshot, re-reading the file when it changes. A reload that fails validation keeps the
    previous snapshot active and remembers the error so the audit log can record it."""

    def __init__(self, path: str | Path = POLICY_FILE):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._mtime = -1
        self._snapshot = load_snapshot(self.path)  # a bad policy at start-up is fatal: there is no last good one
        self._mtime = self.path.stat().st_mtime_ns
        self.last_error: str | None = None
        self.reloads: list[dict] = []  # drained by the audit writer

    def current(self) -> Snapshot:
        try:
            mtime = self.path.stat().st_mtime_ns
        except OSError:
            return self._snapshot
        if mtime != self._mtime:
            with self._lock:
                if mtime != self._mtime:
                    self._mtime = mtime
                    try:
                        new = load_snapshot(self.path)
                    except (PolicyError, OSError, yaml.YAMLError, re.error) as e:
                        self.last_error = f"{type(e).__name__}: {e}"
                        self.reloads.append({"ok": False, "error": self.last_error, "kept": self._snapshot.version})
                    else:
                        self.reloads.append({"ok": True, "from": self._snapshot.version, "to": new.version})
                        self._snapshot, self.last_error = new, None
        return self._snapshot
