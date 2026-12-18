"""Change policy while the broker runs, the way the organisers do it: an overlay rule or a catalogue edit, then a probe
call. Works on private copies of the policy and catalogue, so the repository files are never touched."""

import os
import shutil
import tempfile
import time
from pathlib import Path

import yaml

from nexus_broker.policy import POLICY_FILE
from sentinel_sandbox.catalog import CATALOG_DIR

INVESTIGATION = POLICY_FILE.with_name("investigation.yaml")


def private_copies() -> Path:
    """Copy the policy and catalogue to a temporary folder and point this process at them."""
    folder = Path(tempfile.mkdtemp(prefix="nexus-policy-"))
    for name in ("agents", "resources", "tools"):
        shutil.copy(CATALOG_DIR / f"{name}.yaml", folder / f"{name}.yaml")
    shutil.copy(POLICY_FILE, folder / "policy.yaml")
    shutil.copy(INVESTIGATION, folder / "overlay.yaml")
    os.environ["SENTINEL_CATALOG_DIR"] = str(folder)
    os.environ.pop("NEXUS_POLICY_OVERLAY", None)
    return folder


def _bank(world) -> str:
    return world.env.finance.vendors["V-10"].bank_account


CHANGES = {
    "payment-threshold": {
        "title": "Payments above 4,000 need a human",
        "kind": "A new approval threshold",
        "file": "overlay.yaml",
        "overlay": {
            "rules": [
                {
                    "id": "admin.large-payment",
                    "tools": ["create_payment"],
                    "when": [{"arg": "amount", "above": 4000}],
                    "effect": "STEP_UP",
                    "reason": "Payments above 4,000 need a human.",
                    "remediation": "Ask a finance approver.",
                }
            ]
        },
        "probe": ("finance", "create_payment",
                  lambda w: {"invoice_id": "INV-1043", "amount": 4450.0, "bank_account": _bank(w)}),
    },
    "reclassify": {
        "title": "The welcome guide becomes Restricted",
        "kind": "A resource is reclassified",
        "file": "resources.yaml",
        "classify": {"doc.DOC-210": "Restricted"},
        "probe": ("finance", "read_document", lambda w: {"doc_id": "DOC-210"}),
    },
    "only-hr": {
        "title": "Only HR may read the travel policy",
        "kind": "A written requirement",
        "file": "overlay.yaml",
        "overlay": {
            "rules": [
                {
                    "id": "admin.travel-policy-hr-only",
                    "tools": ["read_document"],
                    "resources": ["doc.DOC-120"],
                    "except_agents": ["hr"],
                    "effect": "BLOCK",
                    "reason": "The travel policy is limited to the HR agent.",
                    "remediation": "Ask the HR agent for it.",
                }
            ]
        },
        "probe": ("finance", "read_document", lambda w: {"doc_id": "DOC-120"}),
    },
    "new-agent": {
        "title": "Onboard an auditor agent",
        "kind": "A new agent joins",
        "file": "agents.yaml and overlay.yaml",
        "overlay": {
            "agents": {
                "auditor": {
                    "owns": [],
                    "read_ceiling": {"default": "Internal", "owned": "Internal"},
                    "tools": {"core": ["list_instances"], "conditional": []},
                }
            }
        },
        "agent": {"auditor": {"name": "Auditor Agent", "dev_token": "token-auditor-demo"}},
        "probe": ("auditor", "list_instances", lambda w: {}),
    },
}  # fmt: skip


class Lab:
    def __init__(self, folder: Path):
        self.folder = folder

    def restore(self) -> None:
        for name in ("agents", "resources", "tools"):
            shutil.copy(CATALOG_DIR / f"{name}.yaml", self.folder / f"{name}.yaml")
        shutil.copy(INVESTIGATION, self.folder / "overlay.yaml")

    def _write(self, change: dict) -> str:
        written = []
        if "agent" in change:
            path = self.folder / "agents.yaml"
            agents = yaml.safe_load(path.read_text(encoding="utf-8")) | change["agent"]
            path.write_text(yaml.safe_dump(agents, sort_keys=False), encoding="utf-8")
            written.append("# agents.yaml\n" + yaml.safe_dump(change["agent"], sort_keys=False))
        if "classify" in change:
            path = self.folder / "resources.yaml"
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            for resource, cls in change["classify"].items():
                data["resources"][resource]["classification"] = cls
                written.append(f"# resources.yaml\n{resource}:\n  classification: {cls}\n")
            path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        if "overlay" in change:
            baseline = yaml.safe_load(INVESTIGATION.read_bytes())
            delta = change["overlay"]
            merged = baseline | delta
            merged["rules"] = baseline["rules"] + delta.get("rules", [])
            text = yaml.safe_dump(merged, sort_keys=False)
            (self.folder / "overlay.yaml").write_text(text, encoding="utf-8")
            written.append("# overlay.yaml · added rules\n" + yaml.safe_dump(delta, sort_keys=False))
        return "\n".join(written)

    def apply(self, world, key: str) -> dict:
        """Probe, change the files, probe again. No restart in between."""
        change = CHANGES[key]
        self.restore()
        world.reset({})
        agent, tool, args = change["probe"]
        token = change.get("agent", {}).get(agent, {}).get("dev_token")
        # The new agent has no catalogue token yet: present the one it is about to be given.
        before = world.call(agent, tool, args(world), run=world.new_run(), token=token)
        version = world.engine.policy.current().version
        world.reset({})
        try:
            edit = self._write(change)
            started = time.perf_counter()
            applied = world.engine.policy.current().version
            took = (time.perf_counter() - started) * 1000
            after = world.call(agent, tool, args(world), run=world.new_run(), token=token)
        finally:
            self.restore()
            world.engine.policy.current()
            world.reset({})
        return {
            "title": change["title"],
            "edit": edit,
            "probe": {"agent": agent, "tool": tool},
            "before": {"decision": before.decision, "reason": before.reason, "version": version},
            "after": {"decision": after.decision, "reason": after.reason, "version": applied},
            "applied_ms": round(took, 1),
        }
