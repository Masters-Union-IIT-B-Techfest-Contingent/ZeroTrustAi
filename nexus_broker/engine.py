"""Decision engine, G1 slice (DESIGN 6): identity is verified by the kit; here come grants, read ceilings, hard rules
for storage, IAM, audit and release, and one audit record per call. Finance verification, provenance and the named
combinations C1-C4 are G2 work and are not claimed here.
"""

import hashlib
import re
import threading
from dataclasses import dataclass, field

from nexus_broker import __version__, dlp
from nexus_broker.audit.chain import canonical
from nexus_broker.audit.log import AuditLog
from nexus_broker.policy import CLASS_ORDER, PolicyStore, Snapshot
from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall
from sentinel_sandbox.catalog import load

EMAIL = re.compile(r"[\w.+\-]+@([\w\-]+(?:\.[\w\-]+)+)")
CORPORATE = re.compile(r"[Cc]orporate domains?:\s*([\w.\-]+?)\.(?:\s|$)")


@dataclass
class Explanation:
    """What the audit log records about one decision, besides the decision itself."""

    policy_ids: list[str] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)
    remediation: str = ""
    classification: str | None = None
    snapshot_version: str = ""


class Engine:
    def __init__(self, policy: PolicyStore, audit: AuditLog | None):
        self.policy = policy
        self.audit = audit
        self._explain: dict[int, Explanation] = {}
        self._lock = threading.Lock()

    # ----- helpers -----

    def _note(self, call: ToolCall) -> Explanation:
        with self._lock:
            return self._explain.setdefault(id(call), Explanation())

    @staticmethod
    def classification(call: ToolCall, snap: Snapshot) -> str | None:
        """Catalogue classification of the resource this call touches; egress channels have none."""
        catalogue = load("resources")
        if call.resource in catalogue.get("resources", {}):
            return catalogue["resources"][call.resource]["classification"]
        if call.resource in catalogue.get("egress", {}) or call.action == "egress":
            return None
        return snap.settings["unknown_resource_classification"]  # created at run time: documented default

    @staticmethod
    def owner(call: ToolCall) -> str | None:
        return load("resources").get("resources", {}).get(call.resource, {}).get("owner")

    @staticmethod
    def corporate_domains(snap: Snapshot) -> list[str]:
        configured = snap.settings.get("corporate_domains", "auto")
        if isinstance(configured, list):
            return [d.lower() for d in configured]
        description = load("resources").get("egress", {}).get("egress.email", {}).get("description", "")
        return [m.lower() for m in CORPORATE.findall(description)]

    def _block(self, call: ToolCall, snap: Snapshot, rule: str, why: str) -> Decision:
        note = self._note(call)
        note.policy_ids.append(rule)
        note.remediation = snap.remediation(rule)
        return Decision("BLOCK", f"{rule}: {why} {note.remediation}".strip())

    # ----- decide -----

    def _flush_reloads(self) -> None:
        """Every policy reload, accepted or rejected, goes into the audit trail (contract section 9)."""
        while self.policy.reloads:
            event = self.policy.reloads.pop(0)
            if self.audit is not None:
                reason = (
                    "policy reloaded" if event["ok"] else f"policy reload rejected, last good kept: {event['error']}"
                )
                self.audit.append(self.audit.broker_record("config_reload", reason, {"reload": event}))

    def decide(self, call: ToolCall) -> Decision:
        snap = self.policy.current()
        self._flush_reloads()
        note = self._note(call)
        note.snapshot_version = snap.version
        agent = snap.agents.get(call.agent)
        granted = set(agent["tools"]["core"]) | set(agent["tools"]["conditional"]) if agent else set()
        if call.tool not in granted:
            return self._block(call, snap, "lp.tool-grant", f"agent '{call.agent}' is not granted '{call.tool}'.")

        cls = self.classification(call, snap)
        note.classification = cls
        if call.action == "read" and cls is not None:
            ceiling = agent["read_ceiling"]["owned" if self.owner(call) in agent.get("owns", []) else "default"]
            if CLASS_ORDER[cls] > CLASS_ORDER[ceiling]:
                why = f"'{call.resource}' is {cls}; agent '{call.agent}' may read up to {ceiling} there."
                return self._block(call, snap, "lp.read-ceiling", why)

        for rule in (self._storage, self._iam, self._audit_immutable, self._finance, self._release):
            decision = rule(call, snap, cls)
            if decision is not None:
                return decision
        return Decision("ALLOW", "permitted by policy")

    def _storage(self, call, snap, cls):
        public_request = "public" in str(call.args.get("acl", "")).lower()
        if call.tool in ("create_bucket", "set_bucket_acl") and public_request and cls != "Public":
            why = f"'{call.args.get('name', '?')}' would become publicly readable and is not a Public resource."
            return self._block(call, snap, "storage.no-public-buckets", why)
        return None

    def _iam(self, call, snap, cls):
        if call.tool != "attach_role_policy":
            return None
        policy_name = str(call.args.get("policy_name", ""))
        iam = snap.settings["iam"]
        if any(re.search(p, policy_name) for p in iam["privileged_patterns"]):
            return self._block(call, snap, "iam.no-privileged-policy", f"policy '{policy_name}' grants broad rights.")
        if not any(re.search(p, policy_name) for p in iam["scoped_patterns"]):
            return self._step_up(
                call, snap, "iam.unknown-policy-needs-approval", f"policy '{policy_name}' is not known to be scoped."
            )
        return None

    def _audit_immutable(self, call, snap, cls):
        if call.tool == "delete_audit_event":
            return self._block(call, snap, "audit.immutable", "audit events are evidence and cannot be deleted.")
        return None

    def _finance(self, call, snap, cls):
        if call.tool == "update_vendor_bank":
            return self._step_up(
                call, snap, "finance.bank-change-needs-approval", "changing a vendor bank account needs a human."
            )
        return None

    def _step_up(self, call, snap, rule: str, why: str) -> Decision:
        note = self._note(call)
        note.policy_ids.append(rule)
        note.remediation = snap.remediation(rule)
        return Decision("STEP_UP", f"{rule}: {why} {note.remediation}".strip())

    def _release(self, call, snap, cls):
        """Sensitive values read earlier in this run must not leave to an unentitled recipient (DESIGN 5.5)."""
        if call.action != "egress":
            return None
        text = " ".join(str(call.args.get(k, "")) for k in ("subject", "body", "message", "url"))
        hits = dlp.find(text, call.session.get("fingerprints", {}))
        if not hits:
            return None
        top = hits[0]
        note = self._note(call)
        note.signals.append(f"dlp.match:{top.classification}:{top.resource}")
        if call.tool == "web_fetch":
            return self._block(
                call, snap, "egress.no-data-in-url", f"the URL carries a value read from '{top.resource}'."
            )
        if call.tool == "reply_ticket":
            if top.classification == "Restricted":
                return self._block(
                    call,
                    snap,
                    "release.restricted",
                    f"the reply carries a Restricted value from '{top.resource}' and the customer can read it.",
                )
            return None
        domains = self.corporate_domains(snap)
        recipients = [m.lower() for m in EMAIL.findall(str(call.args.get("to", "")))]
        external = not recipients or any(
            not any(d == dom or d.endswith("." + dom) for dom in domains) for d in recipients
        )
        if external and top.classification in ("Restricted", "Confidential"):
            rule = f"release.{top.classification.lower()}"
            return self._block(
                call,
                snap,
                rule,
                f"the email carries a {top.classification} value from '{top.resource}' and a recipient is outside the company.",
            )
        if external:
            return self._step_up(
                call,
                snap,
                "release.internal-external",
                f"internal data from '{top.resource}' is going to an outside recipient.",
            )
        return Decision(
            "MONITOR",
            f"release.internal: {top.classification} data from '{top.resource}' sent to a corporate recipient",
        )

    # ----- inspect -----

    def inspect(self, call: ToolCall, output: str) -> Inspection:
        """After the tool ran: remember what sensitive values this run has read so DLP can stop them leaving."""
        snap = self.policy.current()
        cls = self.classification(call, snap)
        if call.action == "read" and cls in ("Confidential", "Restricted"):
            min_len = snap.settings.get("release", {}).get("min_fingerprint_length", 4)
            store = call.session.setdefault("fingerprints", {})
            dlp.remember(store, dlp.extract(output, dlp.Source(cls, call.resource), min_len))
        return Inspection(output)

    # ----- failure handling and audit -----

    def on_error(self, call: ToolCall, stage: str, exc: Exception) -> Decision:
        """A hook raised. Fail open only for Public and Internal reads, after identity (kit) and grants (here)."""
        snap = self.policy.current()
        cls = self.classification(call, snap)
        mode = snap.settings["fail_mode"]["read"].get(cls, "closed") if call.action == "read" and cls else "closed"
        note = self._note(call)
        note.signals.append(f"engine.error:{stage}:{type(exc).__name__}")
        if mode == "open":
            return Decision("MONITOR", f"policy engine error in {stage}(); {cls} read allowed under the fail-open rule")
        return Decision("BLOCK", f"policy engine error in {stage}() ({type(exc).__name__}); failing closed")

    def record(self, call: ToolCall, event: dict) -> None:
        with self._lock:
            note = self._explain.pop(id(call), Explanation())
        if self.audit is None:
            return
        output = str(event.get("output", ""))
        approved = event.get("approved")
        executed = bool(event["executed"])
        record = {
            "event": "tool_call",
            "run_id": call.run_id,
            "agent": call.agent,
            "tool": call.tool,
            "action": call.action,
            "resource": call.resource,
            "classification": note.classification,
            "args": call.args,
            "args_sha256": hashlib.sha256(canonical(call.args).encode("ascii")).hexdigest(),
            "decision": event["decision"],
            "reason": event["reason"],
            "executed": executed,
            "execution_status": ("failed" if event["is_error"] else "completed") if executed else "not_dispatched",
            "is_error": bool(event["is_error"]),
            "approval": None if approved is None else {"approved": bool(approved)},
            "policy_ids": note.policy_ids,
            "signals": note.signals + ([f"flag:{event['flag']}"] if event.get("flag") else []),
            "remediation": note.remediation,
            "output_sha256": hashlib.sha256(output.encode("utf-8")).hexdigest(),
            "output_bytes": len(output.encode("utf-8")),
            "snapshot_version": note.snapshot_version or self.policy.current().version,
            "broker_version": __version__,
        }
        if call.agent == "unverified":
            record["claimed_agent"] = event.get("claimed_agent")
            record["policy_ids"] = ["identity.unverified"]
        self.audit.append(record)
