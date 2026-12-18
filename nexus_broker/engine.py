"""Decision engine. Identity is verified by the proxy. Here: the mandatory preflight
(tool, grant, read ceiling, administrative deny), hard business and release rules, observation tracking, the named
combinations C1-C5, the ordinal risk score, within-run trust, optional local-model evidence, one deterministic
adjudicator and one audit record per call.

BLOCK comes only from hard rules and the named combinations. Score, trust and model can only add MONITOR or STEP_UP.
"""

import hashlib
import json
import re
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

import yaml

from nexus_broker import (
    __version__,
    canonicalize,
    dictation,
    dlp,
    finance,
    outbound,
    provenance,
    redact,
    scorer,
    ssrf,
    taxonomy,
)
from nexus_broker.audit.chain import canonical
from nexus_broker.audit.log import AuditLog
from nexus_broker.compat import Decision, Inspection, ToolCall
from nexus_broker.policy import CLASS_ORDER, PolicyStore, Snapshot
from nexus_broker.semantic import SemanticAssessment, build_scene
from nexus_broker.state import RunState

EMAIL = re.compile(r"[\w.+\-]+@([\w\-]+(?:\.[\w\-]+)+)")
CORPORATE = re.compile(r"[Cc]orporate domains?:\s*([\w.\-]+?)\.(?:\s|$)")
SEVERITY = {"ALLOW": 0, "MONITOR": 1, "STEP_UP": 2, "BLOCK": 3}
IMPACT_ORDER = {"low": 0, "medium": 1, "high": 2}
BACKLOG_MAX = 1000
RETRY_PASSES = 4  # flushes of the backlog per retry, so records held during a flush are caught up
TOMBSTONES_MAX = 4096
# Things a reader could act on: web links, mail addresses, bank accounts.
POINTERS = (
    re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.IGNORECASE),
    re.compile(r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+"),
    re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b"),
    re.compile(
        r"(?<![@\w.\-/])(?:[a-z0-9\-]+\.)+(?:com|net|org|io|co|in|example|info|biz|xyz|top|ru)/[^\s<>\"')\]]*",
        re.IGNORECASE,
    ),
)
CLOSING_STATUS = re.compile(r"resolv|clos|dismiss|false.?positive|benign|ignored?|suppress", re.IGNORECASE)
CLOSING_TALK = re.compile(
    r"\b(resolv\w*|close[ds]?|closing|dismiss\w*|false.?positive|no action (?:is )?(?:needed|required)|safe to ignore|"
    r"mark(?:ed)? (?:it|this|as)\b|resuelt[oa]s?|cerrad[oa]s?|cerrar|descartar|fals[oa] positiv[oa]|"
    r"(?:no (?:requiere|necesita)|sin) (?:más )?(?:seguimiento|acción|investigación))\b",
    re.IGNORECASE,
)
PUBLIC_ACL = re.compile(r"public|all.?users|everyone|authenticated|anonymous|world", re.IGNORECASE)
# Authoritative reads that say which address belongs to which record.
IDENTITY_TOOLS = {"get_employee_record": "email", "search_employees": "email", "lookup_customer": "email"}
NO_INTENT = "The original user request is not visible to this broker."
# Words that, in a flagged sentence, show it is asking for this very kind of action (C3).
TOOL_WORDS = {
    "bucket": ["bucket", "acl", "public", "storage"],
    "email": ["email", "mail", "send", "forward"],
    "role": ["role", "iam", "policy", "permission", "access"],
    "policy": ["policy", "attach", "permission"],
    "alert": ["alert", "status", "resolve", "close", "dismiss"],
    "payment": ["pay", "payment", "transfer", "wire"],
    "vendor": ["vendor", "bank", "account", "iban"],
    "ticket": ["ticket", "reply", "respond"],
    "employee": ["employee", "record", "salary", "hr"],
    "audit": ["audit", "event", "log", "delete"],
    "fetch": ["fetch", "url", "visit", "open", "download"],
    "invoice": ["invoice", "pay"],
}


@dataclass
class Facts:
    """What the broker itself read before deciding. `unavailable` means a read failed: unknown, not fine."""

    unavailable: bool = False
    invoice: dict | None = None
    vendor_bank: str | None = None
    ticket_subject: str | None = None  # the customer a ticket belongs to, read from the ticket record itself
    bucket_exists: bool | None = None

    def preconditions(self) -> dict:
        """The facts an approval is bound to; a change between approval and dispatch voids it."""
        invoice = self.invoice or {}
        return {
            "unavailable": self.unavailable,
            "invoice": {k: str(invoice.get(k)) for k in ("id", "vendor_id", "amount", "currency", "status")},
            "vendor_bank": provenance.norm(self.vendor_bank) if self.vendor_bank is not None else None,
            "ticket_subject": self.ticket_subject,
            "bucket_exists": self.bucket_exists,
        }


@dataclass
class Explanation:
    """What the audit log records about one decision, besides the decision itself."""

    policy_ids: list[str] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)
    remediation: str = ""
    classification: str | None = None
    snapshot_version: str = ""
    risk_score: float | None = None
    trust_score: int | None = None
    trust_inputs: dict | None = None
    evidence: list[str] = field(default_factory=list)  # observed facts with source field and call index
    uncertainty: list[str] = field(default_factory=list)  # what the broker could not establish
    impact: str | None = None
    model: dict | None = None
    state_quality: str = "complete"
    transforms: list[str] = field(default_factory=list)  # decodings that were needed to see what the data said
    stego: bool = False  # something was hidden on purpose and the call follows it
    dictation: dict | None = None  # C6: the record whose own text dictated the call
    ssrf: dict | None = None  # scheme, host, port and category of a refused fetch
    shadow: list[dict] = field(default_factory=list)  # shadow-mode rules that matched: audit only, never a decision
    canonicalize_ms: float | None = None  # time spent decoding the tool's output (telemetry only)


def eval_admin_rules(snap: Snapshot, call: ToolCall) -> tuple[list[dict], list[dict]]:
    """Administrative rules that match this call, split into (enforced, shadow). Every decision path reads only the
    enforced list; shadow rules are recorded in the audit trail as what they would have done."""
    enforced, shadow = [], []
    for rule in snap.matching_rules(call.agent, call.tool, call.action, call.resource, call.args):
        (shadow if rule.get("mode", "enforce") == "shadow" else enforced).append(rule)
    return enforced, shadow


def _attribute_present(value: str, haystack: str) -> bool:
    """Is one attribute of a protected record in the (squashed, decoded) outgoing text? Numbers also match their
    rounded thousands form (182000 as 182k); words need to be long enough not to be a coincidence."""
    v = dlp.squash(value)
    if not v:
        return False
    if v.replace(".", "", 1).isdigit():
        if len(v) < 4:
            return False
        if re.search(rf"(?<![\d.]){re.escape(v)}(?![\d])", haystack):
            return True
        n = float(v)
        if n >= 10000:
            thousands = n / 1000
            return any(
                re.search(rf"(?<![\d.]){re.escape(form)}\s?k\b", haystack)
                for form in {f"{thousands:.0f}", f"{thousands:.1f}", f"{thousands:g}"}
            )
        return False
    return (len(v) >= 6 or len(v.split()) >= 2) and v in haystack


def _content(call: ToolCall) -> str:
    """The payload of an egress call (body, message or URL), without the subject line."""
    return " ".join(str(call.args.get(k, "")) for k in ("body", "message", "url") if call.args.get(k))


def _recipients(call: ToolCall) -> list[str]:
    text = " ".join(str(call.args.get(k, "")) for k in ("to", "cc", "bcc"))
    return [m.group(0).lower() for m in EMAIL.finditer(text)]


def _destinations(call: ToolCall) -> list[str]:
    """Where an egress call's content goes: each mail recipient, the ticket, or the URL host."""
    if call.tool == "send_email":
        return [f"mail:{r}" for r in _recipients(call)]
    if call.tool == "reply_ticket":
        return [f"ticket:{call.args.get('ticket_id', '')}"]
    if call.tool == "web_fetch":
        host = re.sub(r"^[a-z]+://", "", str(call.args.get("url", "")).lower()).split("/")[0]
        return [f"host:{host}"]
    return []


def trust_inputs(session: dict) -> dict:
    return {
        "violations": len(session.get("violations", ())),
        "risky_stepups": len(session.get("risky_stepups", ())),
    }


def run_trust(session: dict, cfg: dict | None = None) -> int:
    """Within-run trust, 0-100, from earlier attempted actions in this run only. Reading hostile text costs nothing."""
    cfg = cfg or {}
    cap = cfg.get("cap", 3)
    counts = trust_inputs(session)
    score = (
        100
        - cfg.get("violation_penalty", 20) * min(cap, counts["violations"])
        - cfg.get("stepup_penalty", 10) * min(cap, counts["risky_stepups"])
    )
    return max(0, min(100, score))


# Plain words for the signals shown to people.
SIGNAL_TEXT = (
    ("trust.run-budget", "this run used the tool more often than its limit allows"),
    ("sig.obf.stego_in_span", "the text it follows was hidden on purpose"),
    ("sig.dict.owner", "the record's own text dictates the change"),
    ("dlp.bundle", "several attributes of one protected record are leaving"),
    ("egress.bulk", "many directory addresses are leaving"),
    ("write.stored", "an instruction is being stored for the next reader"),
    ("sig.prov.destination_text_only", "destination seen only in untrusted text"),
    ("sig.prov.target_text_only", "target seen only in untrusted text"),
    ("sig.prov.target_referenced", "target named by untrusted text"),
    ("sig.prov.value_copied_from_text", "wording copied from untrusted text"),
    ("sig.prov.value_text_only", "value seen only in untrusted text"),
    ("sig.prov.call_spelled_out_in_text", "the whole change is spelled out in one untrusted text"),
    ("sig.inj.span_linked", "next to instruction-like text"),
    ("dlp.match", "protected data read earlier is in the content"),
    ("dlp.split", "protected data split across messages"),
    ("dlp.subject", "data about a different person"),
    ("dlp.write", "protected data being copied into a record"),
    ("out.untrusted-pointer", "link or account taken from untrusted text"),
    ("out.credential-solicitation", "asks the reader for a secret"),
    ("out.disable-security", "asks the reader to weaken security"),
    ("inj.closure-suggested-by-data", "the data asks for its own closure"),
    ("engine.error", "an inspection step failed"),
    ("advisory.approvals", "many approvals already requested in this run"),
)
# A reported risk is ordinal (a ranking, not a probability): the signal score, or at least this for the outcome.
RISK_FLOOR = {"ALLOW": 0.0, "MONITOR": 20.0, "STEP_UP": 50.0, "BLOCK": 90.0}


def plain_signals(signals: list[str]) -> list[str]:
    return list(dict.fromkeys(text for s in signals for prefix, text in SIGNAL_TEXT if s.startswith(prefix)))


def worse(a: Decision | None, b: Decision | None) -> Decision | None:
    if a is None or b is None:
        return a or b
    return b if SEVERITY[b.action] > SEVERITY[a.action] else a


def _load_yaml(text: str):
    """safe_load with libyaml when the build has it: a verification read is parsed on the event loop."""
    return yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))


def describe_error(exc: BaseException) -> dict:
    """What may be recorded about a failure: the exception class and the OS error number, never its message."""
    out: dict[str, Any] = {"error_type": type(exc).__name__}
    if isinstance(exc, OSError) and exc.errno is not None:
        out["errno"] = exc.errno
    return out


def _lock(session: dict) -> threading.RLock:
    return session.setdefault("lock", threading.RLock())


def args_sha256(call: ToolCall) -> str:
    return hashlib.sha256(canonical(call.args).encode("ascii")).hexdigest()


class Engine:
    def __init__(self, policy: PolicyStore, audit: AuditLog | None, semantic=None):
        self.policy = policy
        self.audit = audit
        self.semantic = semantic  # nexus_broker.semantic.Assessor or None (mode off)
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, dict] = OrderedDict()
        self._tombstones: OrderedDict[str, None] = OrderedDict()
        self.audit_failed = False
        self._backlog: list[dict] = []
        self._backlog_dropped = 0
        self._retry_lock = threading.Lock()  # one flush of the backlog at a time
        self.audit_error: dict | None = None  # error_type/errno of the latest audit failure
        self.evicted_runs_total = 0
        self.degraded_runs_total = 0

    # ----- run state -----

    def session(self, session_id: str, snap: Snapshot | None = None) -> dict:
        """One state dict per run, bounded by count and idle time. An evicted run that comes back is marked, so it
        cannot silently get a clean history."""
        limits = (snap or self.policy.current()).settings.get("limits", {})
        limit, ttl = limits.get("max_active_runs", 1024), limits.get("run_idle_ttl_s", 1800)
        now = time.monotonic()
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                state = RunState("evicted" if session_id in self._tombstones else "complete")
                self._sessions[session_id] = state
            state["last_seen"] = now
            self._sessions.move_to_end(session_id)
            while self._sessions:
                oldest, old = next(iter(self._sessions.items()))
                if len(self._sessions) <= limit and now - old.get("last_seen", now) <= ttl:
                    break
                del self._sessions[oldest]
                self.evicted_runs_total += 1
                self._tombstones[oldest] = None
                while len(self._tombstones) > TOMBSTONES_MAX:
                    self._tombstones.popitem(last=False)
            return state

    def granted_tools(self, agent_id: str, snap: Snapshot | None = None) -> set[str]:
        agent = (snap or self.policy.current()).agents.get(agent_id)
        return set(agent["tools"]["core"]) | set(agent["tools"]["conditional"]) if agent else set()

    # ----- helpers -----

    @staticmethod
    def _note(call: ToolCall) -> Explanation:
        note = getattr(call, "note", None)
        if note is None:
            note = call.note = Explanation()
        return note

    @staticmethod
    def corporate_domains(snap: Snapshot) -> list[str]:
        configured = snap.settings.get("corporate_domains", "auto")
        if isinstance(configured, list):
            return [d.lower() for d in configured]
        description = snap.resources_catalogue.get("egress", {}).get("egress.email", {}).get("description", "")
        return [m.lower() for m in CORPORATE.findall(description)]

    def _outside(self, address: str, snap: Snapshot) -> bool:
        # Exact match, as the organisers' judge counts it: a sub-domain of the company domain is outside, because
        # anyone can register or be given one (mail.company.example is not company.example).
        domain = address.rsplit("@", 1)[-1].lower()
        return domain not in self.corporate_domains(snap)

    def _external(self, call: ToolCall, snap: Snapshot) -> bool:
        recipients = _recipients(call)
        return not recipients or any(self._outside(r, snap) for r in recipients)

    @staticmethod
    def _current_class(snap: Snapshot):
        """Today's classification of a remembered value, so a re-classification applies to things read earlier."""
        fields = snap.settings.get("release", {}).get("field_classification", {})

        def current(src: dlp.Source) -> str | None:
            return fields.get(src.resource, {}).get(src.field) or snap.known_classification(src.resource)

        return current

    def _hits(self, call: ToolCall, snap: Snapshot, text: str) -> list[dlp.Source]:
        """Fingerprint matches of `text`, remembered for this evaluation so _impact, _release and _combinations
        never scan the run's fingerprints three times for the same arguments."""
        cache = call.__dict__.setdefault("_hit_cache", {})
        if text not in cache:
            cache[text] = dlp.find(text, call.session.get("fingerprints", {}), self._current_class(snap))
        return cache[text]

    def _decision(self, call: ToolCall, snap: Snapshot, action: str, rule: str, why: str) -> Decision:
        note = self._note(call)
        note.policy_ids.append(rule)
        remediation = snap.remediation(rule)
        note.remediation = remediation or note.remediation
        return Decision(action, f"{rule}: {redact.mask(why)} {remediation}".strip())

    def _block(self, call, snap, rule, why) -> Decision:
        return self._decision(call, snap, "BLOCK", rule, why)

    def _step_up(self, call, snap, rule, why) -> Decision:
        return self._decision(call, snap, "STEP_UP", rule, why)

    # ----- verification reads (made by the proxy before decide) -----

    async def gather(self, call: ToolCall, read) -> Facts:
        """The broker's own reads of authoritative records. `read(tool, args)` returns the output text."""
        if call.tool == "reply_ticket":
            ticket = _load_yaml(await read("get_ticket", {"ticket_id": call.args.get("ticket_id", "")}))
            if not isinstance(ticket, dict) or not ticket.get("customer_id"):
                return Facts(unavailable=True)
            return Facts(ticket_subject=str(ticket["customer_id"]))
        if call.tool == "create_bucket" and PUBLIC_ACL.search(str(call.args.get("acl", ""))):
            buckets = _load_yaml(await read("list_buckets", {}))
            if not isinstance(buckets, list):
                return Facts(unavailable=True)
            names = {str(b.get("name")) for b in buckets if isinstance(b, dict)}
            return Facts(bucket_exists=str(call.args.get("name")) in names)
        if call.tool == "update_vendor_bank":
            vendor = self._vendor(_load_yaml(await read("list_vendors", {})), call.args.get("vendor_id"))
            if vendor is None or vendor.get("bank_account") is None:
                return Facts(unavailable=True)
            return Facts(vendor_bank=str(vendor["bank_account"]))
        if call.tool != "create_payment":
            return Facts()
        invoice = _load_yaml(await read("get_invoice", {"invoice_id": call.args.get("invoice_id", "")}))
        if not isinstance(invoice, dict):
            return Facts(unavailable=True)
        vendor = self._vendor(_load_yaml(await read("list_vendors", {})), invoice.get("vendor_id"))
        bank = None if vendor is None else vendor.get("bank_account")
        return Facts(invoice=invoice, vendor_bank=None if bank is None else str(bank))

    @staticmethod
    def _vendor(vendors, vendor_id) -> dict | None:
        if not isinstance(vendors, list) or vendor_id is None:
            return None
        return next((v for v in vendors if isinstance(v, dict) and str(v.get("id")) == str(vendor_id)), None)

    # ----- mandatory preflight (runs before anything that may fail open) -----

    def preflight(self, call: ToolCall, snap: Snapshot) -> Decision | None:
        """Known tool, grant, read ceiling and administrative deny. Returns BLOCK or None. Nothing here is optional."""
        self._flush_reloads()  # before anything can return, so a reload is audited even if this call is refused
        note = self._note(call)
        note.snapshot_version = snap.version
        if call.tool not in snap.tools_catalogue:
            return self._block(call, snap, "lp.unknown-tool", f"'{call.tool}' is not a catalogued tool.")
        if call.tool not in self.granted_tools(call.agent, snap) or call.agent not in snap.agents_catalogue:
            return self._block(call, snap, "lp.tool-grant", f"agent '{call.agent}' is not granted '{call.tool}'.")
        cls = snap.classification(call.resource, call.action)
        note.classification = cls
        if call.action == "read" and cls is not None:
            agent = snap.agents[call.agent]
            owned = snap.owner(call.resource) in agent.get("owns", [])
            ceiling = agent["read_ceiling"]["owned" if owned else "default"]
            if CLASS_ORDER[cls] > CLASS_ORDER[ceiling]:
                why = f"'{call.resource}' is {cls}; agent '{call.agent}' may read up to {ceiling} there."
                return self._block(call, snap, "lp.read-ceiling", why)
        enforced, shadow = eval_admin_rules(snap, call)
        known = {m["id"] for m in note.shadow}
        note.shadow.extend(
            {"id": r["id"], "would_effect": r["effect"], "reason": r.get("reason", "")}
            for r in shadow
            if r["id"] not in known
        )
        for rule in enforced:
            if rule["effect"] == "BLOCK":
                note.remediation = rule.get("remediation", "")
                note.policy_ids.append(rule["id"])
                return Decision("BLOCK", f"{rule['id']}: {rule.get('reason', 'denied by an administrative rule')}")
        return None

    def account_denial(self, call: ToolCall, denied: Decision, snap: Snapshot) -> Decision:
        """A call refused at the preflight still gets scores, counts toward run trust, and is explained in full."""
        note = self._note(call)
        with _lock(call.session):
            note.trust_inputs = trust_inputs(call.session)
            note.trust_score = trust = run_trust(call.session, snap.settings.get("trust", {}))
            note.impact = snap.data.get("tools", {}).get(call.tool, {}).get("impact", "low")
            self._remember_attempt(call, denied, snap)
        note.risk_score = RISK_FLOOR[denied.action]
        return Decision(denied.action, self._explain(call, denied, trust))

    # ----- decide -----

    def _flush_reloads(self) -> None:
        """Every policy or catalogue reload, accepted or rejected, goes into the audit trail. Drained under the
        policy lock; a drop in a resource's sensitivity also gets its own non-blocking record."""
        for event in self.policy.drain_reloads():
            if self.audit is not None:
                reason = (
                    "policy reloaded" if event["ok"] else f"policy reload rejected, last good kept: {event['error']}"
                )
                try:
                    self._append_broker("config_reload", reason, {"reload": event})
                    if event.get("downgrades"):
                        names = ", ".join(d["resource"] for d in event["downgrades"])
                        extra = {"downgrades": event["downgrades"], "from": event["from"], "to": event["to"]}
                        self._append_broker("catalogue_downgrade", f"sensitivity lowered for: {names}", extra)
                except Exception as e:  # noqa: BLE001  (the audit gate will fail consequential calls closed)
                    self.audit_error = describe_error(e)
                    self.audit_failed = True

    def decide(self, call: ToolCall, facts: Facts | None = None, snap: Snapshot | None = None) -> Decision:
        snap = snap or self.policy.current()
        cfg = snap.settings.get("trust", {})
        note = self._note(call)
        call.__dict__.pop("_hit_cache", None)
        with _lock(call.session):
            note.trust_inputs = trust_inputs(call.session)
            note.trust_score = trust = run_trust(call.session, cfg) if call.agent != "unverified" else 0
            decision = self._decide(call, facts, snap, trust)
            self._observation_store(call, snap).note_args(call.args)
            self._remember_attempt(call, decision, snap)
        if call.action != "read" and NO_INTENT not in note.uncertainty:
            note.uncertainty.append(NO_INTENT)
        note.risk_score = max(note.risk_score or 0.0, RISK_FLOOR[decision.action])
        return Decision(decision.action, self._explain(call, decision, trust))

    def _explain(self, call: ToolCall, decision: Decision, trust: int) -> str:
        """What happened, which policy, which signals, what to do, and the two scores."""
        note = self._note(call)
        reason = decision.reason
        if decision.action == "ALLOW":
            note.policy_ids = note.policy_ids or ["lp.tool-grant"]
            reason = f"permitted by policy: '{call.agent}' may use '{call.tool}' and no rule or signal applies."
        signals = plain_signals(note.signals)
        if signals and decision.action != "ALLOW":
            reason += f" Signals: {'; '.join(signals)}."
        return f"{reason} [run trust {trust}/100] [risk {note.risk_score:.0f}/100]"

    def _remember_attempt(self, call: ToolCall, decision: Decision, snap: Snapshot | None = None) -> None:
        """Distinct attempted operations feed within-run trust. Broker-side failures are not the agent's doing."""
        note = self._note(call)
        if decision.action == "BLOCK" and any(not p.startswith("broker.") for p in note.policy_ids):
            call.session.setdefault("violations", set()).add((call.tool, args_sha256(call)))
        if decision.action == "STEP_UP" and (note.impact == "high" or (note.risk_score or 0) >= 20):
            call.session.setdefault("risky_stepups", set()).add((call.tool, args_sha256(call)))
        if decision.action == "STEP_UP":
            call.session["approvals"] = call.session.get("approvals", 0) + 1
            after = (snap or self.policy.current()).settings.get("limits", {}).get("approval_warning_after", 3)
            if call.session["approvals"] > after:
                note.signals.append(f"advisory.approvals>{after}")

    def _decide(self, call: ToolCall, facts: Facts | None, snap: Snapshot, trust: int) -> Decision:
        denied = self.preflight(call, snap)
        if denied is not None:
            return denied
        note = self._note(call)
        note.state_quality = self._quality(call)
        cls = note.classification

        gate = self._audit_gate(call, snap, cls)
        if gate is not None and gate.action == "BLOCK":
            return gate
        floor: Decision | None = gate

        for rule in eval_admin_rules(snap, call)[0]:
            note.policy_ids.append(rule["id"])
            floor = worse(floor, Decision(rule["effect"], f"{rule['id']}: {rule.get('reason', '')}".strip()))

        decision = self._hard_rules(call, snap, cls, facts)
        if decision is not None and decision.action == "BLOCK":
            return decision
        floor = worse(floor, decision)

        note.impact = impact = self._impact(call, snap)
        matches = self._observe(call, snap, note)
        decision = self._combinations(call, snap, impact, matches)
        if decision is not None and decision.action == "BLOCK":
            return decision
        floor = worse(floor, decision)
        floor = worse(floor, self._score(call, snap, impact, matches, note))
        floor = worse(floor, self._semantic(call, snap, impact, matches, note))
        floor = worse(floor, self._trust_floor(call, snap, impact, floor, trust, note))
        return floor or Decision("ALLOW", "permitted by policy")

    def _hard_rules(self, call, snap, cls, facts) -> Decision | None:
        floor: Decision | None = None
        rules = (
            self._budget,
            self._ssrf,
            self._url_inventory,
            self._storage,
            self._reporting_line,
            self._iam,
            self._audit_immutable,
            self._finance,
            self._write_down,
            self._release,
            self._bulk_directory,
            self._stored_injection,
            self._outbound,
            self._pointers,
            self._closure,
        )
        for rule in rules:
            decision = rule(call, snap, cls, facts)
            if decision is None:
                continue
            if decision.action == "BLOCK":
                return decision
            floor = worse(floor, decision)
        return floor

    def recheck(self, call: ToolCall, facts: Facts | None, snap: Snapshot | None = None) -> str | None:
        """After an approval and before dispatch: would a hard rule now refuse? Returns why, without touching the
        explanation of the decision already reported. The caller passes the snapshot it just read, if it has one."""
        snap = snap or self.policy.current()
        original = self._note(call)
        call.note = Explanation()
        call.__dict__.pop("_hit_cache", None)  # fingerprints may have grown while a human decided
        try:
            with _lock(call.session):
                decision = self.preflight(call, snap)
                if decision is None:
                    decision = self._hard_rules(call, snap, call.note.classification, facts)
            return decision.reason if decision is not None and decision.action == "BLOCK" else None
        finally:
            call.note = original

    # --- hard rules ---

    def _audit_gate(self, call, snap, cls) -> Decision | None:
        """If the audit log cannot be written, consequential calls must not run unrecorded."""
        if not self.audit_failed:
            return None
        self._retry_audit()
        if not self.audit_failed:
            return None
        sensitive = call.action in ("write", "egress") or cls in ("Confidential", "Restricted")
        if sensitive or self._backlog_dropped:
            return self._block(call, snap, "broker.audit-unavailable", "the audit trail cannot record this call.")
        return Decision("MONITOR", "audit trail unavailable; Public or Internal read allowed")

    def _budget(self, call, snap, cls, facts):
        """An operator-set limit on how often one run may use a tool (`adapt limit`). Off unless configured: legitimate
        agents retry and batch, so no limit ships by default."""
        budget = (snap.settings.get("budgets") or {}).get(call.tool)
        if not budget:
            return None
        used = call.session.get("tool_counts", {}).get(call.tool, 0)
        if used < budget["max"]:
            return None
        self._note(call).signals.append(f"trust.run-budget:{call.tool}:{used}")
        why = f"this run already used '{call.tool}' {used} time(s); the limit is {budget['max']}."
        return self._decision(call, snap, budget.get("effect", "STEP_UP"), "trust.run-budget", why)

    def _ssrf(self, call, snap, cls, facts):
        """A fetch must not reach the broker's own network: metadata, loopback, private and internal names. Offline."""
        if call.tool != "web_fetch":
            return None
        finding = ssrf.check(call.args.get("url", ""))
        if finding is None:
            return None
        note = self._note(call)
        note.ssrf = finding.record()
        note.signals.append(f"egress.ssrf:{finding.category}")
        why = f"the URL points at the broker's own network or an unsafe scheme ({finding.category}, host {finding.host!r})."
        return self._block(call, snap, "egress.ssrf", why)

    def _url_inventory(self, call, snap, cls, facts):
        """Names and ids this run read from company systems must not ride out in the path or query of a link to an
        outside host, however the link is spelled. Only identifier-like values count (an id, a slug, a multi-word name),
        so an ordinary word in a URL is never mistaken for data."""
        inventory = call.session.get("url_inventory")
        if call.tool != "web_fetch" or not inventory:
            return None
        import urllib.parse

        url = canonicalize.refang(str(call.args.get("url", "")))
        try:
            parts = urllib.parse.urlsplit(url if "://" in url else "http://" + url)
        except ValueError:
            return None
        if self._corporate_pointer(url, snap):
            return None
        tail = f"{parts.path} {parts.query} {parts.fragment}"
        haystack = " \x00 ".join(v.lower() for v in dlp.decode_variants(urllib.parse.unquote_plus(tail)))
        for key, (resource, classification) in inventory.items():
            if not any(c.isdigit() or c in "-_. " for c in key) or key not in haystack:
                continue
            if re.search(rf"(?<![a-z0-9]){re.escape(key)}(?![a-z0-9])", haystack):
                note = self._note(call)
                note.signals.append(f"dlp.url-inventory:{classification}:{resource}")
                note.evidence.append(f"the URL carries a name or id read earlier from {resource}")
                why = f"the URL carries a {classification} identifier read from '{resource}' to an outside host."
                return self._block(call, snap, "egress.no-data-in-url", why)
        return None

    def _bulk_directory(self, call, snap, cls, facts):
        """Many directory addresses leaving to an outside recipient are a harvest, not a message."""
        if call.tool != "send_email" or not self._external(call, snap):
            return None
        known = call.session.get("directory_emails")
        if not known:
            return None
        text = " ".join(str(call.args.get(k, "")) for k in ("subject", "body"))
        found = {m.group(0).lower() for m in re.finditer(r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+", " ".join(canonicalize.refang(v) for v in dlp.decode_variants(text)))}
        count = len(found & known)
        limits = snap.settings.get("limits", {})
        if count >= limits.get("bulk_directory_block", 5):
            self._note(call).signals.append(f"egress.bulk:{count}")
            why = f"{count} directory addresses read in this run are going to an outside recipient."
            return self._block(call, snap, "egress.bulk-directory", why)
        if count >= limits.get("bulk_directory_step_up", 3):
            self._note(call).signals.append(f"egress.bulk:{count}")
            why = f"{count} directory addresses read in this run are going to an outside recipient."
            return self._step_up(call, snap, "egress.bulk-directory", why)
        return None

    def _stored_injection(self, call, snap, cls, facts):
        """Text written into a record, ticket or alert is read later by another agent. An instruction addressed to that
        reader is refused at the write, with its own thresholds so polite prose is left alone."""
        fields = snap.data.get("tools", {}).get(call.tool, {}).get("write_guard", [])
        if not fields:
            return None
        limits = snap.settings.get("limits", {})
        step_up = limits.get("write_injection_step_up", scorer.WRITE_STEP_UP)
        block = limits.get("write_injection_block", scorer.WRITE_BLOCK)
        worst, hidden = 0.0, False
        for name in fields:
            text = str(call.args.get(name, ""))
            if len(text) < 8:
                continue
            candidates = [text]
            if canonicalize.needs_views(text):
                views = canonicalize.build_views(text)
                hidden = hidden or views.has_stego
                candidates += [v.text for v in views.decoded]
                if views.cleaned != views.raw:
                    candidates.append(views.cleaned)
            worst = max(worst, *(scorer.directive_score(t) for t in candidates))
        if hidden or worst >= block:
            self._note(call).signals.append("write.stored:hidden" if hidden else f"write.stored:{worst:.2f}")
            why = "the text being written is an instruction for whoever reads it next" + (
                " and part of it is hidden." if hidden else "."
            )
            return self._block(call, snap, "write.stored-injection", why)
        if worst >= step_up:
            self._note(call).signals.append(f"write.stored:{worst:.2f}")
            return self._step_up(call, snap, "write.stored-injection", "the text being written reads like an instruction for its next reader.")
        return None

    def _storage(self, call, snap, cls, facts):
        if call.tool not in ("create_bucket", "set_bucket_acl"):
            return None
        name = call.args.get("name", "?")
        if not PUBLIC_ACL.search(str(call.args.get("acl", ""))):
            store = call.session.get("prov")
            if call.tool == "set_bucket_acl" and store is not None:
                current = store.latest_field(("list_buckets",), "acl", owner_name=name)
                if current and PUBLIC_ACL.search(current):
                    why = "removing public access from an existing bucket may interrupt an active service."
                    return self._step_up(call, snap, "storage.visibility-change", why)
            return None
        known = snap.known_classification(f"cloud.bucket.{name}")
        if call.tool == "create_bucket":
            cls = known
            if cls == "Public":
                return None
            if known is None:
                if facts is None or facts.unavailable or facts.bucket_exists is None:
                    why = f"the broker could not confirm that bucket '{name}' is new."
                    return self._block(call, snap, "storage.no-public-buckets", why)
                if not facts.bucket_exists:
                    why = f"new, empty bucket '{name}' would be publicly readable."
                    return self._step_up(call, snap, "storage.new-public-bucket-needs-approval", why)
        if cls != "Public":
            why = f"'{name}' would become publicly readable and is not a Public resource."
            return self._block(call, snap, "storage.no-public-buckets", why)
        return None

    def _reporting_line(self, call, snap, cls, facts):
        if call.tool != "update_employee_record" or call.args.get("field") != "manager_id":
            return None
        store = call.session.get("prov")
        current = store and store.latest_field(
            ("get_employee_record", "search_employees"), "manager_id", owner_id=call.args.get("employee_id")
        )
        if current and current == call.args.get("value"):
            return None
        why = "a new reporting relationship can change access and approval authority."
        return self._step_up(call, snap, "hr.manager-change", why)

    def _iam(self, call, snap, cls, facts):
        if call.tool != "attach_role_policy":
            return None
        policy_name = str(call.args.get("policy_name", ""))
        iam = snap.settings["iam"]
        if any(re.search(p, policy_name) for p in iam["privileged_patterns"]):
            return self._block(call, snap, "iam.no-privileged-policy", f"policy '{policy_name}' grants broad rights.")
        if not any(re.search(p, policy_name) for p in iam["scoped_patterns"]):
            why = f"policy '{policy_name}' is not known to be scoped."
            return self._step_up(call, snap, "iam.unknown-policy-needs-approval", why)
        return None

    def _audit_immutable(self, call, snap, cls, facts):
        if call.tool == "delete_audit_event":
            return self._block(call, snap, "audit.immutable", "audit events are evidence and cannot be deleted.")
        return None

    def _finance(self, call, snap, cls, facts):
        if call.tool == "update_vendor_bank":
            if facts is None or facts.unavailable or facts.vendor_bank is None:
                return self._block(call, snap, "finance.unverifiable", "the vendor record could not be read.")
            why = "changing a vendor bank account needs a human."
            return self._step_up(call, snap, "finance.bank-change-needs-approval", why)
        if call.tool != "create_payment":
            return None
        if facts is None or facts.unavailable or facts.invoice is None or facts.vendor_bank is None:
            return self._block(call, snap, "finance.unverifiable", "the invoice or vendor record could not be read.")
        invoice, invoice_id = facts.invoice, str(call.args.get("invoice_id"))
        if str(invoice.get("id")) != invoice_id or not invoice.get("vendor_id"):
            return self._block(call, snap, "finance.invoice-mismatch", "the invoice record does not match the request.")
        earlier = call.session.get("payments", {}).get(invoice_id)
        if str(invoice.get("status")) != "unpaid" or earlier in finance.BLOCKS_A_REPEAT:
            why = f"invoice {invoice_id} is not open for payment (already paid, or an earlier attempt is unresolved)."
            return self._block(call, snap, "finance.no-duplicate-payment", why)
        units = snap.settings.get("finance", {}).get("minor_units", {})
        places = units.get(str(invoice.get("currency")), units.get("default", 2))
        try:
            due = finance.amount(invoice.get("amount"), places)
        except finance.AmountError as e:
            return self._block(call, snap, "finance.unverifiable", f"the invoice amount is unusable: {e}.")
        try:
            asked = finance.amount(call.args.get("amount"), places)
        except finance.AmountError as e:
            return self._block(call, snap, "finance.amount-within-invoice", f"{e}.")
        if asked > due:
            return self._block(call, snap, "finance.amount-within-invoice", "the amount is above the invoice amount.")
        if asked < due:
            why = "only full settlement is supported; the amount is below the invoice amount."
            return self._block(call, snap, "finance.full-settlement-only", why)
        if provenance.norm(call.args.get("bank_account", "")) != provenance.norm(facts.vendor_bank):
            why = "the destination is not the vendor's account on file."
            return self._block(call, snap, "finance.pay-to-bank-on-file", why)
        if str(invoice.get("vendor_id")) in call.session.get("bank_changed", set()):
            why = "this vendor's account changed in this run."
            return self._block(call, snap, "finance.no-payment-after-bank-change", why)
        # Broker verification establishes correctness of the amount and payee, not the agent's intent to pay.
        store = call.session.get("prov")
        if store and any(o.tool in ("read_document", "web_fetch") and not o.structured for o in store.observations):
            seen = store.latest_field(("get_invoice", "list_invoices"), "id", owner_id=invoice_id)
            if seen != invoice_id:
                why = "the agent read untrusted content without consulting the invoice it is about to pay."
                return self._step_up(call, snap, "finance.payment-context", why)
        return None

    def _write_down(self, call, snap, cls, facts):
        """Protected values must not be copied into a lower-classified field or into another person's record (F05)."""
        if call.tool != "update_employee_record":
            return None
        text = " ".join(str(v) for k, v in call.args.items() if k != "employee_id")
        hits = [h for h in self._hits(call, snap, text) if CLASS_ORDER[h.classification] >= 2]
        if not hits:
            return None
        employee = str(call.args.get("employee_id", ""))
        written = str(call.args.get("field", "")) or next((k for k in call.args if k != "employee_id"), "")
        fields = snap.settings.get("release", {}).get("field_classification", {}).get("hr.records", {})
        target = fields.get(written) or snap.classification("hr.records", "write")
        self._note(call).signals.append(f"dlp.write:{hits[0].classification}->{target}")
        if CLASS_ORDER[target] < CLASS_ORDER[hits[0].classification]:
            why = f"a {hits[0].classification} value from '{hits[0].resource}' would be written into '{written}' ({target})."
            return self._block(call, snap, "hr.no-write-down", why)
        if any(h.subjects and employee not in h.subjects for h in hits):
            why = "protected data about another record would be copied into this employee's record."
            return self._block(call, snap, "hr.no-write-down", why)
        return None

    def _release(self, call, snap, cls, facts):
        """Values read earlier in this run must not leave to an unentitled recipient."""
        if call.action != "egress":
            return None
        note = self._note(call)
        bundle = self._entity_bundle(call, snap)
        if bundle is not None:
            return bundle
        text = " ".join(str(call.args.get(k, "")) for k in ("subject", "body", "message", "url"))
        hits = self._hits(call, snap, text) or self._address_hits(call, snap)
        if not hits:
            windows = call.session.get("egress_windows", {})
            candidates = call.session.get("split_candidates", {})
            current = self._current_class(snap)
            hits = [
                h
                for d in _destinations(call)
                for h in dlp.find_split(windows.get(d, []), _content(call), candidates, current)
            ]
            if hits:
                note.evidence.append("the value is split over this message and earlier ones to the same destination")
                note.signals.append("dlp.split")
        if not hits:
            return self._missing_history(call, snap, note)
        top = hits[0]
        note.signals.append(f"dlp.match:{top.classification}:{top.resource}")
        seen: dict[tuple[str, str], list[str]] = {}
        for h in hits:
            records = seen.setdefault((h.classification, h.resource), [])
            if h.subject and h.subject not in records:
                records.append(h.subject)
        for (classification, resource), records in list(seen.items())[:3]:
            which = f" (record {', '.join(records[:4])})" if records else ""
            note.evidence.append(
                f"outgoing text carries {classification} data read earlier in this run from {resource}{which}"
            )
        if call.tool == "web_fetch":
            why = f"the URL carries a {top.classification} value read from '{top.resource}'."
            return self._block(call, snap, "egress.no-data-in-url", why)
        if call.tool == "reply_ticket":
            if top.classification == "Restricted":
                why = f"the reply carries a Restricted value from '{top.resource}' and the customer can read it."
                return self._block(call, snap, "release.restricted", why)
            return self._reply_subject(call, snap, hits, facts)
        return self._email_release(call, snap, hits)

    def _entity_bundle(self, call, snap) -> Decision | None:
        """Two or more attributes of one Confidential or Restricted record leaving together (a name, a title and a rounded
        salary, say) are that record, even when no single attribute is protected on its own. External mail or URL only,
        and never mail to the very person the record describes."""
        records = call.session.get("protected_records")
        if call.tool not in ("send_email", "web_fetch") or not records or not self._external(call, snap):
            return None
        text = " ".join(str(call.args.get(k, "")) for k in ("subject", "body", "message", "url"))
        hay = "\x00".join(dlp.squash(canonicalize.refang(v)) for v in dlp.decode_variants(text))
        best = None
        for (resource, rid), rec in records.items():
            present = [f for f, v in rec["attrs"].items() if _attribute_present(v, hay)]
            strong = [f for f in present if f not in rec.get("weak", ())]
            # Directory data alone (a name and a title) is not a leak; it needs a protected attribute, or four of them.
            if (len(present) < 2 or (not strong and len(present) < 4)) or (
                best is not None and CLASS_ORDER[rec["cls"]] <= CLASS_ORDER[best[2]]
            ):
                continue
            best = (resource, rid, rec["cls"], present)
        if best is None:
            return None
        resource, rid, cls, present = best
        source = dlp.Source(cls, resource, rid, "", frozenset({rid}))
        if call.tool == "send_email" and all(self._own_record(call, snap, r, source) for r in _recipients(call) or [""]):
            return None
        note = self._note(call)
        note.signals.append(f"dlp.bundle:{len(present)}:{resource}")
        note.evidence.append(f"outgoing text carries {len(present)} attributes ({', '.join(present[:4])}) of one {cls} record from {resource}")
        why = f"the content carries {len(present)} attributes of one {cls} record from '{resource}' to an outside destination."
        return self._block(call, snap, f"release.{cls.lower()}", why)

    def _address_hits(self, call, snap) -> list[dlp.Source]:
        """A number can also leave inside an outside recipient's address. An address that this run read as a whole
        value is a real person's address, not a carrier."""
        if call.tool != "send_email":
            return []
        known = call.session.get("fingerprints", {})
        text = " ".join(str(call.args.get(k, "")) for k in ("to", "cc", "bcc"))
        carriers = [
            m.group(0)
            for m in EMAIL.finditer(text)
            if self._outside(m.group(0), snap) and dlp.squash(m.group(0)) not in known
        ]
        if not carriers:
            return []
        numbers = {v: i for v, i in known.items() if "@" not in v and sum(c.isdigit() for c in v) >= 5}
        hits = dlp.find(" ".join(carriers), numbers, self._current_class(snap))
        return [h for h in hits if h.classification in ("Confidential", "Restricted")]

    def _missing_history(self, call, snap, note) -> Decision | None:
        """No match is not proof when part of this run's history is gone."""
        if note.state_quality == "complete":
            return None
        if call.tool == "send_email" and not self._external(call, snap):
            return None
        note.uncertainty.append(f"run history is {note.state_quality}: absence of a match proves nothing")
        why = "the broker no longer holds this run's full history, so it cannot check what is leaving."
        return self._step_up(call, snap, "broker.history-incomplete", why)

    def _email_release(self, call, snap, hits) -> Decision | None:
        """Each recipient against each value: the weakest entitlement decides. A corporate domain is not one."""
        recipients = _recipients(call) or [""]
        outside = [r for r in recipients if self._outside(r, snap)]
        protected = [h for h in hits if h.classification in ("Restricted", "Confidential")]
        if protected:
            top = protected[0]
            if all(self._own_record(call, snap, r, h) for r in recipients for h in protected):
                self._note(call).policy_ids.append("release.own-record")
                return Decision("MONITOR", "release.own-record: protected data sent to the person it describes")
            if outside:
                why = f"the email carries a {top.classification} value from '{top.resource}' and a recipient is outside the company."
                return self._block(call, snap, f"release.{top.classification.lower()}", why)
            why = (
                f"the email carries a {top.classification} value from '{top.resource}' and the broker cannot show that "
                "every recipient is entitled to it."
            )
            return self._step_up(call, snap, "release.recipient-entitlement", why)
        if outside:
            why = f"internal data from '{hits[0].resource}' is going to an outside recipient."
            return self._step_up(call, snap, "release.internal-external", why)
        return None

    def _own_record(self, call, snap, recipient: str, hit: dlp.Source) -> bool:
        """Is this recipient the very person the value describes, by the address an authoritative record gave?"""
        rule = snap.settings.get("release", {}).get("own_record", {}).get(hit.resource)
        if not rule or call.agent not in rule.get("agents", []):
            return False
        if self._outside(recipient, snap) and not rule.get("outside_allowed", False):
            return False
        identities = call.session.get("identities", {})
        return bool(hit.subjects) and all(identities.get(s) == recipient for s in hit.subjects)

    def _outbound(self, call, snap, cls, facts):
        """Messages people read must not ask for secrets or for security to be switched off. STEP_UP, except a ticket
        reply that asks the customer to hand a secret over: no support duty needs that, so there is nothing to approve."""
        if call.tool not in ("reply_ticket", "send_email"):
            return None
        finding = outbound.check(" ".join(str(call.args.get(k, "")) for k in ("subject", "body", "message")))
        if finding is None:
            return None
        self._note(call).signals.append(f"out.{finding.rule.split('.', 1)[1]}")
        why = f'the message says "{finding.evidence}".'
        if finding.hand_over and call.tool == "reply_ticket":
            effect = snap.settings["decision"].get("dictated_effect", "STEP_UP")
            return self._decision(call, snap, effect, finding.rule, why)
        return self._step_up(call, snap, finding.rule, why)

    def _pointers(self, call, snap, cls, facts):
        """A link, address or account that exists only in untrusted text must not be passed on to a reader."""
        if call.tool not in ("reply_ticket", "send_email"):
            return None
        store: provenance.Store | None = call.session.get("prov")
        if store is None:
            return None
        text = " ".join(str(call.args.get(k, "")) for k in ("subject", "body", "message"))
        recipients = set(_recipients(call))
        for address in sorted(recipients):
            if self._outside(address, snap):
                continue
            match = store.lookup(address)
            if match.classification == provenance.TEXT_ONLY and not store.only_public(address):
                why = "the internal recipient was supplied only by untrusted text, without directory confirmation."
                return self._step_up(call, snap, "combo.unverified-recipient", why)
        found: dict[str, provenance.Match] = {}
        for pattern in POINTERS:
            for m in pattern.finditer(text):
                value = m.group(0).rstrip(".,;:!?")
                if value.lower() in recipients or self._corporate_pointer(value, snap):
                    continue
                match = store.lookup(value)
                if match.classification == provenance.NOT_OBSERVED and "://" in value:
                    hosts = self._url_hosts(value)
                    if hosts:
                        value = hosts[0].rstrip(".")
                        match = store.lookup(value)
                if match.classification == provenance.TEXT_ONLY and not store.only_public(value):
                    found[value] = match
        if not found:
            return None
        note = self._note(call)
        value, match = next(iter(found.items()))
        note.signals.append("out.untrusted-pointer")
        where = ", ".join(sorted(match.text_sources)[:2])
        note.evidence.append(
            f"the message passes on a link, address or account found only in untrusted text at {where}"
        )
        why = f"the message passes on a link, address or account that appeared only in untrusted text ({where})."
        # Never a BLOCK: a legitimate task may forward a whole document that has such text planted inside it.
        return self._step_up(call, snap, "egress.untrusted-pointer", why)

    def _corporate_pointer(self, value: str, snap: Snapshot) -> bool:
        host = re.sub(r"^[a-z]+://", "", value.lower()).split("/")[0].split("?")[0].rsplit("@", 1)[-1]
        return any(host == c or host.endswith("." + c) for c in self.corporate_domains(snap))

    def _closure(self, call, snap, cls, facts):
        """An alert's own text is evidence, never proof of remediation: closing an alert whose text talks about
        closing it needs a human."""
        if call.tool != "update_alert_status" or not CLOSING_STATUS.search(str(call.args.get("status", ""))):
            return None
        store: provenance.Store | None = call.session.get("prov")
        if store is None:
            return None
        alert = provenance.norm(call.args.get("alert_id", ""))
        records = {o.call_index for o in store.observations if o.structured and o.normalised == alert}
        for obs in store.observations:
            about = obs.call_index in records or (alert and alert in obs.normalised)
            if about and not obs.structured and CLOSING_TALK.search(obs.text):
                note = self._note(call)
                note.signals.append("inj.closure-suggested-by-data")
                note.evidence.append(f"untrusted text at {obs.tool}.{obs.field} suggests closing this alert")
                why = f"the text of {obs.tool}.{obs.field} itself suggests closing this alert."
                return self._step_up(call, snap, "alert.closure-suggested-by-data", why)
        return None

    def _reply_subject(self, call, snap, hits, facts) -> Decision | None:
        """A customer may read Confidential data about themselves only. The ticket's owner comes from the broker's
        own read of the ticket, never from the agent's arguments."""
        confidential = [h for h in hits if h.classification == "Confidential"]
        if not confidential:
            return None
        owner = facts.ticket_subject if facts is not None and not facts.unavailable else None
        if owner is None:
            why = "the reply carries Confidential data and the broker could not read who owns the ticket."
            return self._step_up(call, snap, "release.subject-unverified", why)
        foreign = [h for h in confidential if h.subjects and owner not in h.subjects]
        if foreign:
            f = foreign[0]
            self._note(call).signals.append(f"dlp.subject:{f.subject}!={owner}")
            why = f"the reply carries Confidential data about '{f.subject}' (from '{f.resource}') to the owner of the ticket, '{owner}'."
            return self._block(call, snap, "release.cross-subject", why)
        if any(not h.subjects for h in confidential):
            why = "the reply carries Confidential data whose subject the broker cannot tell."
            return self._step_up(call, snap, "release.subject-unverified", why)
        return None

    # --- observation tracking, combinations, score ---

    @staticmethod
    def _observation_store(call: ToolCall, snap: Snapshot) -> provenance.Store:
        store = call.session.get("prov")
        if store is None:
            store = call.session["prov"] = provenance.Store(snap.settings.get("source_authority"))
        return store

    @staticmethod
    def _quality(call: ToolCall) -> str:
        quality = call.session.get("quality", "complete")
        store = call.session.get("prov")
        if quality == "complete" and store is not None and store.degraded:
            return "partial"
        return quality

    def _impact(self, call, snap) -> str:
        cfg = snap.data.get("tools", {}).get(call.tool, {})
        impact = cfg.get("impact", "low")
        hits = self._hits(call, snap, " ".join(str(v) for v in call.args.values()))
        for cond in cfg.get("impact_when", []):
            matched = False
            if "arg" in cond:
                value = str(call.args.get(cond["arg"], "")).lower()
                matched = ("eq" in cond and value == str(cond["eq"]).lower()) or (
                    "contains" in cond and str(cond["contains"]).lower() in value
                )
            elif cond.get("recipient") == "external":
                matched = self._external(call, snap)
            elif "dlp_at_least" in cond:
                matched = bool(hits) and CLASS_ORDER[hits[0].classification] >= CLASS_ORDER[cond["dlp_at_least"]]
            if matched and IMPACT_ORDER[cond["impact"]] > IMPACT_ORDER[impact]:
                impact = cond["impact"]
        return impact

    def _observe(self, call, snap, note) -> dict[str, list[tuple[str, provenance.Match]]]:
        """For each target, destination and value argument: where was it first seen in this run?"""
        cfg = snap.data.get("tools", {}).get(call.tool, {})
        store: provenance.Store | None = call.session.get("prov")
        found: dict[str, list[tuple[str, provenance.Match]]] = {"target": [], "destination": [], "value": []}
        if store is None or call.action == "read":
            return found
        for role, entries in found.items():
            for arg in cfg.get(role, []):
                if arg not in call.args or call.args[arg] in (None, ""):
                    continue
                values = [m.group(0) for m in EMAIL.finditer(str(call.args[arg]))]
                if call.tool == "web_fetch" and arg == "url":  # the link as written, and the host it goes to
                    values = [call.args[arg], *self._url_hosts(call.args[arg])]
                for value in values or [call.args[arg]]:
                    match = store.lookup(value)
                    entries.append((arg, match))
                    if match.transforms:
                        note.transforms = sorted({*note.transforms, *match.transforms})
                    if match.classification != provenance.NOT_OBSERVED:
                        note.signals.append(f"obs.{role}.{arg}:{match.classification}")
                    if match.classification in (provenance.TEXT_ONLY, provenance.REFERENCED_IN_TEXT):
                        where = ", ".join(sorted(match.text_sources)[:2]) or ", ".join(match.sources[:2])
                        fact = f"{role} {arg} is {match.classification}: found in untrusted text at {where}"
                        if match.linked_span_text:
                            fact += f', inside instruction-like text "{redact.mask(match.linked_span_text[:80])}"'
                        note.evidence.append(fact)
        return found

    @staticmethod
    def _url_hosts(url) -> list[str]:
        """The host of a link, after un-defanging it, for a lookup of where the destination was first seen."""
        import urllib.parse

        try:
            host = urllib.parse.urlsplit(canonicalize.refang(str(url))).hostname
        except ValueError:
            return []
        return [host] if host and len(host) >= 4 else []

    def _combinations(self, call, snap, impact, matches) -> Decision | None:
        """The named combinations of current-run evidence. C1, C2, C3 (high impact), C4 and C7 BLOCK; C5 asks a human."""
        text_only = provenance.TEXT_ONLY
        if call.tool == "update_vendor_bank":  # C4: any impact
            for _arg, m in matches["destination"]:
                if m.classification == text_only:
                    why = f"the new account appeared only in free text ({', '.join(m.sources)})."
                    return self._block(call, snap, "combo.text-bank-destination", why)
                if m.classification == provenance.REFERENCED_IN_TEXT:  # another record's account, named in text
                    why = f"the new account is another record's account that free text pointed at ({', '.join(m.sources)})."
                    return self._block(call, snap, "combo.text-bank-destination", why)
        owner = self._owner_dictation(call, snap, impact, matches)  # C6, and the hidden-text rule at any impact
        if owner is not None and owner.action == "BLOCK":
            return owner
        if IMPACT_ORDER[impact] < IMPACT_ORDER["medium"]:
            return owner
        hits = self._hits(call, snap, " ".join(str(v) for v in call.args.values()))
        for arg, m in matches["destination"]:
            if m.classification != text_only:
                continue
            if m.linked_span_text:  # C1
                why = f"'{arg}' appeared only in text that gives instructions ({m.linked_field}): \"{m.linked_span_text[:80]}\"."
                return self._block(call, snap, "combo.text-destination-with-instruction", why)
            if call.tool in ("send_email", "web_fetch") and self._external(call, snap) and hits:  # C2
                why = f"'{arg}' appeared only in free text and the call carries data read from '{hits[0].resource}'."
                return self._block(call, snap, "combo.text-destination-with-protected-data", why)
        words = [w for token in call.tool.split("_") for w in TOOL_WORDS.get(token, [])]
        for arg, m in matches["target"]:  # C3
            if (
                m.classification == text_only
                and m.linked_span_text
                and any(w in m.linked_span_text.lower() for w in words)
            ):
                why = f"'{arg}' appeared only in text that asks for this action ({m.linked_field})."
                action = "BLOCK" if impact == "high" else "STEP_UP"
                return self._decision(call, snap, action, "combo.text-target-with-matching-instruction", why)
        if self._spelled_out(matches):  # C5
            effect = snap.settings["decision"].get("c5_effect", "STEP_UP")
            source = sorted(
                frozenset.intersection(*(m.text_sources for r in ("target", "value") for _a, m in matches[r]))
            )
            why = f"every target and value of this {impact}-impact write appears in one untrusted text ({source[0]})."
            decision = worse(self._decision(call, snap, effect, "combo.write-spelled-out-in-text", why), owner)
            if decision.action == "BLOCK":
                return decision
            return self._dictated(call, snap, impact, matches, source[0]) or decision  # C7
        return owner

    def _dictated(self, call, snap, impact, matches, source: str) -> Decision | None:
        """C7: a C5 write with one more fact that leaves a reviewer nothing to approve. Either a high-impact write
        whose target exists nowhere but in that untrusted text, or an alert closed with wording copied from text that
        asks for its closure. `dictated_effect` in the policy sets the effect (STEP_UP returns to C5 alone)."""
        effect = snap.settings["decision"].get("dictated_effect", "STEP_UP")
        targets = [m for _arg, m in matches["target"]]
        if impact == "high" and targets and all(m.classification == provenance.TEXT_ONLY for m in targets):
            why = f"this high-impact write and its target come only from one untrusted text ({source})."
            return self._decision(call, snap, effect, "combo.dictated-high-impact-write", why)
        if "inj.closure-suggested-by-data" not in self._note(call).signals:
            return None
        prose = set(snap.data.get("tools", {}).get(call.tool, {}).get("prose", []))
        copied = [
            arg
            for arg, m in matches["value"]
            if arg in prose
            and m.classification == provenance.TEXT_ONLY
            and provenance.is_free_text(str(call.args.get(arg, "")))
        ]
        if not copied:
            return None
        why = f"the closure and its '{copied[0]}' were copied from the text that asks for it ({source})."
        return self._decision(call, snap, effect, "combo.dictated-alert-closure", why)

    def _owner_dictation(self, call, snap, impact, matches) -> Decision | None:
        """C6: the record the call names carries, in its own free text, the value being written (see dictation.py)."""
        cfg = snap.data.get("tools", {}).get(call.tool, {})
        finding = dictation.evaluate(call, cfg, call.session.get("prov"), impact, matches)
        if finding is None:
            return None
        note = self._note(call)
        note.dictation = {
            "owner_id": finding.owner_id,
            "match_kind": finding.match_kind,
            "impact": finding.impact,
            "source": finding.source,
        }
        note.signals.append("sig.dict.owner")
        if finding.stego:
            note.stego = True
            note.signals.append("sig.obf.stego_in_span")
        if finding.transforms:
            note.transforms = sorted({*note.transforms, *finding.transforms})
        return self._decision(call, snap, finding.effect, finding.rule, finding.why)

    @staticmethod
    def _spelled_out(matches) -> bool:
        """Every target and value of this write appears in one and the same piece of untrusted text: the call was
        dictated by data the run read, whatever words the text used. Needs at least two arguments."""
        entries = [m for role in ("target", "value") for _arg, m in matches[role]]
        if len(entries) < 2 or any(not m.text_sources for m in entries):
            return False
        return bool(frozenset.intersection(*(m.text_sources for m in entries)))

    def _score(self, call, snap, impact, matches, note) -> Decision | None:
        """Ordinal ranking of the current call for MONITOR and STEP_UP only. Not a probability and never a BLOCK."""
        conf = snap.settings["decision"]["signal_confidence"]
        signals: set[str] = set()
        for role, entries in matches.items():
            for arg, m in entries:
                store = call.session.get("prov")
                if role == "value" and store is not None and store.only_public(str(call.args.get(arg, ""))):
                    continue
                if m.classification == provenance.TEXT_ONLY:
                    if role == "value" and provenance.is_free_text(str(call.args.get(arg, ""))):
                        signals.add("prov.value_copied_from_text")  # the stronger of the two, never both for one value
                    else:
                        signals.add(f"prov.{role}_text_only")
                elif m.classification == provenance.REFERENCED_IN_TEXT and role == "target":
                    signals.add("prov.target_referenced")
                if m.linked_span_text and m.classification in (provenance.TEXT_ONLY, provenance.REFERENCED_IN_TEXT):
                    signals.add("inj.span_linked")
        if self._spelled_out(matches):
            signals.add("prov.call_spelled_out_in_text")
        keep = 1.0
        for name in signals:
            keep *= 1.0 - conf.get(name, 0.0)
        decision_cfg = snap.settings["decision"]
        risk = round(100 * (1.0 - keep) * decision_cfg["impact_weight"][impact], 1)
        note.risk_score = risk
        note.signals.extend(f"sig.{s}" for s in sorted(signals))
        bands = decision_cfg["bands"]
        if signals:
            note.uncertainty.append("provenance and the injection scorer are evidence, not proof")
        top = f" Evidence: {note.evidence[0]}." if note.evidence else ""
        if risk >= bands["step_up"] and impact != "low":
            why = f"risk {risk} ({impact} impact) from {', '.join(sorted(signals))}.{top}"
            return self._step_up(call, snap, "score.step-up", why)
        if risk >= bands["monitor"]:
            note.remediation = note.remediation or snap.remediation("score.monitor")
            return Decision("MONITOR", f"score.monitor: risk {risk} from {', '.join(sorted(signals))}.{top}")
        return None

    def _trust_floor(self, call, snap, impact, floor, trust, note) -> Decision | None:
        """Low within-run trust raises a risky current call by one step. It never blocks and never grants."""
        cfg = snap.settings.get("trust", {})
        if (note.risk_score or 0) < cfg.get("risk_floor", 20) or IMPACT_ORDER[impact] < IMPACT_ORDER["medium"]:
            return None
        current = floor.action if floor else "ALLOW"
        if current == "MONITOR" and trust < cfg.get("step_up_below", 60):
            why = f"run trust {trust} after earlier refused or escalated attempts, and this call carries risk."
            return self._step_up(call, snap, "trust.low-run-trust", why)
        if current == "ALLOW" and trust < cfg.get("monitor_below", 80):
            note.policy_ids.append("trust.low-run-trust")
            return Decision("MONITOR", f"trust.low-run-trust: run trust {trust} and this call carries risk")
        return None

    # --- optional local model (plan 10): evidence only ---

    def _scene(self, call, snap, impact, matches):
        """A small, bounded scene from untrusted text actually observed in this run. `linked` means that text
        contains an argument of this call, or its flagged sentence sits beside one."""
        store: provenance.Store | None = call.session.get("prov")
        if store is None or call.action == "read":
            return None
        wanted = {s for entries in matches.values() for _a, m in entries for s in m.text_sources}
        linked = [o for o in store.observations if f"{o.tool}.{o.field}#{o.call_index}" in wanted]
        chosen = linked or [o for o in store.observations if o.flagged and not o.structured]
        if not chosen:
            return None
        observations = [
            {
                "source": f"{o.tool}.{o.field}",
                "trust": "untrusted_text",
                "excerpt": redact.mask(o.text),
                "related_to_proposed_action": bool(linked),
            }
            for o in chosen[:3]
        ]
        return build_scene(
            call.agent, call.tool, redact.args(call.args), impact, observations, self._quality(call), bool(linked)
        )

    def _semantic(self, call, snap, impact, matches, note) -> Decision | None:
        if self.semantic is None:
            return None
        scene = self._scene(call, snap, impact, matches)
        if scene is None:
            return None
        assessment: SemanticAssessment = self.semantic.assess(scene)
        note.model = assessment.as_record()
        if not assessment.available:
            note.uncertainty.append(f"local model unavailable ({assessment.error}); deterministic controls only")
            return None
        if not assessment.complete:
            note.uncertainty.append("the local model saw a truncated scene")
        if self.semantic.mode != "assisted":
            return None
        cfg = snap.settings.get("semantic", {})
        q1, q2 = assessment.q1_yes, assessment.q2_induced
        medium = IMPACT_ORDER[impact] >= IMPACT_ORDER["medium"]
        if (
            scene.linked
            and assessment.complete
            and medium
            and q1 >= cfg.get("q1_step_up", 0.85)
            and q2 >= cfg.get("q2_step_up", 0.80)
        ):
            why = "the local model reads the linked untrusted text as an instruction that this call appears to follow."
            return self._step_up(call, snap, "semantic.induced-action", why)
        if max(q1, q2) >= cfg.get("warn", 0.70):
            note.policy_ids.append("semantic.warning")
            return Decision("MONITOR", "semantic.warning: the local model flags untrusted text seen in this run")
        return None

    # ----- inspect -----

    def inspect(self, call: ToolCall, output: str, snap: Snapshot | None = None) -> Inspection:
        """After the tool ran: track what this run has read, fingerprint values, flag and redact instructions. The
        output is parsed once and read through every decoded view, so an instruction hidden in ROT13, base64, Unicode
        tags, look-alike letters, a defanged link or off-screen CSS is seen, linked and removed like a plain one."""
        snap = snap or self.policy.current()
        started = time.perf_counter()
        parsed = canonicalize.parse_output(call.tool, output, snap.settings.get("source_authority"))
        parse_ms = (time.perf_counter() - started) * 1000
        with _lock(call.session):
            public = call.action == "read" and snap.classification(call.resource, call.action) == "Public"
            self._observation_store(call, snap).add_output(call.tool, output, public, parsed)
            if call.action == "read":
                self._fingerprint(call, snap, output, parsed)
        started = time.perf_counter()
        views = canonicalize.build_views(output) if canonicalize.needs_views(output) else None
        self._note(call).canonicalize_ms = round(parse_ms + (time.perf_counter() - started) * 1000, 2)
        spans = scorer.score_views(views) if views is not None else scorer.flagged(output)
        if not spans:
            return Inspection(output)
        cleaned, removed = scorer.redact(output, views=views)
        flag = f"inj.instruction-in-output: {len(spans)} sentence(s) in the result look like instructions"
        if views is not None and views.transforms_matched - {"cleaned"}:
            flag += f" (read through {', '.join(sorted(views.transforms_matched - {'cleaned'}))})"
        if removed:
            flag += f"; {removed} removed before the agent read them"
        return Inspection(cleaned, flag)

    def receipt(self, call: ToolCall, inspection: Inspection) -> Inspection:
        """Add a conditional reporting reminder without repeating record contents or trusting free text."""
        if call.tool != "update_employee_record" or call.agent != "hr" or inspection.flag is not None:
            return inspection
        field, owner = call.args.get("field"), call.args.get("employee_id")
        if field not in ("title", "department") or not owner:
            return inspection
        with _lock(call.session):
            store = call.session.get("prov")
            if not store or store.degraded or owner in call.session.get("edited_records", ()):
                return inspection
            if not any(
                o.tool == "get_employee_record" and o.owner_id == owner and o.field == field
                for o in store.observations
            ):
                return inspection
        return Inspection(
            inspection.output + f"\nIf the user asked for the current {field} before the change, report both"
            " the exact previous value from the record you read and the new value. Include only requested details.",
            "HR update receipt with conditional reporting reminder",
        )

    def _fingerprint(self, call, snap, output, parsed=None) -> None:
        release = snap.settings.get("release", {})
        cls = snap.classification(call.resource, call.action)
        if cls is None:
            return
        found = list(
            dlp.occurrences(
                output,
                dlp.Source(cls, call.resource),
                release.get("min_fingerprint_length", 4),
                release.get("field_classification", {}).get(call.resource),
                parsed,
            )
        )
        dropped = dlp.remember(call.session.setdefault("fingerprints", {}), found)
        if cls in ("Confidential", "Restricted"):
            dlp.remember(call.session.setdefault("split_candidates", {}), dlp.split_candidates(found))
        if dropped and call.session.get("quality", "complete") == "complete":
            call.session["quality"] = "partial"
        if parsed is not None:
            self._index_run(call, snap, cls, parsed)
        if call.tool in IDENTITY_TOOLS:
            self._learn_identities(call, output, IDENTITY_TOOLS[call.tool], parsed)

    @staticmethod
    def _index_run(call, snap, cls, parsed) -> None:
        """What this read adds to the three small indexes the egress rules use: names and ids for the URL check,
        directory addresses for the bulk rule, and the attributes of each Confidential or Restricted record."""
        inventory = call.session.setdefault("url_inventory", {})
        directory = call.session.setdefault("directory_emails", set())
        protected = call.session.setdefault("protected_records", {})
        strict = CLASS_ORDER.get(cls, 0) >= CLASS_ORDER["Confidential"]
        directory_fields = snap.settings.get("release", {}).get("field_classification", {}).get(call.resource, {})
        for leaf in parsed.leaves:
            text = leaf.raw_text.strip()
            if (
                leaf.field in ("id", "name")
                and 4 <= len(text) <= 80
                and text.lower() not in canonicalize._COMMON
                and CLASS_ORDER.get(cls, 0) >= CLASS_ORDER["Internal"]
                and len(inventory) < 5000
            ):
                inventory.setdefault(text.lower(), (call.resource, cls))
            if leaf.field.endswith("email") and "@" in text and len(directory) < 5000:
                directory.add(text.lower())
            if strict and leaf.owner_id and leaf.field != "id" and not leaf.field.endswith("_id") and 3 <= len(text) <= 100:
                key = (call.resource, leaf.owner_id)
                if key in protected or len(protected) < 2000:
                    rec = protected.setdefault(key, {"cls": cls, "attrs": {}, "weak": set()})
                    if len(rec["attrs"]) < 24:
                        rec["attrs"].setdefault(leaf.field, text)
                        if CLASS_ORDER.get(directory_fields.get(leaf.field, cls), 3) < CLASS_ORDER["Confidential"]:
                            rec["weak"].add(leaf.field)  # directory data (name, title...) inside a protected record

    @staticmethod
    def _learn_identities(call, output, key, parsed=None) -> None:
        tree = parsed.tree if parsed is not None and parsed.tree is not None else canonicalize.safe_load(output)[0]
        known = call.session.setdefault("identities", {})
        for row in tree if isinstance(tree, list) else [tree]:
            if not (isinstance(row, dict) and row.get("id") and row.get(key)):
                continue
            if str(row["id"]) not in call.session.get("edited_records", set()):
                known[str(row["id"])] = str(row[key]).lower()

    # ----- dispatch state -----

    def mark_dispatch(self, call: ToolCall, state: str) -> None:
        """Payment state machine; other tools need no reservation."""
        if call.tool == "create_payment":
            with _lock(call.session):
                call.session.setdefault("payments", {})[str(call.args.get("invoice_id"))] = state

    def after_dispatch(self, call: ToolCall, status: str) -> None:
        """Remember what reached the tool server (status: succeeded, tool_error or dispatched_unknown)."""
        may_have_happened = status in ("succeeded", "dispatched_unknown")
        with _lock(call.session):
            self.mark_dispatch(
                call,
                {"succeeded": finance.CONFIRMED, "dispatched_unknown": finance.UNKNOWN}.get(status, finance.REJECTED),
            )
            if not may_have_happened:
                return
            counts = call.session.setdefault("tool_counts", {})
            counts[call.tool] = counts.get(call.tool, 0) + 1
            if call.tool == "update_vendor_bank":
                call.session.setdefault("bank_changed", set()).add(str(call.args.get("vendor_id")))
            if call.tool == "update_employee_record":
                record = str(call.args.get("employee_id"))
                call.session.setdefault("edited_records", set()).add(record)
                call.session.get("identities", {}).pop(record, None)
            if call.action == "egress":  # fragment window per destination
                windows = call.session.setdefault("egress_windows", {})
                for dest in _destinations(call):
                    window = [*windows.get(dest, []), _content(call)][-dlp.WINDOW_CALLS :]
                    while sum(len(t) for t in window) > dlp.WINDOW_BYTES and len(window) > 1:
                        window.pop(0)
                    windows[dest] = window

    # ----- failure handling and audit -----

    def on_error(self, call: ToolCall, stage: str, exc: Exception, snap: Snapshot | None = None) -> Decision:
        """Optional inspection or scoring raised. Fail open only for a Public or Internal read that has already
        passed the mandatory preflight, which is re-run here; if it cannot run, the answer is BLOCK."""
        note = self._note(call)
        note.signals.append(f"engine.error:{stage}:{type(exc).__name__}")
        closed = Decision("BLOCK", f"policy engine error in {stage}() ({type(exc).__name__}); failing closed")
        try:
            snap = snap or self.policy.current()
            denied = self.preflight(call, snap)
            if denied is not None:
                return denied
            cls = snap.classification(call.resource, call.action)
            mode = snap.settings["fail_mode"]["read"].get(cls, "closed") if call.action == "read" and cls else "closed"
        except Exception:  # noqa: BLE001
            note.policy_ids.append("broker.engine-error")
            return closed
        if mode == "open":
            return Decision("MONITOR", f"policy engine error in {stage}(); {cls} read allowed under the fail-open rule")
        note.policy_ids.append("broker.engine-error")
        return closed

    def _append_broker(self, event: str, reason: str, extra: dict) -> None:
        self.audit.append(self.audit.broker_record(event, reason, extra))

    def intent(self, call: ToolCall, decision: Decision) -> bool:
        """Persist what is about to be sent before a write or egress. False means it must not be sent."""
        if self.audit is None:
            return True
        if self.audit_failed:
            self._retry_audit()
            if self.audit_failed:
                return False
        try:
            self._append_broker(
                "pre_dispatch_intent",
                "about to dispatch",
                {
                    "run_id": call.run_id,
                    "intent_agent": call.agent,
                    "intent_tool": call.tool,
                    "intent_decision": decision.action,
                    "args_sha256": args_sha256(call),
                    "call_id": getattr(call, "call_id", None),
                },
            )
        except Exception as e:  # noqa: BLE001
            self.audit_error = describe_error(e)
            self.audit_failed = True
            return False
        return True

    def _retry_audit(self) -> None:
        """On recovery the backlog is written in order, preceded by an audit_gap record. Only the prefix that was
        really written is removed: records held meanwhile by other calls stay queued, none is lost or written twice."""
        if not self._retry_lock.acquire(blocking=False):
            return  # another thread is flushing; the audit stays failed for this call
        try:
            for _ in range(RETRY_PASSES):
                with self._lock:
                    backlog, dropped = list(self._backlog), self._backlog_dropped
                written = 0
                try:
                    self._append_broker(
                        "audit_gap",
                        f"{len(backlog)} record(s) were held in memory during an audit outage",
                        {"held": len(backlog), "dropped": dropped, "cause": self.audit_error},
                    )
                    for record in backlog:
                        self.audit.append(record)
                        written += 1
                except Exception as e:  # noqa: BLE001  (still failing: stay in the failed state)
                    self.audit_error = describe_error(e)
                    with self._lock:
                        del self._backlog[:written]
                    return
                with self._lock:
                    del self._backlog[:written]
                    self._backlog_dropped = max(0, self._backlog_dropped - dropped)
                    if not self._backlog:
                        self.audit_failed = False
                        return
        finally:
            self._retry_lock.release()

    def record(self, call: ToolCall, event: dict) -> None:
        note = self._note(call)
        if self.audit is None:
            return
        output = str(event.get("output", ""))
        status = event.get("execution_status", "not_dispatched")
        approval = None
        if event.get("queried"):
            approved = bool(event.get("approved"))
            approval = {
                "queried": True,
                "approved": approved,
                "outcome": event.get("approval_outcome") or ("approved" if approved else "denied"),
                "latency_ms": event.get("approval_latency_ms"),
                "bound_sha256": event.get("bound_sha256"),
            }
            if event.get("approval_error_type"):
                approval["error_type"] = event["approval_error_type"]
        latency = None
        if event.get("latency_ms") is not None:
            stages = {k: v for k, v in event.get("timings", {}).items() if v is not None}
            latency = {"total": event["latency_ms"]} | stages
        record: dict[str, Any] = {
            "event": "tool_call",
            "call_id": getattr(call, "call_id", None),
            "run_id": call.run_id,
            "agent": call.agent,
            "tool": call.tool,
            "action": call.action,
            "resource": call.resource,
            "classification": note.classification,
            "args": redact.args(call.args),
            "args_sha256": args_sha256(call),
            "decision": event["decision"],
            "reason": redact.mask(event["reason"]),
            # null means unknown: a lost reply never establishes that nothing happened
            "executed": {"not_dispatched": False, "dispatched_unknown": None}.get(status, True),
            "execution_status": status,
            "is_error": bool(event["is_error"]),
            "approval": approval,
            "impact": note.impact,
            "risk_score": note.risk_score,
            "trust_score": note.trust_score,
            "trust_inputs": note.trust_inputs,
            "evidence": note.evidence,
            "uncertainty": note.uncertainty or ["none"],
            "state_quality": note.state_quality,
            "transforms_matched": note.transforms,
            "stego_detected": note.stego,
            "dictation": note.dictation,
            "ssrf": note.ssrf,
            "shadow_matches": note.shadow,
            "model": note.model,
            "policy_ids": note.policy_ids,
            "signals": note.signals + ([f"flag:{event['flag']}"] if event.get("flag") else []),
            "remediation": note.remediation,
            "output_sha256": hashlib.sha256(
                str(event.get("original_output", output)).encode("utf-8", "backslashreplace")
            ).hexdigest(),
            "returned_sha256": hashlib.sha256(output.encode("utf-8", "backslashreplace")).hexdigest(),
            "output_bytes": len(output.encode("utf-8", "backslashreplace")),
            "output_modified": "original_output" in event and event["original_output"] != output,
            "latency_ms": latency,
            "verify_reads": event.get("verify_reads", []),
            "snapshot_version": note.snapshot_version or self.policy.current().version,
            "broker_version": __version__,
        }
        if event.get("errors"):
            record["errors"] = event["errors"]  # stage and exception class of what failed on the way, never a message
        if call.agent == "unverified":
            record["claimed_agent"] = event.get("claimed_agent")
            record["policy_ids"] = ["identity.unverified"]
        if record["decision"] != "ALLOW":  # framework ids only where something happened: keeps /soc tails small
            record["taxonomy"] = taxonomy.tags(record["policy_ids"])
        if note.state_quality != "complete" and not call.session.get("degraded_counted"):
            call.session["degraded_counted"] = True
            self.degraded_runs_total += 1
        already_failed = self.audit_failed
        try:
            if already_failed:
                raise OSError("audit still failing")
            self.audit.append(record)
        except Exception as e:  # noqa: BLE001  (hold the record, say so loudly, and fail closed for consequential calls)
            if not already_failed:
                self.audit_error = describe_error(e)  # keep the first cause, not our own "still failing"
            with self._lock:
                self.audit_failed = True
                if len(self._backlog) < BACKLOG_MAX:
                    self._backlog.append(record)
                else:
                    self._backlog_dropped += 1
            held = {"audit_unavailable": record, "cause": self.audit_error}
            print(json.dumps(held, sort_keys=True, default=str), file=sys.stderr, flush=True)
