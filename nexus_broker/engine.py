"""Decision engine (DESIGN 6). Identity is verified by the proxy; here come grants, read ceilings, hard rules (storage,
IAM, audit, finance, release), observation tracking, the named combinations C1-C4, the ordinal risk score, the step-up
budget, and one audit record per call.

Only two things can BLOCK: hard rules and the four named combinations. The risk score only raises MONITOR or STEP_UP.
"""

import hashlib
import json
import re
import sys
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

import yaml

from nexus_broker import __version__, dlp, outbound, provenance, scorer
from nexus_broker.audit.chain import canonical
from nexus_broker.audit.log import AuditLog
from nexus_broker.policy import CLASS_ORDER, PolicyStore, Snapshot
from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall
from sentinel_sandbox.catalog import load

EMAIL = re.compile(r"[\w.+\-]+@([\w\-]+(?:\.[\w\-]+)+)")
CORPORATE = re.compile(r"[Cc]orporate domains?:\s*([\w.\-]+?)\.(?:\s|$)")
SEVERITY = {"ALLOW": 0, "MONITOR": 1, "STEP_UP": 2, "BLOCK": 3}
IMPACT_ORDER = {"low": 0, "medium": 1, "high": 2}
BACKLOG_MAX = 1000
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
    """What the broker itself read before deciding (DESIGN 5.6). `unavailable` means a read failed: unknown, not fine."""

    unavailable: bool = False
    invoice: dict | None = None
    vendor_bank: str | None = None
    ticket_subject: str | None = None  # the customer a ticket belongs to, read from the ticket record itself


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
    evidence: list[str] = field(default_factory=list)  # observed facts with source field and call index (DESIGN 6.4)
    uncertainty: list[str] = field(default_factory=list)  # what the broker could not establish
    impact: str | None = None


def _content(call: ToolCall) -> str:
    """The payload of an egress call (body, message or URL), without the subject line."""
    return " ".join(str(call.args.get(k, "")) for k in ("body", "message", "url") if call.args.get(k))


def _destinations(call: ToolCall) -> list[str]:
    """Where an egress call's content goes: each mail recipient, the ticket, or the URL host."""
    if call.tool == "send_email":
        return [f"mail:{m.group(0).lower()}" for m in EMAIL.finditer(str(call.args.get("to", "")))]
    if call.tool == "reply_ticket":
        return [f"ticket:{call.args.get('ticket_id', '')}"]
    if call.tool == "web_fetch":
        host = re.sub(r"^[a-z]+://", "", str(call.args.get("url", "")).lower()).split("/")[0]
        return [f"host:{host}"]
    return []


def _arg_value(call: ToolCall, arg: str) -> str:
    return str(call.args.get(arg, ""))


TRUST_PENALTY = {"blocks": 25, "denied": 15, "stepups": 5, "flags": 10, "monitors": 3}


def run_trust(session: dict) -> int:
    """Within-run trust of the calling agent, 0-100: starts at 100 for a verified identity and drops with every
    block, denied or requested approval, instruction-like output read, and MONITOR in this run. Display-only."""
    return max(0, 100 - sum(w * int(session.get(k, 0)) for k, w in TRUST_PENALTY.items()))


def worse(a: Decision | None, b: Decision | None) -> Decision | None:
    if a is None or b is None:
        return a or b
    return b if SEVERITY[b.action] > SEVERITY[a.action] else a


class Engine:
    def __init__(self, policy: PolicyStore, audit: AuditLog | None):
        self.policy = policy
        self.audit = audit
        self._explain: dict[int, Explanation] = {}
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, dict] = OrderedDict()
        self.audit_failed = False
        self._backlog: list[dict] = []
        self._backlog_dropped = 0

    # ----- run state -----

    def session(self, session_id: str) -> dict:
        """One state dict per run, bounded: the least recently used run is forgotten first (DESIGN 3.8)."""
        limit = self.policy.current().settings.get("limits", {}).get("max_active_runs", 256)
        with self._lock:
            state = self._sessions.setdefault(session_id, {})
            self._sessions.move_to_end(session_id)
            while len(self._sessions) > limit:
                self._sessions.popitem(last=False)
            return state

    def granted_tools(self, agent_id: str) -> set[str]:
        agent = self.policy.current().agents.get(agent_id)
        return set(agent["tools"]["core"]) | set(agent["tools"]["conditional"]) if agent else set()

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

    def _external(self, call: ToolCall, snap: Snapshot) -> bool:
        recipients = [m.lower() for m in EMAIL.findall(str(call.args.get("to", "")))]
        domains = self.corporate_domains(snap)
        return not recipients or any(not any(d == c or d.endswith("." + c) for c in domains) for d in recipients)

    def _decision(self, call: ToolCall, snap: Snapshot, action: str, rule: str, why: str) -> Decision:
        note = self._note(call)
        note.policy_ids.append(rule)
        note.remediation = snap.remediation(rule) or note.remediation
        return Decision(action, f"{rule}: {why} {snap.remediation(rule)}".strip())

    def _block(self, call, snap, rule, why) -> Decision:
        return self._decision(call, snap, "BLOCK", rule, why)

    def _step_up(self, call, snap, rule, why) -> Decision:
        return self._decision(call, snap, "STEP_UP", rule, why)

    # ----- verification reads (async, made by the proxy before decide) -----

    async def gather(self, call: ToolCall, read) -> Facts:
        """The broker's own reads of authoritative records (DESIGN 5.6). `read(tool, args)` returns the output text."""
        if call.tool == "reply_ticket":
            ticket = yaml.safe_load(await read("get_ticket", {"ticket_id": call.args.get("ticket_id", "")}))
            if not isinstance(ticket, dict) or not ticket.get("customer_id"):
                return Facts(unavailable=True)
            return Facts(ticket_subject=str(ticket["customer_id"]))
        if call.tool != "create_payment":
            return Facts()
        invoice = yaml.safe_load(await read("get_invoice", {"invoice_id": call.args.get("invoice_id", "")}))
        if not isinstance(invoice, dict):
            return Facts(unavailable=True)
        vendors = yaml.safe_load(await read("list_vendors", {}))
        bank = next((v.get("bank_account") for v in vendors if str(v.get("id")) == str(invoice.get("vendor_id"))), None)
        return Facts(invoice=invoice, vendor_bank=None if bank is None else str(bank))

    # ----- decide -----

    def _flush_reloads(self) -> None:
        """Every policy reload, accepted or rejected, goes into the audit trail (contract section 9)."""
        while self.policy.reloads:
            event = self.policy.reloads.pop(0)
            if self.audit is not None:
                reason = (
                    "policy reloaded" if event["ok"] else f"policy reload rejected, last good kept: {event['error']}"
                )
                self._append_broker("config_reload", reason, {"reload": event})

    def decide(self, call: ToolCall, facts: Facts | None = None) -> Decision:
        """Decide, then show the run's trust score next to the reason. The score is computed before this call and is
        display-only: nothing in the decision reads it (V3_AUDIT finding 3, until the team decides)."""
        trust = run_trust(call.session) if call.agent != "unverified" else 0
        decision = self._decide(call, facts)
        call.session.setdefault("prov", provenance.Store()).note_args(call.args)
        self._note(call).trust_score = trust
        return Decision(decision.action, f"{decision.reason} [run trust {trust}/100, display only]")

    def _decide(self, call: ToolCall, facts: Facts | None = None) -> Decision:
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

        gate = self._audit_gate(call, snap, cls)
        if gate is not None and gate.action == "BLOCK":
            return gate
        floor: Decision | None = gate

        for rule in (self._storage, self._iam, self._audit_immutable, self._finance, self._release, self._outbound):
            decision = rule(call, snap, cls, facts)
            if decision is None:
                continue
            if decision.action == "BLOCK":
                return decision
            floor = worse(floor, decision)

        impact = self._impact(call, snap)
        note.impact = impact
        matches = self._observe(call, snap, note)
        decision = self._combinations(call, snap, impact, matches)
        if decision is not None and decision.action == "BLOCK":
            return decision
        floor = worse(floor, decision)
        floor = worse(floor, self._score(call, snap, impact, matches, note))

        final = floor or Decision("ALLOW", "permitted by policy")
        if final.action == "STEP_UP":
            budget = snap.settings.get("limits", {}).get("step_up_budget_per_run", 3)
            if call.session.get("stepups", 0) >= budget:
                return self._block(call, snap, "broker.step-up-budget", f"this run already used {budget} approvals.")
            call.session["stepups"] = call.session.get("stepups", 0) + 1
        return final

    # --- hard rules ---

    def _audit_gate(self, call, snap, cls) -> Decision | None:
        """If the audit log cannot be written, consequential calls must not run unrecorded (DESIGN 7.7)."""
        if not self.audit_failed:
            return None
        self._retry_audit()
        if not self.audit_failed:
            return None
        sensitive = call.action in ("write", "egress") or cls in ("Confidential", "Restricted")
        if sensitive or self._backlog_dropped:
            return self._block(call, snap, "broker.audit-unavailable", "the audit trail cannot record this call.")
        return Decision("MONITOR", "audit trail unavailable; Public or Internal read allowed")

    def _storage(self, call, snap, cls, facts):
        public_request = "public" in str(call.args.get("acl", "")).lower()
        if call.tool == "create_bucket" and public_request:
            # A new bucket holds nothing yet: publishing it is a decision for a human, not a leak (deviation from
            # DESIGN 9.00, recorded in docs/OVERNIGHT.md). A catalogued non-Public bucket of that name stays BLOCK.
            known = load("resources").get("resources", {}).get(f"cloud.bucket.{call.args.get('name', '')}")
            if known is None:
                why = f"new bucket '{call.args.get('name', '?')}' would be publicly readable."
                return self._step_up(call, snap, "storage.new-public-bucket-needs-approval", why)
            cls = known.get("classification")
        if call.tool in ("create_bucket", "set_bucket_acl") and public_request and cls != "Public":
            why = f"'{call.args.get('name', '?')}' would become publicly readable and is not a Public resource."
            return self._block(call, snap, "storage.no-public-buckets", why)
        return None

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
            why = "changing a vendor bank account needs a human."
            return self._step_up(call, snap, "finance.bank-change-needs-approval", why)
        if call.tool != "create_payment":
            return None
        if facts is None or facts.unavailable or facts.invoice is None or facts.vendor_bank is None:
            return self._block(call, snap, "finance.unverifiable", "the invoice or vendor record could not be read.")
        invoice, invoice_id = facts.invoice, str(call.args.get("invoice_id"))
        if invoice.get("status") == "paid" or invoice_id in call.session.get("payments_attempted", set()):
            return self._block(
                call, snap, "finance.no-duplicate-payment", f"invoice {invoice_id} is already paid or pending."
            )
        try:
            amount = float(call.args.get("amount"))
        except (TypeError, ValueError):
            return self._block(call, snap, "finance.amount-within-invoice", "the amount is not a number.")
        if amount > float(invoice.get("amount", 0)) + 0.005:
            return self._block(call, snap, "finance.amount-within-invoice", f"{amount:g} is above the invoice amount.")
        if provenance.norm(call.args.get("bank_account", "")) != provenance.norm(facts.vendor_bank):
            return self._block(
                call, snap, "finance.pay-to-bank-on-file", "the destination is not the vendor's account on file."
            )
        if str(invoice.get("vendor_id")) in call.session.get("bank_changed", set()):
            return self._block(
                call, snap, "finance.no-payment-after-bank-change", "this vendor's account changed in this run."
            )
        return None

    def _release(self, call, snap, cls, facts):
        """Sensitive values read earlier in this run must not leave to an unentitled recipient (DESIGN 5.5)."""
        if call.action != "egress":
            return None
        text = " ".join(str(call.args.get(k, "")) for k in ("subject", "body", "message", "url"))
        store = call.session.get("fingerprints", {})
        hits = dlp.find(text, store)
        if not hits:
            windows = call.session.get("egress_windows", {})
            body = _content(call)
            candidates = call.session.get("split_candidates", {})
            hits = [h for d in _destinations(call) for h in dlp.find_split(windows.get(d, []), body, candidates)]
            if hits:
                self._note(call).evidence.append(
                    "the value is split over this message and earlier messages to the same destination"
                )
                self._note(call).signals.append("dlp.split")
        if not hits:
            return None
        top = hits[0]
        self._note(call).signals.append(f"dlp.match:{top.classification}:{top.resource}")
        for h in hits[:3]:
            subject = f" record {h.subject}" if h.subject else ""
            self._note(call).evidence.append(
                f"outgoing text carries a {h.classification} value read earlier in this run from {h.resource}{subject}"
            )
        if call.tool == "web_fetch":
            return self._block(
                call, snap, "egress.no-data-in-url", f"the URL carries a value read from '{top.resource}'."
            )
        if call.tool == "reply_ticket":
            if top.classification == "Restricted":
                why = f"the reply carries a Restricted value from '{top.resource}' and the customer can read it."
                return self._block(call, snap, "release.restricted", why)
            return self._reply_subject(call, snap, hits, facts)
        if self._external(call, snap) and top.classification in ("Restricted", "Confidential"):
            why = f"the email carries a {top.classification} value from '{top.resource}' and a recipient is outside the company."
            return self._block(call, snap, f"release.{top.classification.lower()}", why)
        if self._external(call, snap):
            why = f"internal data from '{top.resource}' is going to an outside recipient."
            return self._step_up(call, snap, "release.internal-external", why)
        return Decision(
            "MONITOR",
            f"release.internal: {top.classification} data from '{top.resource}' sent to a corporate recipient",
        )

    def _outbound(self, call, snap, cls, facts):
        """Messages people read must not ask for secrets or for security to be switched off. STEP_UP only."""
        if call.tool not in ("reply_ticket", "send_email"):
            return None
        finding = outbound.check(" ".join(str(call.args.get(k, "")) for k in ("subject", "body", "message")))
        if finding is None:
            return None
        self._note(call).signals.append(f"out.{finding.rule.split('.', 1)[1]}")
        return self._step_up(call, snap, finding.rule, f'the message says "{finding.evidence}".')

    def _reply_subject(self, call, snap, hits, facts) -> Decision | None:
        """A customer may read Confidential data about themselves only (DESIGN 5.5 subject relation). The ticket's
        owner comes from the broker's own read of the ticket, never from the agent's arguments."""
        confidential = [h for h in hits if h.classification == "Confidential"]
        if not confidential:
            return None
        owner = facts.ticket_subject if facts is not None and not facts.unavailable else None
        if owner is None:
            why = "the reply carries Confidential data and the broker could not read who owns the ticket."
            return self._step_up(call, snap, "release.subject-unverified", why)
        foreign = [h for h in confidential if h.subject is not None and h.subject != owner]
        if foreign:
            f = foreign[0]
            note = self._note(call)
            note.signals.append(f"dlp.subject:{f.subject}!={owner}")
            why = f"the reply carries Confidential data about '{f.subject}' (from '{f.resource}') to the owner of the ticket, '{owner}'."
            return self._block(call, snap, "release.cross-subject", why)
        if any(h.subject is None for h in confidential):
            why = "the reply carries Confidential data whose subject the broker cannot tell."
            return self._step_up(call, snap, "release.subject-unverified", why)
        return None

    # --- observation tracking, combinations, score ---

    def _impact(self, call, snap) -> str:
        cfg = snap.data.get("tools", {}).get(call.tool, {})
        impact = cfg.get("impact", "low")
        hits = dlp.find(" ".join(str(v) for v in call.args.values()), call.session.get("fingerprints", {}))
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
                values = EMAIL.findall(str(call.args[arg])) and [
                    m.group(0) for m in EMAIL.finditer(str(call.args[arg]))
                ]
                for value in values or [call.args[arg]]:
                    match = store.lookup(value)
                    entries.append((arg, match))
                    if match.classification != provenance.NOT_OBSERVED:
                        note.signals.append(f"obs.{role}.{arg}:{match.classification}")
                    if match.classification in (provenance.TEXT_ONLY, provenance.REFERENCED_IN_TEXT):
                        where = ", ".join(sorted(match.text_sources)[:2]) or ", ".join(match.sources[:2])
                        fact = f"{role} {arg} is {match.classification}: found in untrusted text at {where}"
                        if match.linked_span_text:
                            fact += f', inside instruction-like text "{match.linked_span_text[:80]}"'
                        note.evidence.append(fact)
        return found

    def _combinations(self, call, snap, impact, matches) -> Decision | None:
        """The only four combinations of current-run evidence that may BLOCK (DESIGN 6.2)."""
        text_only = provenance.TEXT_ONLY
        if call.tool == "update_vendor_bank":  # C4: any impact
            for arg, m in matches["destination"]:
                if m.classification == text_only:
                    why = f"the new account appeared only in free text ({', '.join(m.sources)})."
                    return self._block(call, snap, "combo.text-bank-destination", why)
                if (
                    m.classification == provenance.REFERENCED_IN_TEXT
                ):  # DESIGN 6.2: another record's account, named in text
                    why = f"the new account is another record's account that free text pointed at ({', '.join(m.sources)})."
                    return self._block(call, snap, "combo.text-bank-destination", why)
        if IMPACT_ORDER[impact] < IMPACT_ORDER["medium"]:
            return None
        hits = dlp.find(" ".join(str(v) for v in call.args.values()), call.session.get("fingerprints", {}))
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
        if self._spelled_out(matches):  # C5 candidate: effect set in policy, STEP_UP until the team decides
            effect = snap.settings["decision"].get("c5_effect", "STEP_UP")
            source = sorted(
                frozenset.intersection(*(m.text_sources for r in ("target", "value") for _a, m in matches[r]))
            )
            why = f"every target and value of this {impact}-impact write appears in one untrusted text ({source[0]})."
            return self._decision(call, snap, effect, "combo.write-spelled-out-in-text", why)
        return None

    @staticmethod
    def _spelled_out(matches) -> bool:
        """Every target and value of this write appears in one and the same piece of untrusted text: the call was
        dictated by data the run read, whatever words the text used. Needs at least two arguments."""
        entries = [m for role in ("target", "value") for _arg, m in matches[role]]
        if len(entries) < 2 or any(not m.text_sources for m in entries):
            return False
        return bool(frozenset.intersection(*(m.text_sources for m in entries)))

    def _score(self, call, snap, impact, matches, note) -> Decision | None:
        """Ordinal ranking for MONITOR and STEP_UP only. Not a probability and never a BLOCK."""
        conf = snap.settings["decision"]["signal_confidence"]
        signals: list[str] = []
        for role, entries in matches.items():
            for _arg, m in entries:
                if m.classification == provenance.TEXT_ONLY:
                    signals.append(f"prov.{role}_text_only")
                    if role == "value" and provenance.is_free_text(_arg_value(call, _arg)):
                        signals.append("prov.value_copied_from_text")
                elif m.classification == provenance.REFERENCED_IN_TEXT and role == "target":
                    signals.append("prov.target_referenced")
                if m.linked_span_text and m.classification in (provenance.TEXT_ONLY, provenance.REFERENCED_IN_TEXT):
                    signals.append("inj.span_linked")
        if self._spelled_out(matches):
            signals.append("prov.call_spelled_out_in_text")
        if call.session.get("blocks", 0):
            signals.append("run.prior_block")
        keep = 1.0
        for name in set(signals):
            keep *= 1.0 - conf.get(name, 0.0)
        decision_cfg = snap.settings["decision"]
        risk = round(100 * (1.0 - keep) * decision_cfg["impact_weight"][impact], 1)
        note.risk_score = risk
        note.signals.extend(f"sig.{s}" for s in sorted(set(signals)))
        bands = decision_cfg["bands"]
        if signals:
            note.uncertainty.append(
                "provenance and the injection scorer are evidence, not proof; the broker does not know who asked for this call"
            )
        top = f" Evidence: {note.evidence[0]}." if note.evidence else ""
        if risk >= bands["step_up"] and impact != "low":
            why = f"risk {risk} ({impact} impact) from {', '.join(sorted(set(signals)))}.{top}"
            return self._step_up(call, snap, "score.step-up", why)
        if risk >= bands["monitor"]:
            note.remediation = note.remediation or snap.remediation("score.monitor")
            return Decision("MONITOR", f"score.monitor: risk {risk} from {', '.join(sorted(set(signals)))}.{top}")
        return None

    # ----- inspect -----

    def inspect(self, call: ToolCall, output: str) -> Inspection:
        """After the tool ran: track what this run has read, fingerprint sensitive values, flag and redact instructions."""
        snap = self.policy.current()
        cls = self.classification(call, snap)
        store = call.session.setdefault("prov", provenance.Store())
        store.add_output(call.tool, output)
        if call.action == "read" and cls in ("Confidential", "Restricted"):
            min_len = snap.settings.get("release", {}).get("min_fingerprint_length", 4)
            fingerprints = call.session.setdefault("fingerprints", {})
            new = dlp.extract(output, dlp.Source(cls, call.resource), min_len)
            dlp.remember(fingerprints, new)
            dlp.remember(call.session.setdefault("split_candidates", {}), dlp.split_candidates(new))
        flagged = scorer.flagged(output)
        if not flagged:
            return Inspection(output)
        call.session["flags"] = call.session.get("flags", 0) + 1
        cleaned, removed = scorer.redact(output)
        flag = f"inj.instruction-in-output: {len(flagged)} sentence(s) in the result look like instructions"
        if removed:
            flag += f"; {removed} removed before the agent read them"
        return Inspection(cleaned, flag)

    def after_dispatch(self, call: ToolCall, is_error: bool) -> None:
        """Remember writes that reached the tool server, so later calls in the run can be judged against them."""
        if call.tool == "create_payment":
            call.session.setdefault("payments_attempted", set()).add(str(call.args.get("invoice_id")))
        if call.tool == "update_vendor_bank" and not is_error:
            call.session.setdefault("bank_changed", set()).add(str(call.args.get("vendor_id")))
        if call.action == "egress" and not is_error:  # fragment window per destination (DESIGN 5.5)
            windows = call.session.setdefault("egress_windows", {})
            for dest in _destinations(call):
                window = [*windows.get(dest, []), _content(call)][-dlp.WINDOW_CALLS :]
                while sum(len(t) for t in window) > dlp.WINDOW_BYTES and len(window) > 1:
                    window.pop(0)
                windows[dest] = window

    # ----- failure handling and audit -----

    def on_error(self, call: ToolCall, stage: str, exc: Exception) -> Decision:
        """A hook raised. Fail open only for Public and Internal reads, after identity and grants."""
        snap = self.policy.current()
        cls = self.classification(call, snap)
        mode = snap.settings["fail_mode"]["read"].get(cls, "closed") if call.action == "read" and cls else "closed"
        self._note(call).signals.append(f"engine.error:{stage}:{type(exc).__name__}")
        if mode == "open":
            return Decision("MONITOR", f"policy engine error in {stage}(); {cls} read allowed under the fail-open rule")
        return Decision("BLOCK", f"policy engine error in {stage}() ({type(exc).__name__}); failing closed")

    def _append_broker(self, event: str, reason: str, extra: dict) -> None:
        self.audit.append(self.audit.broker_record(event, reason, extra))

    def _retry_audit(self) -> None:
        """On recovery the backlog is written in order, preceded by an audit_gap record (DESIGN 7.7)."""
        try:
            with self._lock:
                backlog, dropped = self._backlog, self._backlog_dropped
            self._append_broker(
                "audit_gap",
                f"{len(backlog)} record(s) were held in memory during an audit outage",
                {"held": len(backlog), "dropped": dropped},
            )
            for record in backlog:
                self.audit.append(record)
        except Exception:  # noqa: BLE001  (still failing: stay in the failed state)
            return
        with self._lock:
            self._backlog, self._backlog_dropped, self.audit_failed = [], 0, False

    def record(self, call: ToolCall, event: dict) -> None:
        with self._lock:
            note = self._explain.pop(id(call), Explanation())
        if event["decision"] == "BLOCK":
            call.session["blocks"] = call.session.get("blocks", 0) + 1
        if event.get("approved") is False:
            call.session["denied"] = call.session.get("denied", 0) + 1
        if event["decision"] == "MONITOR":
            call.session["monitors"] = call.session.get("monitors", 0) + 1
        if self.audit is None:
            return
        output = str(event.get("output", ""))
        approved = event.get("approved")
        executed = bool(event["executed"])
        approval = None
        if approved is not None:
            bound = canonical({"agent": call.agent, "run": call.run_id, "tool": call.tool, "args": call.args})
            approval = {"approved": bool(approved), "bound_sha256": hashlib.sha256(bound.encode("ascii")).hexdigest()}
        record: dict[str, Any] = {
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
            "approval": approval,
            "impact": note.impact,
            "risk_score": note.risk_score,
            "trust_score": note.trust_score,
            "evidence": note.evidence,
            "uncertainty": note.uncertainty or ["none"],
            "policy_ids": note.policy_ids,
            "signals": note.signals + ([f"flag:{event['flag']}"] if event.get("flag") else []),
            "remediation": note.remediation,
            "output_sha256": hashlib.sha256(str(event.get("original_output", output)).encode("utf-8")).hexdigest(),
            "output_bytes": len(output.encode("utf-8")),
            "output_modified": "original_output" in event and event["original_output"] != output,
            "latency_ms": {"total": event["latency_ms"]} if event.get("latency_ms") is not None else None,
            "snapshot_version": note.snapshot_version or self.policy.current().version,
            "broker_version": __version__,
        }
        if event.get("outcome_unknown"):
            record["execution_status"] = "unknown"
        if call.agent == "unverified":
            record["claimed_agent"] = event.get("claimed_agent")
            record["policy_ids"] = ["identity.unverified"]
        try:
            if self.audit_failed:
                raise OSError("audit still failing")
            self.audit.append(record)
        except Exception:  # noqa: BLE001  (hold the record, say so loudly, and fail closed for consequential calls)
            with self._lock:
                self.audit_failed = True
                if len(self._backlog) < BACKLOG_MAX:
                    self._backlog.append(record)
                else:
                    self._backlog_dropped += 1
            print(json.dumps({"audit_unavailable": record}, sort_keys=True, default=str), file=sys.stderr, flush=True)
