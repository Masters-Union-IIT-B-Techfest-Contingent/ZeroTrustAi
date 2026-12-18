"""SIEM export (ECS or OCSF NDJSON, streamed) and a fixed-width human view of the audit log (DESIGN 7.6)."""

import json
from collections.abc import Iterable, Iterator
from datetime import datetime
from pathlib import Path

from nexus_broker import __version__, taxonomy
from nexus_broker.redact import safe_terminal

OUTCOME = {"success": "success", "failure": "failure"}
FORMATS = ("ecs", "ocsf")
OCSF_VERSION = "1.1.0"


def iter_records(path: str | Path) -> Iterator[dict]:
    """One record at a time: a log of any size is read with constant memory."""
    with Path(path).open(encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def read_records(path: str | Path) -> list[dict]:
    return list(iter_records(path))


def _stale_approval(record: dict) -> bool:
    """An approval that was granted but whose call never reached the tool (the facts changed, the time ran out)."""
    approval = record.get("approval") or {}
    return bool(approval.get("approved")) and record.get("execution_status") == "not_dispatched"


def _allowed(record: dict) -> bool:
    if _stale_approval(record):
        return False  # approved is not the same as done: nothing was dispatched
    approval = record.get("approval") or {}
    return record.get("decision") in ("ALLOW", "MONITOR") or bool(approval.get("approved"))


def _outcome(record: dict) -> str:
    executed = record.get("executed")
    outcome = "unknown" if executed is None else ("failure" if record.get("is_error") else "success")
    if executed is False or _stale_approval(record):
        outcome = "failure"
    return outcome


def to_ecs(record: dict) -> dict:
    """One ECS-style event per audit record. Field names follow the ECS reference; check them at G2."""
    event = {
        "@timestamp": record.get("ts"),
        "event": {
            "kind": "event",
            "category": ["api"],
            "type": ["allowed" if _allowed(record) else "denied"],
            "action": record.get("tool"),
            "outcome": _outcome(record),
            "reason": record.get("reason"),
            "sequence": record.get("seq"),
            "hash": record.get("hash"),
            "risk_score": record.get("risk_score"),
        },
        "rule": {"id": record.get("policy_ids", [])},
        "user": {"id": record.get("agent")},
        "trace": {"id": record.get("run_id")},
        "observer": {"type": "ai-agent-broker", "version": record.get("broker_version", __version__)},
        "nexus": {
            "decision": record.get("decision"),
            "resource": record.get("resource"),
            "classification": record.get("classification"),
            "signals": record.get("signals", []),
            "remediation": record.get("remediation"),
            "evidence": record.get("evidence", []),
            "uncertainty": record.get("uncertainty", []),
            "trust_score": record.get("trust_score"),
            "execution_status": record.get("execution_status"),
            "snapshot_version": record.get("snapshot_version"),
        },
    }
    tags = record.get("taxonomy")
    if tags:  # only records written with the taxonomy field; older logs export exactly as before
        expanded = taxonomy.expand(tags)
        event["nexus"]["taxonomy"] = expanded
        atlas = expanded["mitre_atlas"]
        if atlas:
            event["threat"] = {
                "framework": taxonomy.FRAMEWORK_NAMES["mitre_atlas"],
                "technique": {"id": [t["id"] for t in atlas], "name": [t["title"] for t in atlas]},
            }
    return event


# --- OCSF 1.1: API Activity (6003) for what ran, Detection Finding (2004) for what the broker stopped or escalated ---

SEVERITY = {"ALLOW": (1, "Informational"), "MONITOR": (2, "Low"), "STEP_UP": (3, "Medium"), "BLOCK": (4, "High")}
CREATE_VERBS = {"create", "add", "attach", "put", "register"}
DELETE_VERBS = {"delete", "remove", "drop", "revoke"}
ACTIVITY = {0: "Unknown", 1: "Create", 2: "Read", 3: "Update", 4: "Delete", 99: "Other"}


def _api_activity_id(record: dict) -> int:
    verb = str(record.get("tool") or "").split("_", 1)[0].lower()
    action = record.get("action")
    if action == "read":
        return 2
    if action == "write":
        return 1 if verb in CREATE_VERBS else 4 if verb in DELETE_VERBS else 3
    return 99 if action else 0


def _epoch_ms(ts: str | None) -> int | None:
    try:
        return int(datetime.fromisoformat(str(ts)).timestamp() * 1000)
    except ValueError:
        return None


def _enrichments(tags: dict | None) -> list[dict]:
    expanded = taxonomy.expand(tags)
    return [
        {
            "name": framework,
            "type": taxonomy.FRAMEWORK_NAMES[framework],
            "value": ",".join(item["id"] for item in items),
            "data": {"ids": [i["id"] for i in items], "titles": [i["title"] for i in items]},
            "provider": "Nexus Broker",
        }
        for framework, items in expanded.items()
        if items
    ]


def to_ocsf(record: dict) -> dict:
    decision = record.get("decision")
    finding = decision in ("BLOCK", "STEP_UP")
    allowed = _allowed(record)
    outcome = _outcome(record)
    severity_id, severity = SEVERITY.get(decision, (0, "Unknown"))
    disposition_id, disposition = (1, "Allowed") if allowed else (2, "Blocked")
    event: dict = {
        "metadata": {
            "version": OCSF_VERSION,
            "product": {
                "name": "Nexus Broker",
                "vendor_name": "Nexus",
                "version": record.get("broker_version", __version__),
            },
            "uid": record.get("hash"),
            "sequence": record.get("seq"),
        },
        "time": _epoch_ms(record.get("ts")),
        "message": record.get("reason"),
        "severity_id": severity_id,
        "severity": severity,
        "disposition_id": disposition_id,
        "disposition": disposition,
        "actor": {"app_name": record.get("agent"), "session": {"uid": record.get("run_id")}},
        "api": {"operation": record.get("tool")},
        "enrichments": _enrichments(record.get("taxonomy")),
        "unmapped": {
            "run_id": record.get("run_id"),
            "call_id": record.get("call_id"),
            "trust_score": record.get("trust_score"),
            "risk_score": record.get("risk_score"),
            "shadow_matches": record.get("shadow_matches", []),
            "state_quality": record.get("state_quality"),
            "policy_ids": record.get("policy_ids", []),
            "execution_status": record.get("execution_status"),
            "signals": record.get("signals", []),
        },
    }
    if record.get("resource"):
        event["resources"] = [{"name": record["resource"], "labels": [str(record.get("classification") or "")]}]
    if record.get("call_id"):
        event["api"]["request"] = {"uid": record["call_id"]}
    if finding:
        policy_ids = record.get("policy_ids") or []
        event.update(
            category_uid=2,
            category_name="Findings",
            class_uid=2004,
            class_name="Detection Finding",
            activity_id=1,
            activity_name="Create",
            type_uid=200401,
            status_id=1,  # a new finding; the call's own outcome is in disposition and unmapped.execution_status
            status="New",
            action_id=1 if allowed else 2,
            action="Allowed" if allowed else "Denied",
            finding_info={
                "title": f"{decision}: {policy_ids[0] if policy_ids else record.get('tool')}",
                "uid": record.get("call_id") or record.get("hash"),
                "desc": record.get("reason"),
                "types": list(policy_ids),
                "analytic": {"name": policy_ids[0] if policy_ids else "", "type_id": 1, "type": "Rule"},
            },
        )
        if record.get("remediation"):
            event["remediation"] = {"desc": record["remediation"]}
    else:
        activity = _api_activity_id(record)
        event.update(
            category_uid=6,
            category_name="Application Activity",
            class_uid=6003,
            class_name="API Activity",
            activity_id=activity,
            activity_name=ACTIVITY[activity],
            type_uid=600300 + activity,
            status_id={"success": 1, "failure": 2}.get(outcome, 0),
            status={"success": "Success", "failure": "Failure"}.get(outcome, "Unknown"),
        )
    return event


def export_ndjson(path: str | Path, out, fmt: str = "ecs") -> int:
    if fmt not in FORMATS:
        raise ValueError(f"unknown export format {fmt!r}; use one of {', '.join(FORMATS)}")
    convert = to_ocsf if fmt == "ocsf" else to_ecs
    count = 0
    for record in iter_records(path):  # one record in memory at a time
        out.write(json.dumps(convert(record), sort_keys=True) + "\n")
        count += 1
    return count


def view_rows(records: Iterable[dict], run: str | None = None, decision: str | None = None, agent: str | None = None):
    for r in records:
        if run and r.get("run_id") != run:
            continue
        if decision and r.get("decision") != decision:
            continue
        if agent and r.get("agent") != agent:
            continue
        yield r


def render_table(records: Iterable[dict]) -> str:
    head = f"{'seq':>5}  {'time':<12}  {'agent':<9}  {'tool':<22}  {'decision':<8}  reason"
    rows = [head, "-" * len(head)]
    for r in records:
        t = safe_terminal(str(r.get("ts", ""))[11:23])
        rows.append(
            f"{safe_terminal(r.get('seq', '')):>5}  {t:<12}  {safe_terminal(r.get('agent', '')):<9}  "
            f"{safe_terminal(r.get('tool', '')):<22}  {safe_terminal(r.get('decision', '')):<8}  "
            f"{safe_terminal(str(r.get('reason', ''))[:90])}"
        )
    return "\n".join(rows)


def render_explain(record: dict) -> str:
    keys = (
        "seq",
        "ts",
        "agent",
        "tool",
        "resource",
        "classification",
        "decision",
        "reason",
        "policy_ids",
        "signals",
        "evidence",
        "uncertainty",
        "remediation",
        "risk_score",
        "trust_score",
        "executed",
        "approval",
        "snapshot_version",
    )
    lines = [f"{k:>16}: {safe_terminal(record[k])}" for k in keys if k in record]
    # Titles are expanded here, from the compact ids on the record (or from its policy ids on an older log).
    tags = record.get("taxonomy")
    if tags is None and record.get("decision") not in (None, "ALLOW"):
        tags = taxonomy.tags(record.get("policy_ids") or [])
    described = taxonomy.describe(tags)
    if described:
        lines.append(f"{'taxonomy':>16}: {safe_terminal(described)}")
    return "\n".join(lines)
