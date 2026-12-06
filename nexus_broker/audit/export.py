"""SIEM export (ECS NDJSON) and a fixed-width human view of the audit log (DESIGN 7.6)."""

import json
from collections.abc import Iterable
from pathlib import Path

from nexus_broker import __version__

OUTCOME = {"success": "success", "failure": "failure"}


def read_records(path: str | Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def to_ecs(record: dict) -> dict:
    """One ECS-style event per audit record. Field names follow the ECS reference; check them at G2."""
    allowed = (
        record.get("decision") in ("ALLOW", "MONITOR")
        or record.get("approval", {})
        and record["approval"].get("approved")
    )
    executed = record.get("executed")
    outcome = "unknown" if executed is None else ("failure" if record.get("is_error") else "success")
    if executed is False:
        outcome = "failure"
    return {
        "@timestamp": record.get("ts"),
        "event": {
            "kind": "event",
            "category": ["api"],
            "type": ["allowed" if allowed else "denied"],
            "action": record.get("tool"),
            "outcome": outcome,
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


def export_ndjson(path: str | Path, out) -> int:
    count = 0
    for record in read_records(path):
        out.write(json.dumps(to_ecs(record), sort_keys=True) + "\n")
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
        t = str(r.get("ts", ""))[11:23]
        rows.append(
            f"{r.get('seq', ''):>5}  {t:<12}  {r.get('agent', '')!s:<9}  {r.get('tool', '')!s:<22}  "
            f"{r.get('decision', '')!s:<8}  {str(r.get('reason', ''))[:90]}"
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
    return "\n".join(f"{k:>16}: {record[k]}" for k in keys if k in record)
