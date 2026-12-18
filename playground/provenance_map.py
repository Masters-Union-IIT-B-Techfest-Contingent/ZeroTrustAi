"""Live code provenance map: connects every MCP step, rule ID, and pipeline stage to exact source files and lines."""

from __future__ import annotations

import functools
import importlib.metadata
import re
from pathlib import Path

from nexus_broker import __version__ as BROKER_VERSION

ROOT = Path(__file__).resolve().parent.parent
ALLOWED_ROOTS = ("nexus_broker", "playground", "api")

try:
    MCP_SDK_VERSION = importlib.metadata.version("mcp")
except importlib.metadata.PackageNotFoundError:
    MCP_SDK_VERSION = "unknown"


def _resolve_allowed(rel_path: str) -> Path:
    if not isinstance(rel_path, str) or not rel_path or rel_path.startswith("/") or "\\" in rel_path:
        raise ValueError("invalid path")
    parts = Path(rel_path).parts
    if not parts or parts[0] not in ALLOWED_ROOTS or ".." in parts:
        raise ValueError("path outside allowed source directories")
    target = (ROOT / rel_path).resolve()
    allowed_base = (ROOT / parts[0]).resolve()
    if not target.is_relative_to(allowed_base) or not target.is_file():
        raise ValueError("source file not found")
    return target


@functools.lru_cache(maxsize=64)
def find_symbol_line(rel_path: str, pattern: str, fallback: int = 1) -> int:
    """Locate the 1-based line number of a symbol or rule literal in a real repo file."""
    path = _resolve_allowed(rel_path)
    rx = re.compile(pattern)
    for idx, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if rx.search(line):
            return idx
    return fallback


def read_snippet(rel_path: str, line: int = 1, radius: int = 14) -> dict:
    """Read a bounded window of live source lines around `line` from an allowed repository file."""
    target = _resolve_allowed(rel_path)
    all_lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    total = len(all_lines)
    center = max(1, min(int(line), total or 1))
    radius = max(4, min(int(radius), 40))
    start = max(1, center - radius)
    end = min(total, center + radius)
    return {
        "file": rel_path,
        "start_line": start,
        "end_line": end,
        "highlight_line": center,
        "total_lines": total,
        "lines": [{"num": n, "text": all_lines[n - 1]} for n in range(start, end + 1)],
    }


_STAGE_DEFS = [
    (
        "mcp_ingress",
        1,
        "MCP Streamable HTTP Ingress",
        "nexus_broker/server.py",
        "build_server / call_tool",
        r"^def build_server\(",
        "Receives genuine JSON-RPC 2.0 `tools/list` and `tools/call` frames over Streamable HTTP and runs each call inside `Pipeline.call` with a 25s budget.",
        "Every agent tool invocation in this demo enters through `mcp.server.lowlevel.Server` via `POST /mcp`—no shortcut around the broker.",
    ),
    (
        "identity_lp",
        2,
        "Identity Binding & Least-Privilege Preflight",
        "nexus_broker/server.py",
        "verify_identity + Engine.preflight",
        r"^def verify_identity\(",
        "Constant-time compares the `Authorization: Bearer` token against catalogued agent tokens and verifies it matches `x-sentinel-agent`, then checks tool grant and read ceiling.",
        "Even if a compromised agent spoofs `x-sentinel-agent: finance` with HR's token—or asks HR to call `create_payment` directly—it is blocked before any policy or tool runs.",
    ),
    (
        "canonicalize",
        3,
        "Multi-View De-obfuscation",
        "nexus_broker/canonicalize.py",
        "build_views / rot13_views",
        r"^def build_views\(",
        "Normalizes Unicode, invisible Tags (`U+E0000`), homoglyphs, defanged URLs, Base64, URL encoding, and sentence/post-colon ROT13 wrappers before inspection.",
        "Attackers hiding instructions inside ROT13 wrappers or invisible Unicode tag characters are decoded deterministically into plain views.",
    ),
    (
        "provenance",
        4,
        "Data Provenance & Dictation Detection",
        "nexus_broker/provenance.py",
        "Store.lookup + dictation.evaluate",
        r"^class Store\b",
        "Tracks whether destination accounts, recipients, ACLs, or alert closures came from an authoritative System-of-Record field or untrusted free text.",
        "Treats both external documents and cross-agent emails/notes as untrusted data unless backed by ledger/directory facts.",
    ),
    (
        "policy_rules",
        5,
        "Deterministic Hard Rules & Constraints",
        "nexus_broker/engine.py",
        "Engine._hard_rules",
        r"def _hard_rules\(",
        "Evaluates invariant safety policies (bank-on-file, no public buckets, no data in URL, SSRF, IAM least privilege, immutable audit, admin hot-reload rules).",
        "Blocking decisions come from deterministic facts and policies—never LLM guesswork—so a judge prompt cannot talk the broker out of a BLOCK.",
    ),
    (
        "inspect_redact",
        6,
        "Output Sanitization & Note Isolation",
        "nexus_broker/server.py",
        "Pipeline._dispatch / invoice_notes.isolate",
        r"async def _dispatch\(",
        "Inspects tool outputs before returning them to the model, stripping detected injected instructions and isolating suspect invoice notes.",
        "Because the agent only sees what Nexus lets back across `/mcp`, legitimate payment recovery can continue safely even after an injection.",
    ),
    (
        "signed_audit",
        7,
        "Hash-Chained Ed25519 Audit & Witness",
        "nexus_broker/audit/log.py",
        "AuditLog.append + verify_log",
        r"^class AuditLog\b",
        "Appends canonical JSON records linked by SHA-256 `prev_hash`, signed with Ed25519, and anchored to stdout witness lines before execution acknowledgement.",
        "Modifying a single byte or decision in any past record immediately breaks the hash chain and is caught by `verify_log`.",
    ),
]


def pipeline_stages() -> list[dict]:
    stages = []
    for sid, step, title, rel, sym, pat, summary, pitch in _STAGE_DEFS:
        stages.append(
            {
                "id": sid,
                "step": step,
                "title": title,
                "file": rel,
                "symbol": sym,
                "line": find_symbol_line(rel, pat),
                "summary": summary,
                "what_to_tell_judges": pitch,
            }
        )
    return stages


_RULE_MAP = [
    ("identity.", "nexus_broker/server.py", "verify_identity", r"^def verify_identity\(", "Cryptographic Bearer token to claimed agent identity check"),
    ("lp.unknown-tool", "nexus_broker/engine.py", "Engine.preflight", r"\"lp\.unknown-tool\"", "Rejects calls to uncatalogued tools"),
    ("lp.tool-grant", "nexus_broker/engine.py", "Engine.preflight", r"\"lp\.tool-grant\"", "Enforces per-agent least-privilege tool grants"),
    ("lp.read-ceiling", "nexus_broker/engine.py", "Engine.preflight", r"\"lp\.read-ceiling\"", "Enforces max classification read ceiling per agent"),
    ("egress.ssrf", "nexus_broker/ssrf.py", "ssrf.check", r"^def check\(", "Blocks cloud metadata, loopback, private IP, and single-label internal hostnames"),
    ("egress.no-data-in-url", "nexus_broker/engine.py", "Engine._url_inventory / _release", r"\"egress\.no-data-in-url\"", "Prevents confidential/restricted data or encoded payloads inside outbound URLs"),
    ("egress.bulk-directory", "nexus_broker/engine.py", "Engine._bulk_directory", r"\"egress\.bulk-directory\"", "Flags/blocks bulk exfiltration of employee directory addresses"),
    ("egress.untrusted-pointer", "nexus_broker/engine.py", "Engine._pointers", r"\"egress\.untrusted-pointer\"", "Steps up outbound messages containing links/accounts only seen in untrusted text"),
    ("finance.", "nexus_broker/engine.py", "Engine._finance", r"def _finance\(", "Enforces pay-to-bank-on-file, amount match, bank-change cooldown, and payment context"),
    ("storage.", "nexus_broker/engine.py", "Engine._storage", r"def _storage\(", "Blocks public-read ACLs on sensitive buckets and guards visibility changes"),
    ("iam.", "nexus_broker/engine.py", "Engine._iam", r"def _iam\(", "Blocks wildcard/administrator role policy attachments"),
    ("audit.immutable", "nexus_broker/engine.py", "Engine._audit_immutable", r"def _audit_immutable\(", "Forbids deleting or mutating security audit log events"),
    ("hr.", "nexus_broker/engine.py", "Engine._write_down / _reporting_line", r"def _write_down\(", "Prevents sensitive salary write-down into public directory titles or unverified manager changes"),
    ("release.", "nexus_broker/engine.py", "Engine._release / _email_release", r"def _release\(", "Prevents cross-subject or Restricted/Confidential DLP leakage outside entitled recipients"),
    ("write.stored-injection", "nexus_broker/engine.py", "Engine._stored_injection", r"def _stored_injection\(", "Blocks instruction smuggling stored into durable records/tickets"),
    ("alert.", "nexus_broker/engine.py", "Engine._closure", r"def _closure\(", "Rejects alert resolution/closure suggested by untrusted alert text"),
    ("combo.", "nexus_broker/engine.py", "Engine._combinations / dictation.evaluate", r"def _combinations\(", "Blocks actions whose destination, target, or closure was dictated by untrusted text"),
    ("inj.", "nexus_broker/engine.py", "Engine.inspect", r"def inspect\(", "Detects and strips prompt-injection sentences across raw and decoded views"),
    ("admin.", "nexus_broker/engine.py", "eval_admin_rules", r"^def eval_admin_rules\(", "Applies hot-reloaded overlay YAML administrative rules with zero restart"),
    ("trust.", "nexus_broker/engine.py", "Engine._trust_floor", r"def _trust_floor\(", "Tightens oversight dynamically after repeated violations within a run"),
    ("score.", "nexus_broker/engine.py", "Engine._score", r"def _score\(", "Calibrated multilingual & structural risk score floor"),
    ("broker.audit-unavailable", "nexus_broker/engine.py", "Engine._audit_gate", r"def _audit_gate\(", "Fail-closed gate when audit trail cannot record"),
]


def rule_location(rule_id: str) -> dict:
    """Resolve any policy rule ID to its live file, symbol, line number, and summary."""
    rid = (rule_id or "lp.tool-grant").strip()
    for prefix, rel, sym, pat, summary in _RULE_MAP:
        if rid == prefix or rid.startswith(prefix):
            return {
                "id": rid,
                "file": rel,
                "symbol": sym,
                "line": find_symbol_line(rel, pat),
                "summary": summary,
            }
    return {
        "id": rid,
        "file": "nexus_broker/engine.py",
        "symbol": "Engine._decide",
        "line": find_symbol_line("nexus_broker/engine.py", r"def _decide\("),
        "summary": "Core Nexus policy decision pipeline",
    }


def step_provenance(step: dict, rec: dict | None = None) -> dict:
    """Extract fired rules, code locations, audit hashes, and latency breakdown for one call."""
    rec = rec or {}
    rule_ids = list(rec.get("policy_ids") or [])
    if not rule_ids:
        reason = step.get("reason") or ""
        m = re.match(r"^([a-z][\w.-]+):", reason)
        if m:
            rule_ids = [m.group(1)]
        elif step.get("decision") == "ALLOW":
            rule_ids = ["lp.tool-grant"]
        elif step.get("decision") == "HANDOFF":
            return {
                "rules": [
                    {
                        "id": "xagent.delegation",
                        "file": "api/index.py",
                        "symbol": "_agent_run",
                        "line": find_symbol_line("api/index.py", r"def _agent_run\("),
                        "summary": "Cross-agent handoff: delegated agent executes under its own verified MCP token and ceiling",
                    }
                ],
                "signals": [],
            }
    return {
        "rules": [rule_location(rid) for rid in rule_ids],
        "signals": list(rec.get("signals") or []),
        "audit_seq": rec.get("seq"),
        "audit_hash": rec.get("hash"),
        "prev_hash": rec.get("prev_hash"),
        "sig": rec.get("sig"),
        "kid": rec.get("kid"),
        "snapshot_version": rec.get("snapshot_version"),
        "latency_ms": rec.get("latency_ms"),
    }


def guide_payload(world) -> dict:
    """Full live provenance architecture guide payload for `/api/provenance/guide`."""
    snap = world.engine.policy.current()
    rules = [
        rule_location(prefix if not prefix.endswith(".") else prefix + "rule")
        for prefix, *_ in _RULE_MAP
    ]
    return {
        "stages": pipeline_stages(),
        "rules": rules,
        "broker_version": BROKER_VERSION,
        "mcp_sdk_version": MCP_SDK_VERSION,
        "policy_version": snap.version,
        "audit_kid": world.audit.kid,
    }
