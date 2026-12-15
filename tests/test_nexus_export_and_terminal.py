"""SIEM export (ECS unchanged, OCSF 1.1, streaming, the stale-approval disposition) and terminal-safe output."""

import inspect
import io
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from click.testing import CliRunner

from nexus_broker import cli, redact, taxonomy
from nexus_broker.audit import export
from nexus_broker.audit.export import export_ndjson, iter_records, render_explain, render_table, to_ecs, to_ocsf
from nexus_broker.audit.log import AuditLog

TAX = {"owasp_llm": ["LLM06"], "owasp_agentic": ["ASI02"], "mitre_atlas": ["AML.T0054"]}


def record(**kw) -> dict:
    base = {
        "seq": 7,
        "ts": "2026-12-15T10:00:00.250Z",
        "hash": "ab" * 32,
        "event": "tool_call",
        "run_id": "run-1",
        "agent": "agent-x",
        "tool": "update_thing",
        "action": "write",
        "resource": "res.one",
        "classification": "Confidential",
        "decision": "ALLOW",
        "reason": "permitted by policy",
        "executed": True,
        "execution_status": "executed",
        "is_error": False,
        "approval": None,
        "policy_ids": [],
        "signals": [],
        "risk_score": 0.0,
        "trust_score": 100,
        "state_quality": "complete",
        "broker_version": "1.0",
    }
    return base | kw


# ----- ECS stays exactly as it was -----


def test_ecs_output_for_an_ordinary_record_is_unchanged():
    assert to_ecs(record()) == {
        "@timestamp": "2026-12-15T10:00:00.250Z",
        "event": {
            "kind": "event",
            "category": ["api"],
            "type": ["allowed"],
            "action": "update_thing",
            "outcome": "success",
            "reason": "permitted by policy",
            "sequence": 7,
            "hash": "ab" * 32,
            "risk_score": 0.0,
        },
        "rule": {"id": []},
        "user": {"id": "agent-x"},
        "trace": {"id": "run-1"},
        "observer": {"type": "ai-agent-broker", "version": "1.0"},
        "nexus": {
            "decision": "ALLOW",
            "resource": "res.one",
            "classification": "Confidential",
            "signals": [],
            "remediation": None,
            "evidence": [],
            "uncertainty": [],
            "trust_score": 100,
            "execution_status": "executed",
            "snapshot_version": None,
        },
    }


def test_ecs_keys_and_values_for_blocked_and_allowed():
    e = to_ecs(
        record(decision="BLOCK", executed=False, execution_status="not_dispatched", policy_ids=["lp.tool-grant"])
    )
    assert e["event"]["type"] == ["denied"] and e["event"]["outcome"] == "failure"
    assert e["rule"] == {"id": ["lp.tool-grant"]} and "taxonomy" not in e["nexus"] and "threat" not in e
    assert set(e) == {"@timestamp", "event", "rule", "user", "trace", "observer", "nexus"}
    ok = to_ecs(record(decision="STEP_UP", approval={"queried": True, "approved": True}))
    assert ok["event"]["type"] == ["allowed"] and ok["event"]["outcome"] == "success"


def test_ecs_carries_expanded_taxonomy_when_the_record_has_it():
    e = to_ecs(record(decision="BLOCK", executed=False, taxonomy=TAX))
    assert e["nexus"]["taxonomy"]["owasp_llm"] == [{"id": "LLM06", "title": "Excessive Agency"}]
    assert e["threat"]["technique"]["id"] == ["AML.T0054"]


@pytest.mark.parametrize("fmt", ["ecs", "ocsf"])
def test_stale_approval_is_never_reported_as_allowed(fmt):
    stale = record(
        decision="STEP_UP",
        executed=False,
        execution_status="not_dispatched",
        approval={"queried": True, "approved": True},
        policy_ids=["broker.stale-approval"],
    )
    if fmt == "ecs":
        e = to_ecs(stale)
        assert e["event"]["type"] == ["denied"] and e["event"]["outcome"] == "failure"
    else:
        o = to_ocsf(stale)
        assert o["disposition"] == "Blocked" and o["disposition_id"] == 2 and o["action"] == "Denied"


# ----- OCSF -----


def test_ocsf_api_activity_for_allow_and_monitor():
    o = to_ocsf(record(trust_score=88, risk_score=3.5, shadow_matches=[{"id": "admin.x"}], call_id="c0ffee"))
    assert (o["class_uid"], o["category_uid"], o["activity_id"], o["type_uid"]) == (6003, 6, 3, 600303)
    assert (o["severity_id"], o["status_id"], o["disposition"]) == (1, 1, "Allowed")
    assert o["actor"]["app_name"] == "agent-x" and o["api"]["operation"] == "update_thing"
    assert o["api"]["request"] == {"uid": "c0ffee"} and o["metadata"]["version"] == "1.1.0"
    assert o["time"] == int(datetime(2026, 12, 15, 10, 0, 0, 250000, tzinfo=UTC).timestamp() * 1000)
    assert o["unmapped"] == {
        "run_id": "run-1",
        "call_id": "c0ffee",
        "trust_score": 88,
        "risk_score": 3.5,
        "shadow_matches": [{"id": "admin.x"}],
        "state_quality": "complete",
        "policy_ids": [],
        "execution_status": "executed",
        "signals": [],
    }
    assert o["enrichments"] == []
    assert to_ocsf(record(decision="MONITOR"))["class_uid"] == 6003
    assert to_ocsf(record(action="read", tool="get_thing"))["activity_id"] == 2
    assert to_ocsf(record(tool="create_thing"))["activity_id"] == 1
    assert to_ocsf(record(tool="delete_thing"))["activity_id"] == 4


@pytest.mark.parametrize("decision, severity", [("BLOCK", 4), ("STEP_UP", 3)])
def test_ocsf_detection_finding_for_block_and_step_up(decision, severity):
    o = to_ocsf(
        record(
            decision=decision,
            executed=False,
            execution_status="not_dispatched",
            policy_ids=["lp.tool-grant"],
            taxonomy=TAX,
            remediation="Use a granted tool.",
            call_id="c1",
        )
    )
    assert (o["class_uid"], o["category_uid"], o["activity_id"], o["type_uid"]) == (2004, 2, 1, 200401)
    assert o["severity_id"] == severity and o["status_id"] == 1 and o["disposition"] == "Blocked"
    assert o["finding_info"]["analytic"]["name"] == "lp.tool-grant" and o["finding_info"]["uid"] == "c1"
    assert o["remediation"] == {"desc": "Use a granted tool."}
    names = {e["name"]: e for e in o["enrichments"]}
    assert names["owasp_llm"]["data"] == {"ids": ["LLM06"], "titles": ["Excessive Agency"]}
    assert names["mitre_atlas"]["value"] == "AML.T0054"
    assert o["unmapped"]["run_id"] == "run-1" and o["unmapped"]["call_id"] == "c1"
    json.dumps(o)


def test_approved_and_executed_step_up_is_a_finding_with_disposition_allowed():
    o = to_ocsf(record(decision="STEP_UP", approval={"queried": True, "approved": True}, policy_ids=["x.y"]))
    assert o["class_uid"] == 2004 and o["disposition"] == "Allowed"


# ----- streaming and the CLI -----


def _write_log(tmp_path: Path, n: int = 40) -> Path:
    path = tmp_path / "a.jsonl"
    log = AuditLog(path, "tok")
    for i in range(n):
        log.append(
            {
                "event": "tool_call",
                "run_id": "r",
                "agent": "a",
                "tool": f"t{i}",
                "decision": "BLOCK" if i % 7 == 0 else "ALLOW",
                "reason": "r",
                "policy_ids": ["lp.tool-grant"] if i % 7 == 0 else [],
            }
        )
    log.close()
    return path


def test_export_streams_one_record_at_a_time(tmp_path, monkeypatch):
    path = _write_log(tmp_path)
    assert inspect.isgeneratorfunction(iter_records)

    def no_slurp(self, *a, **k):
        raise AssertionError("the whole log must not be read into memory")

    monkeypatch.setattr(Path, "read_text", no_slurp)
    monkeypatch.setattr(Path, "read_bytes", no_slurp)
    for fmt in ("ecs", "ocsf"):
        out = io.StringIO()
        assert export_ndjson(path, out, fmt) == 41
        lines = out.getvalue().splitlines()
        assert len(lines) == 41 and all(json.loads(line) for line in lines)


def test_cli_export_default_is_ecs_and_ocsf_is_selectable(tmp_path):
    path = _write_log(tmp_path, 3)
    ecs = CliRunner().invoke(cli.main, ["audit", "export", str(path)])
    ocsf = CliRunner().invoke(cli.main, ["audit", "export", str(path), "--format", "ocsf"])
    assert ecs.exit_code == ocsf.exit_code == 0
    assert "@timestamp" in ecs.output.splitlines()[0] and "class_uid" not in ecs.output
    assert json.loads(ocsf.output.splitlines()[0])["class_uid"] == 6003
    bad = CliRunner().invoke(cli.main, ["audit", "export", str(path), "--format", "xml"])
    assert bad.exit_code == 2


def test_cli_export_to_file_counts_events(tmp_path):
    path = _write_log(tmp_path, 3)
    out = tmp_path / "o.ndjson"
    r = CliRunner().invoke(cli.main, ["audit", "export", str(path), "--format", "ocsf", "--out", str(out)])
    assert r.exit_code == 0 and "events written" in r.output and len(out.read_text().splitlines()) == 4


# ----- safe_terminal -----


def test_safe_terminal_escapes_ansi_osc_controls_and_bidi():
    hostile = "ok\x1b[31mred\x1b[0m \x1b]0;pwned\x07 \x00\x08\x7f\x85 a\u202eb\u2066c\u2069 \u200f tab\there\nnew\r"
    safe = redact.safe_terminal(hostile)
    for ch in (
        "\x1b",
        "\x07",
        "\x00",
        "\x08",
        "\x7f",
        "\x85",
        "\u202e",
        "\u2066",
        "\u2069",
        "\u200f",
        "\t",
        "\n",
        "\r",
    ):
        assert ch not in safe
    assert "\\x1b[31m" in safe and "\\x1b]0;pwned\\x07" in safe and "\\u202e" in safe and "\\x0a" in safe
    assert safe.startswith("ok") and "tab\\x09here" in safe


def test_safe_terminal_leaves_ordinary_text_alone():
    text = "Zahlung an Müller – 12,50 € ✓ C:\\temp\\x"
    assert redact.safe_terminal(text) == text
    assert redact.safe_terminal(42) == "42"


def test_render_table_and_explain_are_safe():
    r = record(
        agent="\x1b[2Jagent",
        tool="a\u202etool",
        reason="line one\nINJECTED   9  BLOCK fake row\x1b]0;x\x07",
        decision="BLOCK",
        policy_ids=["lp.tool-grant"],
        evidence=["\x1b[31mred"],
        remediation="a\u2067b",
    )
    for text in (render_table([r]), render_explain(r)):
        assert not any(c in text for c in ("\x1b", "\x07", "\u202e", "\u2067"))
    assert len(render_table([r]).splitlines()) == 3  # header, rule, one row: the newline did not forge a row


def test_explain_expands_taxonomy_titles_stored_or_derived():
    stored = render_explain(record(decision="BLOCK", taxonomy=TAX, policy_ids=["lp.tool-grant"]))
    assert "LLM06 Excessive Agency" in stored and "ASI02 Tool Misuse and Exploitation" in stored
    assert "AML.T0054 LLM Jailbreak" in stored
    older = render_explain(record(decision="BLOCK", policy_ids=["release.restricted"]))
    assert "LLM02 Sensitive Information Disclosure" in older
    assert "taxonomy" not in render_explain(record())


def test_view_explain_of_a_missing_seq_goes_to_stderr_and_exits_1(tmp_path):
    path = _write_log(tmp_path, 3)
    r = CliRunner().invoke(cli.main, ["audit", "view", str(path), "--explain", "9999"])
    assert r.exit_code == 1 and "no record with seq 9999" in r.stderr and "no record" not in r.stdout
    found = CliRunner().invoke(cli.main, ["audit", "view", str(path), "--explain", "1"])
    assert found.exit_code == 0 and "seq: 1" in found.stdout.replace("  ", "")


def test_view_table_filters_still_work(tmp_path):
    path = _write_log(tmp_path, 15)
    r = CliRunner().invoke(cli.main, ["audit", "view", str(path), "--decision", "BLOCK"])
    assert r.exit_code == 0 and r.output.count("BLOCK") == 3


def test_taxonomy_is_exposed_without_private_state():
    assert set(taxonomy.FRAMEWORKS) == {"owasp_llm", "owasp_agentic", "mitre_atlas"} and export.FORMATS == (
        "ecs",
        "ocsf",
    )
