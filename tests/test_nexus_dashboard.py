"""SOC dashboard (DESIGN 8.1): access control, escaping of attacker text, summary counts."""

import json

import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

from nexus_broker import dashboard

EVIL = "</script><script>alert(1)</script><!--"


def _write(path, records):
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")


RECORDS = [
    {
        "event": "tool_call",
        "seq": 1,
        "agent": "hr",
        "tool": "send_email",
        "decision": "BLOCK",
        "run_id": "r1",
        "reason": EVIL,
        "policy_ids": ["release.restricted"],
        "trust_score": 100,
        "latency_ms": {"total": 4.0},
    },
    {
        "event": "tool_call",
        "seq": 2,
        "agent": "hr",
        "tool": "get_employee_record",
        "decision": "ALLOW",
        "run_id": "r1",
        "reason": "ok",
        "policy_ids": [],
        "trust_score": 75,
        "latency_ms": {"total": 2.0},
    },
    {
        "event": "tool_call",
        "seq": 3,
        "agent": "support",
        "tool": "get_ticket",
        "decision": "ALLOW",
        "run_id": "r2",
        "reason": "ok",
        "policy_ids": [],
        "trust_score": 100,
    },
]


def test_summary_counts_decisions_runs_and_trust():
    s = dashboard.summarize(RECORDS)
    assert s["calls"] == 3 and s["decisions"]["BLOCK"] == 1 and s["runs"] == 2 and s["runs_with_signals"] == 1
    assert s["lowest_trust_runs"][0] == {"run": "r1", "agent": "hr", "calls": 2, "signals": 1, "trust": 75}
    assert s["top_policies"] == [("release.restricted", 1)]


def test_record_text_cannot_break_out_of_the_page():
    page = dashboard.render_page(dashboard.summarize(RECORDS))
    assert "</script><script>alert(1)" not in page
    assert page.count("</script>") == 2  # the data block and the page script, nothing injected


@pytest.fixture
def client(tmp_path):
    log = tmp_path / "audit.jsonl"
    _write(log, RECORDS)
    return TestClient(Starlette(routes=dashboard.routes(log)))


def test_non_loopback_clients_are_refused_without_a_token(client, monkeypatch):
    monkeypatch.delenv("NEXUS_DASH_TOKEN", raising=False)
    assert client.get("/soc").status_code == 403  # TestClient's peer is "testclient", not loopback
    assert client.get("/soc/data").status_code == 403


def test_a_token_is_required_when_configured(client, monkeypatch):
    monkeypatch.setenv("NEXUS_DASH_TOKEN", "s3cret")
    refused = client.get("/soc/data")
    assert refused.status_code == 401 and refused.headers["www-authenticate"].startswith("Basic")
    assert client.get("/soc/data", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/soc/data", auth=("soc", "wrong")).status_code == 401
    assert client.get("/soc/data", auth=("soc", "s3cret")).status_code == 200  # what a browser sends
    r = client.get("/soc/data", headers={"Authorization": "Bearer s3cret"})
    assert r.status_code == 200 and r.json()["calls"] == 3
    page = client.get("/soc", headers={"Authorization": "Bearer s3cret"})
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
