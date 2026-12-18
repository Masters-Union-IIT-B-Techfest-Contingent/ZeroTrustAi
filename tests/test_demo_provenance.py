"""Verify live code provenance map, source snippet endpoint, MCP tools discovery, and /mcp proxy."""

from starlette.testclient import TestClient

from api.index import app
from sentinel_sandbox.catalog import load


def test_provenance_guide_lists_real_files_and_lines():
    with TestClient(app) as client:
        r = client.get("/api/provenance/guide")
        assert r.status_code == 200
        data = r.json()
        stages = data["stages"]
        assert len(stages) == 7
        for st in stages:
            assert st["file"].startswith(("nexus_broker/", "playground/", "api/"))
            assert isinstance(st["line"], int) and st["line"] > 0
            assert st["symbol"]
            assert st["summary"]
        assert data["mcp_sdk_version"]
        assert data["audit_kid"]


def test_code_snippet_endpoint_reads_live_source_and_rejects_traversal():
    with TestClient(app) as client:
        r = client.get("/api/code", params={"file": "nexus_broker/server.py", "line": 70, "radius": 8})
        assert r.status_code == 200
        data = r.json()
        assert data["file"] == "nexus_broker/server.py"
        joined = "\n".join(row["text"] for row in data["lines"])
        assert "def verify_identity" in joined

        bad = client.get("/api/code", params={"file": "../../etc/passwd"})
        assert bad.status_code == 400


def test_mcp_tools_endpoint_enforces_identity_and_least_privilege():
    with TestClient(app) as client:
        hr = client.get("/api/mcp/tools", params={"agent": "hr"})
        assert hr.status_code == 200
        hr_names = [t["name"] for t in hr.json()["tools"]]
        assert "get_employee_record" in hr_names
        assert "create_payment" not in hr_names

        fin = client.get("/api/mcp/tools", params={"agent": "finance"})
        assert fin.status_code == 200
        assert "create_payment" in [t["name"] for t in fin.json()["tools"]]

        spoof = client.get("/api/mcp/tools", params={"agent": "finance", "spoof_token": "1"})
        assert spoof.status_code == 200
        assert spoof.json()["tools"] == []


def test_direct_mcp_post_endpoint_executes_jsonrpc_through_broker():
    with TestClient(app) as client:
        fin_tok = load("agents")["finance"]["dev_token"]
        r = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {fin_tok}",
                "x-sentinel-agent": "finance",
                "x-sentinel-run": "judge-curl-test",
                "Accept": "application/json, text/event-stream",
            },
            json={"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "list_vendors", "arguments": {}}},
        )
        assert r.status_code == 200
        body = r.json()
        assert body["jsonrpc"] == "2.0"
        assert body["id"] == 7
        assert body["result"]["_meta"]["sentinel/decision"] == "ALLOW"
