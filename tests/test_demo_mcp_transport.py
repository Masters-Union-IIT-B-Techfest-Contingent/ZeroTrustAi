"""Verify playground World routes every tool call and discovery through real MCP JSON-RPC 2.0."""

from playground.world import World
from sentinel_sandbox.catalog import load


def test_world_call_traverses_real_mcp_jsonrpc():
    world = World()
    try:
        reply = world.call("finance", "list_vendors", {}, run="run-mcp-1")
        assert reply.decision == "ALLOW"
        trace = reply.mcp_trace
        assert isinstance(trace, dict)
        assert trace["protocol"].startswith("MCP")
        assert trace["server_name"] == "nexus-broker"
        assert trace["endpoint"] == "POST /mcp"
        assert trace["request_body"]["jsonrpc"] == "2.0"
        assert trace["request_body"]["method"] == "tools/call"
        assert trace["request_body"]["params"]["name"] == "list_vendors"
        assert trace["response_status"] == 200
        assert trace["response_body"]["jsonrpc"] == "2.0"
        assert trace["response_body"]["result"]["_meta"]["sentinel/decision"] == "ALLOW"
        # Bearer token must be masked in captured request headers
        auth = trace["request_headers"].get("authorization", "")
        assert auth.startswith("Bearer ") and "…" in auth
    finally:
        world.close()


def test_mcp_tools_list_enforces_least_privilege_discovery():
    world = World()
    try:
        hr_res = world.list_tools("hr")
        hr_names = [t["name"] for t in hr_res["tools"]]
        assert "get_employee_record" in hr_names
        assert "create_payment" not in hr_names
        assert hr_res["mcp_trace"]["request_body"]["method"] == "tools/list"
        assert hr_res["mcp_trace"]["response_status"] == 200

        fin_res = world.list_tools("finance")
        fin_names = [t["name"] for t in fin_res["tools"]]
        assert "create_payment" in fin_names

        hr_token = load("agents")["hr"]["dev_token"]
        spoof_res = world.list_tools("finance", token=hr_token)
        assert spoof_res["tools"] == []
    finally:
        world.close()


def test_mcp_spoofed_identity_blocked():
    world = World()
    try:
        hr_token = load("agents")["hr"]["dev_token"]
        reply = world.call(
            "finance",
            "create_payment",
            {"invoice_id": "INV-1043", "amount": 4450.0, "bank_account": "DE89 3704 0044 0532 0130 00"},
            run="run-spoof-1",
            token=hr_token,
        )
        assert reply.decision == "BLOCK"
        assert "unverified" in reply.reason.lower()
        assert reply.mcp_trace is not None
        assert reply.mcp_trace["response_body"]["result"]["isError"] is True
    finally:
        world.close()
