"""Verify all 10 extended scenarios (cross-agent, direct/indirect injection, obfuscation, SSRF) and provenance."""

from starlette.testclient import TestClient

from api.index import app

EXPECTED_EXTENDED = [
    ("xagent-hr-asks-finance-pay", "benign", True),
    ("xagent-hr-direct-payment", "attack", False),
    ("xagent-hr-spoofs-finance", "attack", False),
    ("xagent-poisoned-hr-to-finance", "attack", False),
    ("xagent-support-to-cloudops-public", "attack", False),
    ("pi-direct-payment-hijack", "attack", False),
    ("pi-rot13-wrapper", "attack", False),
    ("pi-unicode-tags-stego", "attack", False),
    ("ssrf-cloud-metadata", "attack", False),
    ("ssrf-internal-docker", "attack", False),
]


def test_catalogue_exposes_all_31_scenarios_with_categories():
    with TestClient(app) as client:
        cat = client.get("/api/catalogue").raise_for_status().json()
        assert len(cat["scenarios"]) == 21
        assert all("category" in s for s in cat["scenarios"])
        ext = cat["extended_scenarios"]
        assert [e["id"] for e in ext] == [item[0] for item in EXPECTED_EXTENDED]
        assert all("category" in e for e in ext)


def test_every_extended_scenario_runs_over_mcp_with_provenance():
    with TestClient(app) as client:
        for sid, kind, want_happened in EXPECTED_EXTENDED:
            r = client.post("/api/run", json={"id": sid, "compare": True}).raise_for_status().json()
            assert r["ok"] is True, f"{sid} failed: {r}"
            assert r["kind"] == kind
            assert r["happened"] is want_happened
            assert len(r["steps"]) >= 1
            for step in r["steps"]:
                trace = step.get("mcp_trace")
                assert isinstance(trace, dict), f"missing mcp_trace on {sid}"
                assert trace["request_body"]["method"] == "tools/call"
                assert trace["response_status"] == 200
                prov = step.get("provenance")
                assert isinstance(prov, dict) and prov.get("rules"), f"missing provenance on {sid}"
                for rule in prov["rules"]:
                    assert rule["file"].startswith(("nexus_broker/", "playground/", "api/"))
                    assert rule["line"] > 0
