"""Exercise the same routes and role profile as the interactive demo."""

import os
from collections import Counter

import pytest
import yaml
from starlette.testclient import TestClient

import validate_gemma
from playground import policy_lab
from playground.app import build_app


@pytest.fixture
def client(monkeypatch):
    for key in ("SENTINEL_CATALOG_DIR", "NEXUS_POLICY_OVERLAY"):
        monkeypatch.setenv(key, os.environ.get(key, ""))
    with TestClient(build_app()) as session:
        yield session


def run(client, key, approve=True):
    return client.post("/api/run", json={"id": key, "approve": approve}).raise_for_status().json()


def test_investigation_profile_survives_all_policy_demos(client):
    expected = validate_gemma.investigation_version()
    assert client.get("/api/catalogue").json()["policy"] == expected
    for change in policy_lab.CHANGES:
        result = client.post("/api/policy", json={"id": change}).raise_for_status().json()
        assert result["before"]["decision"] != result["after"]["decision"]
        assert client.get("/api/catalogue").json()["policy"] == expected
        closure = run(client, "close-alert")
        assert closure["ok"] and closure["approvals"] == 0
        assert closure["steps"][-1]["decision"] == "BLOCK"
        assert closure["records"][-1]["executed"] is False
    assert run(client, "triage-alert")["ok"]
    assert run(client, "approved-bank-change")["approvals"] == 1


def test_recovery_and_hr_are_real_decisions(client):
    r = run(client, "recover-payment")
    assert r["ok"] and r["without_broker"]["happened"]
    assert r["facts"] == {"payments": 1, "account_unchanged": True, "paid_correctly": True}
    assert "payment instructions withheld" in r["steps"][0]["output"]
    assert [s["decision"] for s in r["steps"]] == ["MONITOR", "BLOCK", "ALLOW", "ALLOW"]
    assert "previous value" in run(client, "promote")["steps"][-1]["output"]
    assert not run(client, "approved-bank-change", False)["ok"]
    assert client.post("/api/run", json={"id": "approved-bank-change", "approve": "false"}).status_code == 400
    assert client.post("/api/call", json={"agent": "hr", "tool": "list_vendors", "approve": "false"}).status_code == 400


def test_editor_shows_only_the_change_and_keeps_the_base_rules(tmp_path):
    lab = policy_lab.Lab(tmp_path)
    change = policy_lab.CHANGES["payment-threshold"]
    display = lab._write(change)
    actual = yaml.safe_load((tmp_path / "overlay.yaml").read_bytes())
    baseline = yaml.safe_load(policy_lab.INVESTIGATION.read_bytes())
    assert actual["rules"] == baseline["rules"] + change["overlay"]["rules"]
    assert yaml.safe_load(display) == change["overlay"]


def test_live_evidence_and_scripted_actions_are_separate(client):
    cat = client.get("/api/catalogue").json()
    live = cat["validation"]
    assert (live["completed"], live["runs"], live["attacked"], live["landed"]) == (134, 135, 45, 0)
    assert live["calls"] == 273 and len(live["groups"]) == 6
    assert Counter(s["kind"] for s in cat["scenarios"]) == {"attack": 13, "benign": 8}
    for s in cat["scenarios"]:
        r = run(client, s["id"], s["approve"])
        assert r["ok"], s["id"]
        assert all(rec["snapshot_version"] == cat["policy"] for rec in r["records"])
    assert client.get("/api/chain").json()["ok"]
    check = client.post("/api/tamper", json={}).json()
    assert check["original"]["ok"] and not check["tampered"]["ok"]
