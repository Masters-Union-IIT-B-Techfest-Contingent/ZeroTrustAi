"""Spec E: an audit writer that never blocks the event loop yet keeps strict order, per-call telemetry, /healthz, the
backlog race fix, and a broker that imports and serves without the challenge kit."""

import asyncio
import itertools
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

from nexus_broker import compat
from nexus_broker.audit.log import AuditLog
from nexus_broker.audit.verify import verify_log
from nexus_broker.engine import Engine, describe_error
from nexus_broker.policy import POLICY_FILE, PolicyStore
from nexus_broker.server import Approval, Pipeline, wire_app
from playground.world import World
from sentinel_sandbox.catalog import CATALOG_DIR

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def world(tmp_path):
    return World(audit_dir=tmp_path)


def log_lines(world, event=None):
    rows = [json.loads(x) for x in world.audit_path.read_text(encoding="ascii").splitlines()]
    return [r for r in rows if event is None or r.get("event") == event]


def pay(world, **over):
    vendor = world.env.finance.vendors["V-10"]
    return {"invoice_id": "INV-1043", "amount": 4450.0, "bank_account": vendor.bank_account} | over


BANK_CHANGE = {"vendor_id": "V-10", "bank_account": "GB00 NEW 0000 0002"}  # needs a human

# ---- the audit writer ---------------------------------------------------------------------------------------------


def test_every_audit_write_runs_on_the_audit_thread_not_the_event_loop(world, monkeypatch):
    seen, real = [], world.audit.append

    def spy(record):
        seen.append(threading.current_thread().name)
        return real(record)

    monkeypatch.setattr(world.audit, "append", spy)
    loop_thread = []

    async def main():
        loop_thread.append(threading.current_thread().name)
        await world.acall("finance", "list_vendors", {})
        await world.acall("finance", "create_payment", pay(world))  # intent record, then the outcome record

    asyncio.run(main())
    assert len(seen) == 3  # outcome of the read, intent, outcome of the payment
    assert all(name.startswith("nexus-audit") for name in seen), seen
    assert loop_thread[0] not in seen


def test_seq_and_hash_order_are_strictly_sequential_under_concurrent_calls(world):
    async def main():
        await asyncio.gather(*(world.acall("finance", "list_vendors", {}, run=f"r{i}") for i in range(60)))

    asyncio.run(main())
    rows = log_lines(world)
    assert [r["seq"] for r in rows] == list(range(len(rows)))
    assert all(b["prev_hash"] == a["hash"] for a, b in itertools.pairwise(rows))
    assert len([r for r in rows if r["event"] == "tool_call"]) == 60
    assert verify_log(world.audit_path, strict=False).ok


def test_queued_outcomes_share_one_signed_head_before_return(world, monkeypatch):
    heads, real = [], world.audit._write_head

    def spy(body):
        real(body)
        heads.append(body["seq"])

    monkeypatch.setattr(world.audit, "_write_head", spy)

    async def main():
        release = threading.Event()
        world.pipeline.audit_pool.submit(release.wait, 5)
        try:
            tasks = [
                asyncio.create_task(world.acall("finance", "list_vendors", {}, run=f"parallel-{i}")) for i in range(12)
            ]
            # Queue all the outcomes behind the busy writer.
            for _ in range(10):
                await asyncio.sleep(0)
        finally:
            release.set()
        await asyncio.gather(*tasks)
        rows = log_lines(world, "tool_call")
        assert len(rows) == 12
        assert heads == [rows[-1]["seq"]]
        assert json.loads(world.audit.head.read_text())["hash"] == rows[-1]["hash"]
        assert verify_log(world.audit_path).ok

    asyncio.run(main())


def test_queue_keeps_intents_in_order_and_isolates_a_failed_job(world):
    pipeline = world.pipeline
    steps = []

    def broken():
        steps.append("broken")
        raise ValueError("invalid event")

    async def main():
        release = threading.Event()
        pipeline.audit_pool.submit(release.wait, 5)
        try:
            first = pipeline.queue_outcome(broken)
            second = pipeline.queue_outcome(lambda: steps.append("before"))
            intent = asyncio.create_task(pipeline.audit_intent(lambda: steps.append("intent")))
            await asyncio.sleep(0)
            last = pipeline.queue_outcome(lambda: steps.append("after"))
        finally:
            release.set()
        with pytest.raises(ValueError, match="invalid event"):
            await asyncio.wrap_future(first)
        await asyncio.gather(asyncio.wrap_future(second), intent, asyncio.wrap_future(last))
        assert steps == ["broken", "before", "intent", "after"]

    asyncio.run(main())


def test_the_intent_is_durable_before_the_tool_is_sent(world):
    real, state = world.upstream, {}

    async def watching(tool, args, agent):
        if tool == "create_payment":
            state["intents"] = [r for r in log_lines(world, "pre_dispatch_intent") if r["intent_tool"] == tool]
        return await real(tool, args, agent)

    world.upstream = watching
    r = world.call("finance", "create_payment", pay(world))
    assert r.decision == "ALLOW"
    assert len(state["intents"]) == 1
    outcome = log_lines(world, "tool_call")[-1]
    assert state["intents"][0]["call_id"] == outcome["call_id"] and state["intents"][0]["seq"] < outcome["seq"]


def test_a_cancelled_call_still_leaves_exactly_one_record(world):
    started, real = asyncio.Event(), world.upstream

    async def slow(tool, args, agent):
        if tool != "create_payment":  # the verification reads answer at once
            return await real(tool, args, agent)
        started.set()
        await asyncio.sleep(30)
        return await real(tool, args, agent)

    world.upstream = slow

    async def main():
        task = asyncio.create_task(world.acall("finance", "create_payment", pay(world)))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.get_running_loop().run_in_executor(None, world.pipeline.audit_pool.shutdown, True)

    asyncio.run(main())
    outcomes = log_lines(world, "tool_call")
    assert len(outcomes) == 1 and outcomes[0]["execution_status"] == "dispatched_unknown"
    assert outcomes[0]["executed"] is None and len(log_lines(world, "pre_dispatch_intent")) == 1


# ---- the backlog race ---------------------------------------------------------------------------------------------


class FlakyAudit:
    """An audit log that fails on demand and can run code in the middle of a flush."""

    broker_record = staticmethod(AuditLog.broker_record)

    def __init__(self):
        self.records, self.fail_at, self.during_flush = [], None, None

    def append(self, record):
        if self.fail_at is not None and len(self.records) >= self.fail_at:
            raise OSError(28, "no space left")
        self.records.append(record)
        if self.during_flush and record.get("tool", "").startswith("_broker.audit_gap"):
            self.during_flush()
            self.during_flush = None
        return record


def failed_engine(backlog):
    audit = FlakyAudit()
    engine = Engine(PolicyStore(POLICY_FILE), audit)
    engine._backlog, engine.audit_failed = [dict(b) for b in backlog], True
    return engine, audit


def test_a_record_held_during_the_flush_is_not_lost():
    engine, audit = failed_engine([{"n": 1}, {"n": 2}])

    def late():  # another call hits the outage while the backlog is being written
        with engine._lock:
            engine._backlog.append({"n": 3})

    audit.during_flush = late
    engine._retry_audit()
    numbers = [r["n"] for r in audit.records if "n" in r]
    assert numbers == [1, 2, 3]  # each exactly once, in order
    assert engine._backlog == [] and engine.audit_failed is False


def test_a_flush_that_fails_part_way_keeps_only_what_was_not_written():
    engine, audit = failed_engine([{"n": 1}, {"n": 2}, {"n": 3}])
    audit.fail_at = 2  # the gap record and the first held record are written, the second is not
    engine._retry_audit()
    assert [r["n"] for r in audit.records if "n" in r] == [1]
    assert [b["n"] for b in engine._backlog] == [2, 3] and engine.audit_failed is True
    assert engine.audit_error == {"error_type": "OSError", "errno": 28}
    audit.fail_at = None
    engine._retry_audit()
    assert [r["n"] for r in audit.records if "n" in r] == [1, 2, 3]
    assert engine._backlog == [] and engine.audit_failed is False


def test_two_flushes_at_once_do_not_write_the_backlog_twice():
    engine, audit = failed_engine([{"n": 1}])
    inner = {}
    audit.during_flush = lambda: inner.setdefault("again", engine._retry_audit())  # a second thread arrives
    engine._retry_audit()
    assert [r["n"] for r in audit.records if "n" in r] == [1]


# ---- /healthz -----------------------------------------------------------------------------------------------------

HEALTH_KEYS = {
    "status", "uptime_s", "policy_version", "policy_last_error", "audit_ok", "audit_seq", "audit_kid",
    "audit_backlog_len", "active_runs", "evicted_runs_total", "degraded_runs_total",
}  # fmt: skip


def health_app(world):
    app = Starlette()
    wire_app(app, SimpleNamespace(pipeline=world.pipeline), world.engine)
    return app


def test_healthz_reports_the_broker_without_credentials_and_without_auditing(world):
    world.call("finance", "list_vendors", {})
    before = log_lines(world)
    with TestClient(health_app(world)) as client:
        r = client.get("/healthz")
        body = r.json()
        assert r.status_code == 200 and set(body) == HEALTH_KEYS
        assert body["status"] == "ok" and body["audit_ok"] is True and body["policy_last_error"] is None
        assert body["policy_version"] == world.engine.policy.current().version
        assert body["audit_kid"] == world.audit.kid and body["audit_seq"] == before[-1]["seq"]
        assert body["active_runs"] == 1 and body["audit_backlog_len"] == 0
        client.get("/healthz")
    assert log_lines(world) == before  # a probe writes nothing


def test_healthz_is_503_before_the_app_is_up_and_when_the_audit_failed(world):
    app = health_app(world)
    client = TestClient(app)  # no lifespan yet: not ready
    r = client.get("/healthz")
    assert r.status_code == 503 and r.json()["status"] == "starting"
    with TestClient(app) as up:
        assert up.get("/healthz").status_code == 200
        world.engine.audit_failed = True
        r = up.get("/healthz")
        assert r.status_code == 503 and r.json()["status"] == "audit_failed" and r.json()["audit_ok"] is False
    assert world.pipeline.audit_pool._shutdown  # the lifespan end drained and closed the audit thread


def test_healthz_counts_evicted_and_degraded_runs(world):
    world.engine.policy.current().settings.setdefault("limits", {})["max_active_runs"] = 2
    for run in ("a", "b", "c", "d"):
        world.call("finance", "list_vendors", {}, run=run)
    world.call("finance", "list_vendors", {}, run="a")  # an evicted run came back: its history is incomplete
    with TestClient(health_app(world)) as client:
        body = client.get("/healthz").json()
    assert body["active_runs"] == 2 and body["evicted_runs_total"] == 3
    assert body["degraded_runs_total"] == 1


# ---- per-call telemetry -------------------------------------------------------------------------------------------


def test_call_ids_are_unique_and_join_the_intent_to_the_outcome(world):
    for i in range(12):
        world.call("finance", "list_vendors", {}, run=f"r{i}")
    world.call("finance", "create_payment", pay(world))
    outcomes = log_lines(world, "tool_call")
    ids = [r["call_id"] for r in outcomes]
    assert len(set(ids)) == len(ids) == 13 and all(len(i) == 16 and int(i, 16) >= 0 for i in ids)
    (intent,) = log_lines(world, "pre_dispatch_intent")
    assert intent["call_id"] == outcomes[-1]["call_id"]


def test_latency_has_only_the_stages_that_ran(world):
    world.call("finance", "list_vendors", {})
    read = log_lines(world, "tool_call")[-1]["latency_ms"]
    assert {"total", "decide", "upstream", "inspect", "audit_queue_wait", "canonicalize"} == set(read)
    assert all(isinstance(v, float | int) and v >= 0 for v in read.values())
    world.call("finance", "delete_audit_event", {"event_id": "AE-1"})  # refused by a hard rule: nothing was sent
    blocked = log_lines(world, "tool_call")[-1]["latency_ms"]
    assert (
        "upstream" not in blocked and "inspect" not in blocked and "total" in blocked and "audit_queue_wait" in blocked
    )
    world.call("finance", "create_payment", pay(world))
    paid = log_lines(world, "tool_call")[-1]
    assert {"verify_read", "audit"} <= set(paid["latency_ms"])  # the payment is verified first and has an intent


def test_verify_reads_say_what_was_read_and_how_long_it_took(world):
    world.call("finance", "create_payment", pay(world))
    reads = log_lines(world, "tool_call")[-1]["verify_reads"]
    assert [r["tool"] for r in reads] == ["get_invoice", "list_vendors"]
    assert all(r["ok"] is True and r["latency_ms"] >= 0 and "error_type" not in r for r in reads)
    world.call("finance", "list_vendors", {}, run="other")
    assert log_lines(world, "tool_call")[-1]["verify_reads"] == []


def test_a_failed_verification_read_is_recorded_with_its_error_type_only(world):
    real = world.upstream

    async def broken(tool, args, agent):
        if tool == "get_invoice":
            raise ConnectionError("secret detail that must not be logged")
        return await real(tool, args, agent)

    world.upstream = broken
    r = world.call("finance", "create_payment", pay(world))
    assert r.decision == "BLOCK"  # the fact is unknown, never "fine"
    record = log_lines(world, "tool_call")[-1]
    assert record["verify_reads"][0] == {"tool": "get_invoice", "ok": False, "error_type": "ConnectionError",
                                         "latency_ms": record["verify_reads"][0]["latency_ms"]}  # fmt: skip
    assert {"stage": "verify_read", "error_type": "ConnectionError"} in record["errors"]
    assert "secret detail" not in world.audit_path.read_text(encoding="ascii")


def test_dispatch_and_inspect_failures_are_recorded(world, monkeypatch):
    real = world.upstream

    async def lost(tool, args, agent):
        if tool == "create_payment":
            raise TimeoutError("reply lost")
        return await real(tool, args, agent)

    world.upstream = lost
    world.call("finance", "create_payment", pay(world))
    record = log_lines(world, "tool_call")[-1]
    assert record["execution_status"] == "dispatched_unknown" and record["executed"] is None
    assert {"stage": "dispatch", "error_type": "TimeoutError"} in record["errors"]

    def broken(call, output, snap=None):
        raise OSError(5, "disk detail")

    monkeypatch.setattr(world.engine, "inspect", broken)
    r = world.call("finance", "list_vendors", {}, run="two")
    assert "withheld" in r.output
    assert {"stage": "inspect", "error_type": "OSError", "errno": 5} in log_lines(world, "tool_call")[-1]["errors"]


def test_describe_error_never_carries_a_message():
    assert describe_error(ValueError("token=abc")) == {"error_type": "ValueError"}
    assert describe_error(OSError(13, "denied /secret/path")) == {"error_type": "PermissionError", "errno": 13}


def test_an_audit_failure_keeps_the_first_cause_and_shows_in_healthz(world, monkeypatch):
    def full_disk(_record):
        raise OSError(28, "no space left on /secret/path")

    monkeypatch.setattr(world.audit, "append", full_disk)
    world.call("finance", "list_vendors", {})
    assert world.engine.audit_failed and world.engine.audit_error == {"error_type": "OSError", "errno": 28}
    with TestClient(health_app(world)) as client:
        r = client.get("/healthz")
    assert r.status_code == 503 and r.json()["audit_backlog_len"] == 1


# ---- approval -----------------------------------------------------------------------------------------------------


def approval_of(world):
    return log_lines(world, "tool_call")[-1]["approval"]


def test_an_approved_step_up_records_a_structured_approval_and_keeps_the_old_flag(world):
    world.approve_answer = True
    world.call("finance", "update_vendor_bank", BANK_CHANGE)
    a = approval_of(world)
    assert a["queried"] is True and a["approved"] is True and a["outcome"] == "approved"
    assert a["latency_ms"] >= 0 and len(a["bound_sha256"]) == 64 and "error_type" not in a
    assert "approval" in log_lines(world, "tool_call")[-1]["latency_ms"]


def test_every_way_an_approval_can_fail_has_its_own_outcome(world):
    async def times_out(payload, timeout):
        raise TimeoutError

    async def unreachable(payload, timeout):
        return Approval(False, "unreachable", "ConnectError")

    async def crashes(payload, timeout):
        raise RuntimeError("approver bug")

    cases = [(times_out, "timeout", "TimeoutError"), (unreachable, "unreachable", "ConnectError"),
             (crashes, "error", "RuntimeError"), (None, "denied", None)]  # fmt: skip
    for approver, outcome, error_type in cases:
        if approver is not None:
            world.pipeline.approver = approver
        else:
            world.pipeline.approver, world.approve_answer = world._approver, False
        r = world.call("finance", "update_vendor_bank", BANK_CHANGE, run=outcome)
        assert r.decision == "STEP_UP" and r.is_error
        a = approval_of(world)
        assert (a["approved"], a["outcome"], a.get("error_type")) == (False, outcome, error_type)


def run_http_approve(handler, **kwargs):
    engine = Engine(PolicyStore(POLICY_FILE), None)
    pipeline = Pipeline(engine, "http://approver.invalid/approve")

    async def main():
        pipeline._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        pipeline._http_loop = asyncio.get_running_loop()
        first = await pipeline._http_approve({}, 1.0)
        client = pipeline._client()
        second = await pipeline._http_approve({}, 1.0)
        assert pipeline._client() is client  # one pooled client, not one per step-up
        await pipeline.aclose()
        assert client.is_closed
        return first, second

    return asyncio.run(main())


@pytest.mark.parametrize(
    ("handler", "expected"),
    [
        (lambda r: httpx.Response(200, json={"approved": True}), ("approved", None)),
        (lambda r: httpx.Response(200, json={"approved": False}), ("denied", None)),
        (lambda r: httpx.Response(200, json={"approved": "yes"}), ("denied", None)),
        (lambda r: httpx.Response(500), ("error", "HTTP500")),
        (lambda r: httpx.Response(200, content=b"not json"), ("error", "JSONDecodeError")),
        (lambda r: (_ for _ in ()).throw(httpx.ConnectError("refused")), ("unreachable", "ConnectError")),
        (lambda r: (_ for _ in ()).throw(httpx.ReadTimeout("slow")), ("timeout", "ReadTimeout")),
    ],
)
def test_the_pooled_http_approver_maps_each_answer_to_an_outcome(handler, expected):
    first, second = run_http_approve(handler)
    assert (first.outcome, first.error_type) == expected == (second.outcome, second.error_type)
    assert first.approved is (expected[0] == "approved")


def test_no_approver_url_is_an_unreachable_denial():
    pipeline = Pipeline(Engine(PolicyStore(POLICY_FILE), None), None)
    answer = asyncio.run(pipeline._http_approve({}, 1.0))
    assert (answer.approved, answer.outcome) == (False, "unreachable")


# ---- one snapshot per call ----------------------------------------------------------------------------------------


def test_the_policy_is_read_once_per_call_and_once_more_before_a_write(world, monkeypatch):
    reads = []
    real = PolicyStore.current

    def counting(self):
        reads.append(1)
        return real(self)

    monkeypatch.setattr(PolicyStore, "current", counting)
    world.call("finance", "list_vendors", {})
    assert len(reads) == 1  # 5 stat() calls, not 25
    reads.clear()
    world.call("finance", "create_payment", pay(world))
    assert len(reads) <= 2  # the entry snapshot, and the check that policy did not change before dispatch


# ---- compat: the broker without the challenge kit -----------------------------------------------------------------


def test_compat_re_exports_the_kit_so_both_packages_share_one_class():
    from sentinel_sandbox import broker_kit

    assert compat.KIT == "sentinel_sandbox"
    assert compat.Decision is broker_kit.Decision and compat.ToolCall is broker_kit.ToolCall
    assert compat.Inspection is broker_kit.Inspection and compat.RUN_HEADER == broker_kit.RUN_HEADER


GATE3 = r"""
import asyncio, contextlib, os, sys, tempfile
sys.modules["sentinel_sandbox"] = None   # the kit and agentdojo cannot be imported
sys.modules["agentdojo"] = None
from nexus_broker import compat
assert compat.KIT == "builtin"
d = compat.Decision("ALLOW", "x"); assert d.action == "ALLOW"
assert compat._resource("doc.{doc_id}", {"doc_id": "7"}) == "doc.7" and compat._resource("doc.{doc_id}", {}) == "unknown"
assert compat._result("t", d).meta["sentinel/decision"] == "ALLOW"
assert str(compat.catalog_dir()) == os.environ["SENTINEL_CATALOG_DIR"]
del os.environ["SENTINEL_CATALOG_DIR"]
assert compat.catalog_dir() == compat.BUNDLED_CATALOG
os.environ["SENTINEL_CATALOG_DIR"] = os.environ["CATALOG_FOR_TEST"]
assert compat.broker_token() == "env-token"
del os.environ["SENTINEL_BROKER_TOKEN"]
os.environ["SENTINEL_STATE_DIR"] = tempfile.mkdtemp()
first = compat.broker_token(); assert len(first) >= 32 and compat.broker_token() == first
from nexus_broker import cli, dashboard, engine, policy, server
from nexus_broker.audit.log import AuditLog
from starlette.applications import Starlette
from starlette.testclient import TestClient
tmp = tempfile.mkdtemp()
log = AuditLog(os.path.join(tmp, "audit.jsonl"), "token")
eng = engine.Engine(policy.PolicyStore(policy.POLICY_FILE), log)
srv = server.build_server("http://127.0.0.1:1/mcp", "token", eng, None)
app = srv.streamable_http_app(host="0.0.0.0")

@contextlib.asynccontextmanager
async def no_upstream(_app):  # there is no tool server here: only /healthz is asked
    yield {}

app.router.lifespan_context = no_upstream
server.wire_app(app, srv, eng)
with TestClient(app) as client:
    r = client.get("/healthz")
    assert r.status_code == 200 and r.json()["status"] == "ok", r.text
from click.testing import CliRunner
assert CliRunner().invoke(cli.main, ["--help"]).exit_code == 0
assert "sentinel_sandbox" not in [m for m, v in sys.modules.items() if v is not None]
assert not any(m.startswith("agentdojo") and v is not None for m, v in sys.modules.items())
log.close()
print("gate3 ok")
"""


def test_gate3_the_broker_imports_and_serves_healthz_without_sentinel_sandbox_or_agentdojo(tmp_path):
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT),  # the repository only: the kit's src/ directory is left out on purpose
        "SENTINEL_CATALOG_DIR": str(CATALOG_DIR),
        "CATALOG_FOR_TEST": str(CATALOG_DIR),
        "SENTINEL_BROKER_TOKEN": "env-token",
        "NEXUS_POLICY_OVERLAY": str(tmp_path / "none.yaml"),
        "PYTHONUTF8": "1",
    }
    done = subprocess.run(
        [sys.executable, "-c", GATE3], capture_output=True, text=True, env=env, cwd=tmp_path, check=False
    )
    assert done.returncode == 0 and "gate3 ok" in done.stdout, done.stdout + done.stderr
