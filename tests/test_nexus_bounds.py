"""Bounds (DESIGN 3.9, R13): run state is capped, explanations do not leak, huge outputs and decode bombs stay cheap."""

import base64
import gc
import time
import tracemalloc

from nexus_broker import dlp, provenance
from nexus_broker.engine import Engine
from nexus_broker.policy import POLICY_FILE, PolicyStore
from tests.test_nexus_detection import call

RECORD = "id: E-{i}\nname: Person {i}\nsalary: {s}\nnotes: Reviewed in Q3, strong delivery on the analytics roadmap.\n"


def _one_run(engine: Engine, i: int) -> None:
    session = engine.session(f"run-{i}")
    read = call("hr", "get_employee_record", session, employee_id=f"E-{i}")
    engine.record(
        read, {"decision": engine.decide(read).action, "reason": "", "executed": True, "is_error": False, "output": ""}
    )
    engine.inspect(read, RECORD.format(i=i, s=100000 + i))
    send = call("hr", "send_email", session, to="x@outside.example", subject="s", body=str(100000 + i))
    engine.record(
        send, {"decision": engine.decide(send).action, "reason": "", "executed": False, "is_error": True, "output": ""}
    )


def test_run_state_is_capped_and_memory_stays_flat():
    engine = Engine(PolicyStore(POLICY_FILE), audit=None)
    limit = engine.policy.current().settings["limits"]["max_active_runs"]
    for i in range(limit + 300):  # past one-off growth: interned strings, the eviction markers of earlier runs
        _one_run(engine, i)
    tracemalloc.start()
    first = limit + 300
    for i in range(first, first + limit + 100):  # fill the whole live window with traced objects
        _one_run(engine, i)
    before = tracemalloc.take_snapshot()
    for i in range(first + limit + 100, first + limit + 1100):
        _one_run(engine, i)
    after = tracemalloc.take_snapshot()
    tracemalloc.stop()
    growth = sum(s.size_diff for s in after.compare_to(before, "filename"))
    assert len(engine._sessions) <= limit
    assert growth < 2 * 1024 * 1024, f"memory grew by {growth} bytes over 1,000 extra runs"


def test_a_300kb_output_is_tracked_within_bounds_and_quickly():
    gc.collect()  # time the tracking, not the collection of the previous test's thousand runs
    store = provenance.Store()
    big = "notes: " + ("lorem ipsum dolor sit amet " * 12000)  # about 320 KB
    t = time.perf_counter()
    store.add_output("read_document", big)
    store.add_output("read_document", big)
    assert time.perf_counter() - t < 2.0
    assert store.text_bytes <= provenance.MAX_TEXT_BYTES and store.degraded


def test_a_decode_bomb_is_bounded():
    payload = "182000"
    for _ in range(12):
        payload = base64.b64encode(payload.encode()).decode()
    t = time.perf_counter()
    variants = dlp.decode_variants(payload * 4)
    assert time.perf_counter() - t < 1.0
    assert sum(len(v) for v in variants) <= 2 * dlp.MAX_DECODED_BYTES + 4 * len(payload)
