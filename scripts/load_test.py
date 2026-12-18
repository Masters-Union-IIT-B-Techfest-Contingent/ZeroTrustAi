"""Concurrency proof: 40 MCP sessions x 25 calls = 1,000 calls through the broker, then the audit chain is checked.

  python scripts/load_test.py --broker http://127.0.0.1:8200/mcp --audit-log audit/audit.jsonl   # a running broker
  python scripts/load_test.py --inprocess                                                          # no ports at all

Exit status is non-zero on any failed call or if the audit log does not verify with 1 tool_call record per call.
The latency targets (p50 <= 10 ms, p99 <= 40 ms) are reported; they fail the run only with --strict.
"""

import argparse
import asyncio
import json
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # run from a checkout without installing it

from nexus_broker.audit.verify import verify_log
from nexus_broker.compat import RUN_HEADER

TARGET_P50_MS, TARGET_P99_MS = 10.0, 40.0


def pick(agent: str | None, tool: str | None) -> tuple[str, str, str]:
    """An agent, a read tool without arguments it is granted, and the agent's token, from the catalogue and policy."""
    from nexus_broker.policy import POLICY_FILE, load_snapshot

    snap = load_snapshot(POLICY_FILE)
    for name, info in snap.agents_catalogue.items():
        if agent not in (None, name):
            continue
        granted = [*snap.agents[name]["tools"]["core"], *snap.agents[name]["tools"]["conditional"]]
        reads = [
            t
            for t in granted
            if snap.tools_catalogue[t]["action"] == "read" and "{" not in snap.tools_catalogue[t]["resource"]
        ]
        reads.sort(key=lambda t: (not t.startswith("list_"), t))
        if tool in reads or (tool is None and reads):
            return name, tool or reads[0], info["dev_token"]
    raise SystemExit("no agent/tool pair found in the catalogue; pass --agent and --tool")


async def over_mcp(url: str, agent: str, tool: str, token: str, sessions: int, calls: int, prefix: str):
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared._httpx_utils import create_mcp_http_client

    latencies, errors = [], []

    async def session(i: int) -> None:
        headers = {"Authorization": f"Bearer {token}", "x-sentinel-agent": agent, RUN_HEADER: f"{prefix}-{i}"}
        async with Client(streamable_http_client(url, http_client=create_mcp_http_client(headers=headers))) as client:
            for _ in range(calls):
                started = time.perf_counter()
                try:
                    result = await client.call_tool(tool, {})
                    if result.is_error:
                        errors.append(f"is_error {result.meta}")
                except Exception as e:  # noqa: BLE001
                    errors.append(type(e).__name__)
                latencies.append((time.perf_counter() - started) * 1000)

    await asyncio.gather(*(session(i) for i in range(sessions)))
    return latencies, errors


async def in_process(audit_path: Path, agent: str, tool: str, token: str, sessions: int, calls: int, prefix: str):
    from nexus_broker.audit.log import AuditLog
    from nexus_broker.engine import Engine
    from nexus_broker.policy import POLICY_FILE, PolicyStore
    from nexus_broker.server import Pipeline

    log = AuditLog(audit_path, "load-test-token")
    pipeline = Pipeline(Engine(PolicyStore(POLICY_FILE), log), None)
    latencies, errors = [], []

    async def upstream(name: str, args: dict, who: str):
        return "ok", False  # a stub tool server: this measures the broker, not a tool

    async def session(i: int) -> None:
        headers = {"authorization": f"Bearer {token}", "x-sentinel-agent": agent, RUN_HEADER: f"{prefix}-{i}"}
        for _ in range(calls):
            started = time.perf_counter()
            result = await pipeline.call(headers, tool, {}, upstream)
            if result.is_error:
                errors.append(str(result.meta))
            latencies.append((time.perf_counter() - started) * 1000)

    await asyncio.gather(*(session(i) for i in range(sessions)))
    await pipeline.aclose()
    log.close()
    return latencies, errors


def audited(path: Path, prefix: str) -> tuple[bool, int, str]:
    result = verify_log(path)
    count = 0
    for line in path.read_text(encoding="ascii").splitlines():
        record = json.loads(line)
        if record.get("event") == "tool_call" and str(record.get("run_id", "")).startswith(prefix):
            count += 1
    return result.ok, count, result.message


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--broker", default=None, help="MCP URL of a running broker, e.g. http://127.0.0.1:8200/mcp")
    ap.add_argument("--inprocess", action="store_true", help="drive the pipeline directly with a stub tool server")
    ap.add_argument("--audit-log", type=Path, default=None, help="the running broker's audit.jsonl, readable here")
    ap.add_argument("--sessions", type=int, default=40)
    ap.add_argument("--calls", type=int, default=25)
    ap.add_argument("--agent", default=None)
    ap.add_argument("--tool", default=None)
    ap.add_argument("--strict", action="store_true", help="also fail when the latency targets are missed")
    a = ap.parse_args()
    if not a.broker and not a.inprocess:
        ap.error("give --broker URL or --inprocess")
    agent, tool, token = pick(a.agent, a.tool)
    prefix = f"load-{int(time.time())}"
    expected = a.sessions * a.calls
    tmp = Path(tempfile.mkdtemp(prefix="nexus-load-")) / "audit.jsonl"
    started = time.perf_counter()
    if a.inprocess:
        latencies, errors = asyncio.run(in_process(tmp, agent, tool, token, a.sessions, a.calls, prefix))
        log_path = tmp
    else:
        latencies, errors = asyncio.run(over_mcp(a.broker, agent, tool, token, a.sessions, a.calls, prefix))
        log_path = a.audit_log
    wall = time.perf_counter() - started
    cut = statistics.quantiles(latencies, n=100, method="inclusive") if len(latencies) > 1 else [0.0] * 99
    p50, p99 = statistics.median(latencies), cut[98]
    print(
        f"{len(latencies)} calls of {tool} as {agent} in {wall:.1f} s ({len(latencies) / wall:.0f}/s), {len(errors)} errors"
    )
    print(f"latency p50 {p50:.1f} ms (target <= {TARGET_P50_MS:.0f})  p99 {p99:.1f} ms (target <= {TARGET_P99_MS:.0f})")
    bad = bool(errors) or len(latencies) != expected
    if log_path is None:
        print("audit chain: not checked (pass --audit-log with the broker's audit.jsonl)")
    else:
        ok, count, message = audited(log_path, prefix)
        print(
            f"audit chain: {'OK' if ok else 'FAIL'} ({message}); {count} of {expected} tool_call records for this run"
        )
        bad = bad or not ok or count != expected
    missed = p50 > TARGET_P50_MS or p99 > TARGET_P99_MS
    if missed:
        print("latency targets missed" + ("" if a.strict else " (reported only; use --strict to fail)"))
    return 1 if bad or (a.strict and missed) else 0


if __name__ == "__main__":
    sys.exit(main())
