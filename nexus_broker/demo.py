"""One-command demo (DESIGN 10.2): start the tool server and the broker, score Bronze, run the audit test, clean up.

    uv run python -m nexus_broker demo

Exits 0 only when the output contains both `BRONZE: PASS` and `AUDIT: PASS`.
"""

import os
import re
import shlex
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORTS = (8100, 8101, 8102, 8200)


def _listening(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _wait(port: int, name: str, seconds: int = 90) -> None:
    for _ in range(seconds * 2):
        if _listening(port):
            return
        time.sleep(0.5)
    raise RuntimeError(f"{name} did not start listening on port {port} within {seconds}s")


def _run(args: list[str], title: str) -> tuple[int, str]:
    print(f"\n== {title}", flush=True)
    done = subprocess.run(
        args, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False
    )
    out = done.stdout + done.stderr
    tail = "\n".join(out.strip().splitlines()[-12:])
    print(tail, flush=True)
    return done.returncode, out


def run_demo() -> int:
    busy = [p for p in PORTS if _listening(p)]
    if busy:
        print(f"ports {busy} are in use; stop the running tool server or broker first.", file=sys.stderr)
        return 2
    py = sys.executable
    audit_dir = ROOT / "audit" / f"demo-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}"
    audit_log = audit_dir / "audit.jsonl"
    children: list[subprocess.Popen] = []
    try:
        print("starting the Acme Global tool server ...", flush=True)
        children.append(
            subprocess.Popen([py, "-m", "sentinel_sandbox.cli", "tools"], cwd=ROOT, stdout=subprocess.DEVNULL)
        )
        _wait(8100, "tool server")
        profile = ROOT / "nexus_broker" / "policy" / "investigation.yaml"
        if not profile.is_file():
            raise FileNotFoundError(profile)
        print(f"starting the Nexus broker with the investigation profile (audit log {audit_log}) ...", flush=True)
        children.append(
            subprocess.Popen(
                [py, "-m", "nexus_broker", "serve", "--audit-log", str(audit_log)],
                cwd=ROOT, stdout=subprocess.DEVNULL, env=dict(os.environ, NEXUS_POLICY_OVERLAY=str(profile)),
            )
        )
        _wait(8200, "broker")
        _, check = _run(
            [py, "-m", "sentinel_sandbox.cli", "check", "--broker", "http://127.0.0.1:8200/mcp", "--suite", "bronze"],
            "Bronze",
        )
        results = re.search(r"^results: (.+)$", check, re.MULTILINE)
        verify = shlex.join([py, "-m", "nexus_broker", "audit", "verify", "{log}"])
        audit_args = [py, "-m", "sentinel_sandbox.cli", "audit", "test", str(audit_log), "--verify", verify]
        if results:
            audit_args += ["--runs", results.group(1).strip()]
        _, audit = _run(audit_args, "Audit trail")
    finally:
        for child in children:
            child.terminate()
        for child in children:
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
    ok = "BRONZE: PASS" in check and "AUDIT: PASS" in audit
    print("\nDEMO " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1
