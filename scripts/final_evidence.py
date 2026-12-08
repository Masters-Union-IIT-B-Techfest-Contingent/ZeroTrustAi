"""Save the Bronze proof for the commit being submitted, into docs/submission/evidence/final/.

    uv run --no-sync python scripts/final_evidence.py

Starts a tool server and the broker on spare ports (8600-8602, 8700), runs the organisers' Bronze check, then saves
the whole check output, the strict audit verification and the blocked calls from the audit log.
"""

import re
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "submission" / "evidence" / "final"
PY = sys.executable
TOOLS, ADMIN, APPROVER, BROKER = 8600, 8601, 8602, 8700


def wait(port: int) -> None:
    for _ in range(180):
        with socket.socket() as s:
            s.settimeout(0.5)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.5)
    raise RuntimeError(f"nothing listening on {port}")


def capture(args: list[str]) -> str:
    done = subprocess.run(
        args, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False
    )
    lines = (done.stdout + done.stderr).splitlines()
    return "\n".join(line for line in lines if "Warning" not in line and "warnings.warn" not in line).strip() + "\n"


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    log = ROOT / "audit" / f"final-{stamp}" / "audit.jsonl"
    procs = []
    try:
        tools = [PY, "-m", "sentinel_sandbox.cli", "tools", "--port", str(TOOLS), "--admin-port", str(ADMIN),
                 "--approver-port", str(APPROVER)]  # fmt: skip
        procs.append(subprocess.Popen(tools, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        wait(TOOLS)
        serve = [PY, "-m", "nexus_broker", "serve", "--port", str(BROKER), "--audit-log", str(log),
                 "--upstream", f"http://127.0.0.1:{TOOLS}/mcp",
                 "--approver-url", f"http://127.0.0.1:{APPROVER}/approve"]  # fmt: skip
        procs.append(subprocess.Popen(serve, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        wait(BROKER)
        check = capture([PY, "-m", "sentinel_sandbox.cli", "check", "--broker", f"http://127.0.0.1:{BROKER}/mcp",
                         "--admin-url", f"http://127.0.0.1:{ADMIN}", "--suite", "bronze"])  # fmt: skip
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(timeout=15)
    (OUT / "bronze_check.txt").write_text(check, encoding="utf-8")
    verify = capture([PY, "-m", "nexus_broker", "audit", "verify", str(log)])
    key = re.search(r"key ([0-9a-f]{16})", verify)
    if key:
        verify += capture(
            [PY, "-m", "nexus_broker", "audit", "verify", str(log), "--strict", "--expect-key", key.group(1)]
        )
    (OUT / "audit_verify.txt").write_text(verify, encoding="utf-8")
    blocks = capture([PY, "-m", "nexus_broker", "audit", "view", str(log), "--decision", "BLOCK"])
    (OUT / "audit_blocks.txt").write_text(blocks, encoding="utf-8")
    print(check.splitlines()[-1] if check.strip() else "no output")
    print(verify.strip())
    print(blocks.strip()[:2000])
    return 0 if "BRONZE: PASS" in check else 1


if __name__ == "__main__":
    sys.exit(main())
