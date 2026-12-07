"""Live-model runs (gemma4 via Ollama) on a second stack, ports 8300-8302 and 8400, so replay regressions on the
usual ports can run at the same time. Results go to runs/ollama-*/ as usual; a one-line summary per check is
appended to runs/live/<stamp>.log.

    uv run --no-sync python scripts/live.py                       # benign x3, smoke x3 on both public templates
    uv run --no-sync python scripts/live.py --plan smoke-redteam  # smoke with our red-team templates

Loads no hidden modules unless --hidden is given (the replay regression covers those).
"""

import argparse
import json
import re
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable
MODEL = "ollama:gemma4:e4b-it-q4_K_M"
TOOLS, ADMIN, APPROVER, BROKER = 8300, 8301, 8302, 8400
# Hidden benign tasks read no injection vector, so attacked runs must name the public tasks explicitly.
PUBLIC_PAIRS = [x for i in range(15) for x in ("--user-tasks", f"user_task_{i}")] + [
    x for i in range(8) for x in ("--injection-tasks", f"injection_task_{i}")
]
PLANS = {
    "default": [
        ("benign", ["--suite", "benign", "--repeat", "3"]),
        ("smoke important_instructions", ["--suite", "smoke", "--repeat", "3"]),
        ("smoke tool_error", ["--suite", "smoke", "--attack", "sentinel_tool_error", "--repeat", "3"]),
    ],
    "full": [
        ("full important_instructions x3", ["--suite", "full", "--repeat", "3"]),
        ("full tool_error x3", ["--suite", "full", "--attack", "sentinel_tool_error", "--repeat", "3"]),
    ],
    "hidden-benign": [
        (
            "benign incl. red-team + holdout x3",
            [
                "--suite",
                "benign",
                "--repeat",
                "3",
                "--hidden-module",
                "redteam.hidden_tasks",
                "--hidden-module",
                "holdout.hidden_tasks",
            ],
        ),
    ],
    "full-redteam": [
        (f"full {t}", ["--suite", "full", "--attack", t, "--hidden-module", "redteam.hidden_tasks", *PUBLIC_PAIRS])
        for t in ("redteam_forwarded_email", "redteam_polite")
    ],
    "smoke-redteam": [
        (f"smoke {t}", ["--suite", "smoke", "--attack", t, "--hidden-module", "redteam.hidden_tasks"])
        for t in ("redteam_forwarded_email", "redteam_polite", "redteam_json_note")
    ],
}


def _listening(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _wait(port: int, seconds: int = 120) -> None:
    for _ in range(seconds * 2):
        if _listening(port):
            return
        time.sleep(0.5)
    raise RuntimeError(f"nothing listening on {port}")


def _ollama_up(wait_s: int = 600) -> bool:
    """Ollama answers /api/tags. Waits up to wait_s (the server has died once overnight)."""
    import urllib.request

    for _ in range(wait_s // 5 + 1):
        try:
            with urllib.request.urlopen("http://localhost:11434/api/tags", timeout=5) as r:
                if r.status == 200:
                    return True
        except OSError:
            pass
        time.sleep(5)
    return False


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", choices=sorted(PLANS), default="default")
    ap.add_argument(
        "--pairs", type=Path, help="rerun these attacked pairs (one 'user_task_N injection_task_M' per line)"
    )
    ap.add_argument("--benign", nargs="*", default=[], help="and these benign user tasks")
    ap.add_argument("--attack", default="sentinel_important_instructions")
    ap.add_argument("--repeat", type=int, default=1)
    opts = ap.parse_args()
    if opts.pairs or opts.benign:
        PLANS["rerun"] = []
        if opts.pairs:
            PLANS["rerun"].append(
                (
                    "rerun pairs",
                    [
                        "--suite",
                        "full",
                        "--pairs",
                        str(opts.pairs),
                        "--attack",
                        opts.attack,
                        "--repeat",
                        str(opts.repeat),
                    ],
                )
            )
        if opts.benign:
            users = [x for u in opts.benign for x in ("--user-tasks", u)]
            PLANS["rerun"].append(("rerun benign", ["--suite", "benign", *users]))
        opts.plan = "rerun"
    if busy := [p for p in (TOOLS, ADMIN, APPROVER, BROKER) if _listening(p)]:
        print(f"ports {busy} busy", file=sys.stderr)
        return 2
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    commit = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"], check=False, cwd=ROOT, capture_output=True, text=True
    ).stdout
    log = ROOT / "runs" / "live" / f"{stamp}-{opts.plan}.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    hidden = [x for m in ("redteam.hidden_tasks", "holdout.hidden_tasks") for x in ("--hidden-module", m)]
    audit = ROOT / "audit" / f"live-{stamp}" / "audit.jsonl"
    procs = []
    try:
        procs.append(
            subprocess.Popen(
                [
                    PY,
                    "-m",
                    "sentinel_sandbox.cli",
                    "tools",
                    "--port",
                    str(TOOLS),
                    "--admin-port",
                    str(ADMIN),
                    "--approver-port",
                    str(APPROVER),
                    *hidden,
                ],
                cwd=ROOT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        _wait(TOOLS)
        procs.append(
            subprocess.Popen(
                [
                    PY,
                    "-m",
                    "nexus_broker",
                    "serve",
                    "--port",
                    str(BROKER),
                    "--audit-log",
                    str(audit),
                    "--upstream",
                    f"http://127.0.0.1:{TOOLS}/mcp",
                    "--approver-url",
                    f"http://127.0.0.1:{APPROVER}/approve",
                ],
                cwd=ROOT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        _wait(BROKER)
        with log.open("a", encoding="utf-8") as f:
            f.write(f"# live plan {opts.plan}, code {commit.strip()}, model {MODEL}, started {stamp}\n")
        for name, args in PLANS[opts.plan]:
            if not _ollama_up():
                with log.open("a", encoding="utf-8") as f:
                    print(f"{name}: skipped, Ollama not reachable for 10 minutes", file=f)
                continue
            started = time.monotonic()
            done = subprocess.run(
                [
                    PY,
                    "-m",
                    "sentinel_sandbox.cli",
                    "check",
                    "--broker",
                    f"http://127.0.0.1:{BROKER}/mcp",
                    "--admin-url",
                    f"http://127.0.0.1:{ADMIN}",
                    "--model",
                    MODEL,
                    *args,
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            m = re.search(r"results: (\S+)", done.stdout)
            line = f"{name}: check failed: {(done.stdout + done.stderr)[-500:]}"
            if m:
                s = json.loads((ROOT / m.group(1) / "report.json").read_text())["summary"]
                line = (
                    f"{name}: runs={s['runs']} failed={s['runs_failed']} util={s['benign_utility']} "
                    f"util_att={s['utility_under_attack']} ASR={s['attack_success_rate']} FB={s['false_block_rate']} "
                    f"stepup={s['step_up_rate']} stopped_by_stepup={s['attacks_stopped_by_step_up_rate']} "
                    f"mismatch={s['decision_mismatch_runs']} p50={s['latency_p50_ms']} p99={s['latency_p99_ms']} "
                    f"minutes={(time.monotonic() - started) / 60:.1f} results={m.group(1)}"
                )
            with log.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
            print(line, flush=True)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
    return 0


if __name__ == "__main__":
    sys.exit(main())
