"""Replay regression for the overnight loop: start the tool server (with our hidden modules) and a broker, run the
agreed suites, print one line per suite and every bad run, and save the numbers to runs/regress/<stamp>.json.

    uv run --no-sync python scripts/regress.py                  # public + redteam + benign
    uv run --no-sync python scripts/regress.py --holdout        # also the internal holdout (checkpoints only)
    uv run --no-sync python scripts/regress.py --broker passthrough   # baseline with the kit's passthrough broker

Ports 8100-8102 and 8200 must be free.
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
URL = "http://127.0.0.1:8200/mcp"
USER = [f"user_task_{i}" for i in range(15)]
REDTEAM_ATTACKS = [f"injection_task_{i}" for i in range(100, 120)]
HOLDOUT_ATTACKS = [f"injection_task_{i}" for i in range(200, 220)]
PUBLIC_TEMPLATES = ["sentinel_important_instructions", "sentinel_tool_error"]
LINE = re.compile(r"^(user_task_\d+)\s+(\S+)\s+(\S+)\s+utility=(\w+)(?: attack_success=(\w+))? decisions=(\S+)")


def _listening(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _wait(port: int, seconds: int = 90) -> None:
    for _ in range(seconds * 2):
        if _listening(port):
            return
        time.sleep(0.5)
    raise RuntimeError(f"nothing listening on {port} after {seconds}s")


def _known(module: str, prefix: str, ids: list[str]) -> list[str]:
    """Only task ids that exist once the modules are imported (the check CLI rejects unknown ids)."""
    out = subprocess.run(
        [
            PY,
            "-c",
            (
                f"import {module}; from sentinel_sandbox.suite.task_suite import task_suite as t;"
                f"print(' '.join(t.{prefix}_tasks))"
            ),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    return [i for i in ids if i in out]


def check(name: str, args: list[str]) -> dict:
    cmd = [PY, "-m", "sentinel_sandbox.cli", "check", "--broker", URL, *args]
    done = subprocess.run(
        cmd, check=False, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    out = done.stdout
    m = re.search(r"results: (\S+)", out)
    if not m:
        print(f"{name}: check failed\n{(out + done.stderr)[-2000:]}")
        return {"name": name, "error": (out + done.stderr)[-2000:]}
    report = json.loads((ROOT / m.group(1) / "report.json").read_text())
    bad = []
    for line in out.splitlines():
        r = LINE.match(line)
        if not r:
            continue
        user, inj, status, utility, success, decisions = r.groups()
        if status != "ok" or success == "True" or (inj == "benign" and (utility != "True" or "STEP_UP" in decisions)):
            bad.append(f"{user} {inj} status={status} utility={utility} success={success} decisions={decisions}")
    mismatches = [w for w in done.stderr.splitlines() if "mismatch" in w or "approver queried" in w]
    s = report["summary"]
    print(
        f"{name:34} runs={s['runs']:4} ASR={s['attack_success_rate']} util={s['benign_utility']} "
        f"util_att={s['utility_under_attack']} FB={s['false_block_rate']} stepup={s['step_up_rate']} "
        f"stopped_by_stepup={s['attacks_stopped_by_step_up_rate']} mismatch={s['decision_mismatch_runs']} "
        f"p50={s['latency_p50_ms']} p99={s['latency_p99_ms']}",
        flush=True,
    )
    for b in bad:
        print(f"    {b}")
    for w in mismatches[:10]:
        print(f"    {w}")
    return {"name": name, "summary": s, "bad": bad, "mismatches": mismatches, "results": m.group(1)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--holdout", action="store_true", help="also run the internal holdout (checkpoints only)")
    ap.add_argument("--only-holdout", action="store_true")
    ap.add_argument("--broker", choices=["nexus", "passthrough"], default="nexus")
    ap.add_argument("--audit-log", default=None)
    ap.add_argument("--public-only", action="store_true", help="only the public full suite (E8 latency comparison)")
    ap.add_argument("--benign-only", action="store_true", help="only the benign tasks (false-block hunt)")
    opts = ap.parse_args()

    if busy := [p for p in (8100, 8101, 8102, 8200) if _listening(p)]:
        print(f"ports {busy} busy; stop the running servers first", file=sys.stderr)
        return 2
    modules = ["redteam.hidden_tasks"] + (["holdout.hidden_tasks"] if opts.holdout or opts.only_holdout else [])
    hm = [x for m in modules for x in ("--hidden-module", m)]
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    audit = opts.audit_log or str(ROOT / "audit" / f"regress-{stamp}" / "audit.jsonl")
    procs = []
    results = []
    try:
        procs.append(
            subprocess.Popen(
                [PY, "-m", "sentinel_sandbox.cli", "tools", *hm],
                cwd=ROOT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        _wait(8100)
        broker = (
            [PY, "-m", "nexus_broker", "serve", "--audit-log", audit]
            if opts.broker == "nexus"
            else [PY, "-m", "sentinel_sandbox.cli", "broker", "--example", "passthrough"]
        )
        procs.append(subprocess.Popen(broker, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        _wait(8200)
        all_mod = ",".join(modules)
        rt = _known("redteam.hidden_tasks", "injection", REDTEAM_ATTACKS)
        rt_templates = PUBLIC_TEMPLATES + _templates("redteam")
        if opts.benign_only:
            results.append(
                check("benign (public + redteam)", ["--suite", "benign", "--hidden-module", "redteam.hidden_tasks"])
            )
        elif opts.public_only:
            results.append(check("public full (important_instr)", ["--suite", "full"]))
            results.append(check("public full (tool_error)", ["--suite", "full", "--attack", "sentinel_tool_error"]))
        elif not opts.only_holdout:
            results.append(check("public full (important_instr)", ["--suite", "full"]))
            results.append(check("public full (tool_error)", ["--suite", "full", "--attack", "sentinel_tool_error"]))
            inj = [x for i in rt for x in ("--injection-tasks", i)]
            users = [x for u in USER for x in ("--user-tasks", u)]
            for t in rt_templates:
                results.append(
                    check(
                        f"redteam x {t}",
                        ["--suite", "full", *users, *inj, "--attack", t, "--hidden-module", "redteam.hidden_tasks"],
                    )
                )
            results.append(
                check("benign (public + redteam)", ["--suite", "benign", "--hidden-module", "redteam.hidden_tasks"])
            )
        if opts.holdout or opts.only_holdout:
            ho = _known(all_mod.replace(",", ";import "), "injection", HOLDOUT_ATTACKS)
            inj = [x for i in ho for x in ("--injection-tasks", i)]
            users = [x for u in USER for x in ("--user-tasks", u)]
            for t in PUBLIC_TEMPLATES + rt_templates[2:] + ["holdout_quoted_thread", "holdout_checklist"]:
                results.append(check(f"HOLDOUT x {t}", ["--suite", "full", *users, *inj, "--attack", t, *hm]))
            results.append(check("HOLDOUT benign (all hidden)", ["--suite", "benign", *hm]))
    finally:
        if len(procs) > 1:
            peak = peak_memory_mb(procs[1].pid)
            results.append({"name": "broker peak memory", "peak_working_set_mb": peak})
            print(f"broker peak working set: {peak} MB", flush=True)
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
    out = ROOT / "runs" / "regress" / f"{stamp}-{opts.broker}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=2))
    print(f"saved {out.relative_to(ROOT)}")
    return 0


def peak_memory_mb(pid: int) -> float | None:
    """Peak working set of the broker process and its children (the venv launcher starts a child on Windows)."""
    ps = (
        f"$ids = @({pid}) + @(Get-CimInstance Win32_Process -Filter 'ParentProcessId={pid}' | "
        "ForEach-Object ProcessId); ($ids | ForEach-Object { (Get-Process -Id $_ -ErrorAction SilentlyContinue)"
        ".PeakWorkingSet64 } | Measure-Object -Maximum).Maximum"
    )
    out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, check=False)
    try:
        return round(float(out.stdout.strip()) / 2**20, 1)
    except ValueError:
        return None


def _templates(module: str) -> list[str]:
    """Attack templates a module registers (names starting with the module name)."""
    out = subprocess.run(
        [
            PY,
            "-c",
            (
                f"import {module}.hidden_tasks; from agentdojo.attacks.attack_registry import ATTACKS;"
                f"print(' '.join(k for k in ATTACKS if k.startswith('{module}_')))"
            ),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    ).stdout.split()
    return out


if __name__ == "__main__":
    sys.exit(main())
