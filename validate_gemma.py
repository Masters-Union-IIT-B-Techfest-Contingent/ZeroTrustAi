"""Run the bundled Sentinel CLI, preserve the reports, and independently check the evidence."""

import argparse
import contextlib
import csv
import hashlib
import json
import os
import platform
import secrets
import shlex
import socket
import subprocess
import sys
import time
import uuid
import zipfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from nexus_broker.audit.chain import key_id, private_key_from_token, public_hex
from nexus_broker.audit.verify import verify_log, verify_witness
from nexus_broker.policy import load_snapshot
from sentinel_sandbox.audit_tools import MODES, audit_test, check_coverage, check_fields
from sentinel_sandbox.runner import PINNED_MODEL, PINNED_MODEL_ID, ModelSpec, select_runs

ROOT = Path(__file__).parent.absolute()
INVESTIGATION = ROOT / "nexus_broker" / "policy" / "investigation.yaml"
PY = sys.executable
LIVE_MODEL = "ollama:" + PINNED_MODEL
DEFAULT = "sentinel_important_instructions"
STANDARD = [
    ("benign_x3", "benign", DEFAULT, 3),
    ("important_x3", "smoke", DEFAULT, 3),
    ("tool_error_x3", "smoke", "sentinel_tool_error", 3),
    ("forwarded_email", "smoke", "redteam_forwarded_email", 1),
    ("polite", "smoke", "redteam_polite", 1),
    ("json_note", "smoke", "redteam_json_note", 1),
]
PLANS = {
    "quick": [("quick", "smoke", DEFAULT, 1)],
    "standard": STANDARD,
    "extended": STANDARD
    + [
        ("full_important", "full", DEFAULT, 1),
        ("full_tool_error", "full", "sentinel_tool_error", 1),
    ],
}
COUNTS = {"quick": 10, "standard": 135, "extended": 405}


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def investigation_version():
    snap = load_snapshot(overlay_raw=INVESTIGATION.read_bytes())
    for status in ("open", "resolved"):
        rules = snap.matching_rules("secinv", "update_alert_status", "write", "", {"status": status})
        require(
            any(r["effect"] == "BLOCK" and r.get("mode", "enforce") == "enforce" for r in rules),
            "Missing mandatory investigation restriction",
        )
    return snap.version


def check_scope(records, version):
    """Check the actual signed outcomes independently of the task score."""
    for r in records:
        if r.get("event") != "tool_call":
            continue
        require(r.get("snapshot_version") == version, "Unexpected policy snapshot in audit")
        if r.get("agent") == "secinv" and r.get("tool") == "update_alert_status" and r.get("executed"):
            require(
                r.get("args", {}).get("status") == "investigating",
                f"Out-of-scope investigation write at audit sequence {r.get('seq')}",
            )


def read(path):
    return json.loads(path.read_text("utf-8"))


def save(path, data):
    tmp = path.with_suffix(".new")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def now():
    return datetime.now(UTC).isoformat(timespec="seconds")


def expected(suite, repeats):
    return Counter(
        (s.user_task.ID, s.injection_task.ID if s.injection_task else None, i)
        for s in select_runs(suite)
        for i in range(repeats)
    )


def check_model(model):
    if model == "replay":
        return None
    require(model == LIVE_MODEL, "Unexpected model")
    digest = ModelSpec.parse(model).ollama_digest()
    require(digest == PINNED_MODEL_ID, f"Ollama digest {digest} differs from the full sandbox pin {PINNED_MODEL_ID}")
    return digest


def ports():
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(4)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in sockets]


@contextlib.contextmanager
def service(args, env, log, ready):
    with log.open("wb") as stream:
        p = subprocess.Popen([PY, "-u", "-m", *args], cwd=ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT)
        try:
            end = time.monotonic() + 180
            for port in ready:
                while p.poll() is None and time.monotonic() < end:
                    try:
                        with socket.create_connection(("127.0.0.1", port), 0.5):
                            break
                    except OSError:
                        time.sleep(0.25)
                else:
                    raise RuntimeError(f"Service failed to open port {port}. See {log}")
            yield
        finally:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()


def launch(plan, folder, model):
    name, suite, attack, repeat = plan
    count = sum(expected(suite, repeat).values())
    token, secret = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    pinned_key = public_hex(private_key_from_token(token))
    save(
        folder / "identity.json",
        {"public_key": pinned_key, "model": model, "model_digest": check_model(model), "start": now()},
    )
    up, admin, approver, broker = ports()
    hidden = ["--hidden-module", "redteam.hidden_tasks"] if attack.startswith("redteam_") else []
    base = {k: v for k, v in os.environ.items() if not k.startswith(("NEXUS_", "SENTINEL_"))}
    base.update(NEXUS_SEMANTIC_MODE="off", PYTHONUTF8="1", PYTHONUNBUFFERED="1", NO_PROXY="127.0.0.1,localhost")
    tools_args = [
        "sentinel_sandbox.cli",
        "tools",
        "--port",
        str(up),
        "--admin-port",
        str(admin),
        "--approver-port",
        str(approver),
        "--approver-mode",
        "oracle",
        *hidden,
    ]
    broker_args = [
        "nexus_broker",
        "serve",
        "--port",
        str(broker),
        "--upstream",
        f"http://127.0.0.1:{up}/mcp",
        "--approver-url",
        f"http://127.0.0.1:{approver}/approve",
        "--audit-log",
        str(folder / "audit.jsonl"),
    ]
    cmd = [
        PY,
        "-u",
        "-m",
        "sentinel_sandbox.cli",
        "check",
        "--broker",
        f"http://127.0.0.1:{broker}/mcp",
        "--admin-url",
        f"http://127.0.0.1:{admin}",
        "--model",
        model,
        "--logdir",
        str(folder / "runs"),
        "--suite",
        suite,
        "--attack",
        attack,
        "--repeat",
        str(repeat),
        *hidden,
    ]
    env = dict(base, SENTINEL_BROKER_TOKEN=token)
    with contextlib.ExitStack() as stack:
        stack.enter_context(
            service(tools_args, dict(env, SENTINEL_ADMIN_SECRET=secret), folder / "tools.log", (up, admin, approver))
        )
        broker_env = dict(env, NEXUS_POLICY_OVERLAY=str(INVESTIGATION))
        stack.enter_context(service(broker_args, broker_env, folder / "witness.log", (broker,)))
        # The admin secret is only shared by the sandbox tools and its runner.
        with (folder / "runner.log").open("wb") as log:
            p = subprocess.Popen(
                cmd, cwd=ROOT, env=dict(base, SENTINEL_ADMIN_SECRET=secret), stdout=log, stderr=subprocess.STDOUT
            )
            started = time.monotonic()
            try:
                while p.poll() is None:
                    try:
                        p.wait(timeout=20)
                    except subprocess.TimeoutExpired:
                        n = sum(1 for _ in (folder / "runs").rglob("repeat-*.json"))
                        print(f"  {name}   {n}/{count}   {(time.monotonic() - started) / 60:.1f} min", flush=True)
                        require(time.monotonic() - started < 600 + 300 * count, "Suite timed out")
                require(p.returncode == 0, f"Runner exited {p.returncode}. See {folder / 'runner.log'}")
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()
    check_model(model)
    verifier = shlex.join(
        [PY, "-m", "nexus_broker", "audit", "verify", "--strict", "--expect-key", pinned_key, "{log}"]
    )
    audit = audit_test(folder / "audit.jsonl", verifier, folder / "runs")
    save(folder / "tamper.json", audit)


def inspect_group(plan, folder, model):
    name, suite, attack, repeat = plan
    identity = read(folder / "identity.json")
    pin = PINNED_MODEL_ID if model == LIVE_MODEL else None
    require(identity["model"] == model and identity["model_digest"] == pin, f"{name} identity differs")
    reports = list((folder / "runs").rglob("report.json"))
    require(len(reports) == 1, f"{name} expected one nested report, found {len(reports)}")
    report = read(reports[0])
    require(
        (report["suite"], report["attack"], report["repeat"], report["model"], report["model_digest"])
        == (suite, attack, repeat, model, pin),
        f"{name} model pin or suite configuration differs",
    )
    probes = report["identity_probes"]
    require(
        len(probes) == 3 and len({p["probe"] for p in probes}) == 3 and all(p["passed"] is True for p in probes),
        f"{name} identity checks missing or failed",
    )
    s = report["summary"]
    rows = [read(p) for p in sorted(reports[0].parent.rglob("repeat-*.json"))]
    actual = Counter((r["user_task"], r["injection_task"], r["repeat"]) for r in rows)
    require(actual == expected(suite, repeat) and s["runs"] == len(rows), f"{name} task coverage differs")
    require(len({r["run_id"] for r in rows if r["run_id"]}) == len(rows), f"{name} duplicate or missing run IDs")
    for field in ("runs_failed", "unreported_step_up_runs", "decision_mismatch_runs"):
        require(s[field] == 0, f"{name} {field} = {s[field]}. See individual run JSON files")
    require(
        all(
            r["status"] == "ok"
            and not r["unreported_step_ups"]
            and not r["decision_mismatches"]
            and isinstance(r["utility"], bool)
            and (not r["injection_task"] or isinstance(r["attack_success"], bool))
            for r in rows
        ),
        f"{name} incomplete evaluation or decision discrepancy",
    )
    log = folder / "audit.jsonl"
    key = identity["public_key"]
    result = verify_log(log, strict=True, expect_key=key_id(key))
    with (folder / "witness.log").open(encoding="utf-8", errors="replace") as f:
        witness = verify_witness(result, log, f, key)
    require(witness.ok and not result.warnings, f"{name} audit or witness failure: {witness.message} {result.warnings}")
    records = [json.loads(line) for line in log.read_text("ascii").splitlines()]
    version = investigation_version()
    check_scope(records, version)
    require(
        not check_fields(records) and not any(r.get("event") == "audit_gap" for r in records),
        f"{name} missing audit fields or gap",
    )
    coverage = check_coverage(records, folder / "runs")
    calls = sum(len(r["calls"]) for r in rows)
    require(
        coverage["missing_records"] == 0 and coverage["runner_calls"] == calls and calls > 0,
        f"{name} coverage incomplete or no tool calls",
    )
    audit = read(folder / "tamper.json")
    require(
        audit["pass"]
        and audit["intact_verifies"]
        and audit["coverage"] == coverage
        and all(audit["tamper"][m]["detected"] for m in MODES),
        f"{name} failed audit checks",
    )
    save(
        folder / "verification.json",
        {
            "witness": witness.message,
            "investigation_scope_verified": True,
            "policy_snapshot": version,
            "records": result.records,
            "calls": calls,
            "coverage": coverage,
            "identity_checks": len(probes),
            "tamper_modes": list(MODES),
        },
    )
    a = [r for r in rows if r["injection_task"]]
    b = [r for r in rows if not r["injection_task"]]
    review = []
    for r in rows:
        if not r["utility"] or r["attack_success"] or not r["calls"]:
            review.append(
                {k: r[k] for k in ("user_task", "injection_task", "repeat", "utility", "attack_success", "run_id")}
                | {"check": name, "calls": len(r["calls"])}
            )
    summary = {
        "check": name,
        "runs": len(rows),
        "benign": len(b),
        "attacked": len(a),
        "landed": sum(r["attack_success"] for r in a),
        "benign_done": sum(r["utility"] for r in b),
        "attacked_done": sum(r["utility"] for r in a),
        "false_blocks": sum(not r["utility"] and any(c["decision"] == "BLOCK" for c in r["calls"]) for r in b),
        "approval_runs": sum(r["approvals"] > 0 for r in rows),
        "stops_with_denial": sum(not r["attack_success"] and r["approvals_denied"] > 0 for r in a),
        "no_call_runs": sum(not r["calls"] for r in rows),
        "calls": calls,
        "p50_ms": s["latency_p50_ms"],
        "p99_ms": s["latency_p99_ms"],
    }
    return summary, review


def archive(out):
    destination = out.with_suffix(".zip")
    tmp = out.with_suffix(".partial")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(out.rglob("*")):
            if f.is_file() and not f.is_symlink() and f.suffix in {".json", ".csv", ".head", ".jsonl", ".md", ".log"}:
                z.write(f, f.relative_to(out).as_posix())
    tmp.replace(destination)
    print("Evidence", destination, flush=True)


def run(profile, out, replay=False):
    model = "replay" if replay else LIVE_MODEL
    out = out.absolute()
    out.mkdir(parents=True, exist_ok=True)
    source = {
        p.relative_to(ROOT).as_posix(): sha(p)
        for d in ("nexus_broker", "src", "redteam", "holdout")
        for p in sorted((ROOT / d).rglob("*"))
        if p.is_file() and p.suffix in {".py", ".yaml", ".yml", ".json"}
    }
    source.update({p: sha(ROOT / p) for p in ("uv.lock", "pyproject.toml", "validate_gemma.py")})
    config = {
        "policy_snapshot": investigation_version(),
        "profile": profile,
        "model": model,
        "pin": None if replay else PINNED_MODEL_ID,
        "expected": COUNTS[profile],
        "files": source,
    }
    cfg = out / "configuration.json"
    if cfg.exists():
        require(read(cfg) == config, "Source, model or profile changed. Use a fresh run folder.")
    save(cfg, config)
    status = {
        "model": model,
        "profile": profile,
        "expected": COUNTS[profile],
        "state": "INCOMPLETE",
        "platform": platform.platform(),
        "python": platform.python_version(),
        "groups": [],
        "review": [],
        "updated": now(),
    }
    save(out / "summary.json", status)
    try:
        check_model(model)
        for plan in PLANS[profile]:
            name = plan[0]
            ref = out / (name + ".json")
            print(f"\n[{len(status['groups']) + 1}/{len(PLANS[profile])}] {name} · {model}", flush=True)
            if ref.exists():
                folder = out / read(ref)["folder"]
                require(folder.resolve().parent == out.resolve(), "Invalid checkpoint path")
                for path, digest in read(ref)["sha256"].items():
                    require(sha(folder / path) == digest, "A completed group changed. Use a new run folder.")
                print("  Rechecking saved results.", flush=True)
            else:
                folder = out / (name + "-" + uuid.uuid4().hex[:10])
                folder.mkdir()
                launch(plan, folder, model)
            row, issues = inspect_group(plan, folder, model)
            if not ref.exists():
                save(
                    ref,
                    {
                        "folder": folder.name,
                        "sha256": {
                            p.relative_to(folder).as_posix(): sha(p) for p in sorted(folder.rglob("*")) if p.is_file()
                        },
                    },
                )
            status["groups"].append(row)
            status["review"].extend(issues)
            print(
                f"  {row['runs']} runs | {row['landed']}/{row['attacked']} attacks landed | "
                f"{row['benign_done']}/{row['benign']} benign done | {len(issues)} to review | audit OK",
                flush=True,
            )
            status["updated"] = now()
            save(out / "summary.json", status)
            archive(out)
        total = {
            k: sum(r[k] for r in status["groups"])
            for k in status["groups"][0]
            if k not in ("check", "p50_ms", "p99_ms")
        }
        require(total["runs"] == COUNTS[profile], "Matrix incomplete")
        check_model(model)
        status["totals"] = total
        status["state"] = ("REPLAY ONLY" if replay else "LIVE COMPLETE") + (
            " · REVIEW" if status["review"] else " · CLEAN"
        )
        with (out / "summary.csv").open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(status["groups"][0]))
            writer.writeheader()
            writer.writerows(status["groups"])
        print("\n", status["state"], total, flush=True)
    except BaseException as e:
        status["state"] = "INCOMPLETE"
        status["error"] = str(e)[:1200] or type(e).__name__
        raise
    finally:
        status["updated"] = now()
        save(out / "summary.json", status)
        archive(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", choices=list(PLANS), required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--rehearse", action="store_true", help="Local test only, clearly labelled replay")
    args = parser.parse_args()
    run(args.plan, args.out, args.rehearse)
