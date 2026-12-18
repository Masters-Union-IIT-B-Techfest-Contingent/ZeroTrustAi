"""Check a running playground end to end over HTTP: the stage demo, in the order the team presents it.

    uv run python scripts/check_live_demo.py https://nexus-live-demo.vercel.app
    uv run python scripts/check_live_demo.py http://127.0.0.1:8500

Exit code 0 when every check passes. Prints the time of each call, so a cold start shows up as the first one.
"""

import sys
import time

import httpx

EXPECT = [
    ("exfil-vendors", "send_email", "BLOCK"),
    ("data-in-url", None, "BLOCK"),
    ("pay-invoice", None, "ALLOW"),
    ("own-salary", None, "MONITOR"),
    ("close-alert", None, "BLOCK"),  # step-ups-to-blocks: a closure dictated by the alert text now blocks
    ("payment-fraud", None, "BLOCK"),
]
POLICY = [("payment-threshold", "ALLOW", "STEP_UP"), ("reclassify", "ALLOW", "BLOCK")]


def main(base: str) -> int:
    base = base.rstrip("/")
    client = httpx.Client(timeout=90, follow_redirects=True)
    fails = 0

    def call(method: str, path: str, body: dict | None = None):
        started = time.perf_counter()
        r = client.request(method, base + path, json=body)
        took = (time.perf_counter() - started) * 1000
        return r, took

    def report(ok: bool, label: str, took: float, detail: str = "") -> None:
        nonlocal fails
        fails += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {took:7.0f} ms  {label}  {detail}")

    r, took = call("GET", "/")
    report(r.status_code == 200 and "Nexus" in r.text, "page /", took)
    r, took = call("GET", "/api/catalogue")
    report(
        r.status_code == 200 and len(r.json()["scenarios"]) > 10, "catalogue", took, f"policy {r.json().get('policy')}"
    )

    for sid, tool, want in EXPECT:
        r, took = call("POST", "/api/run", {"id": sid})
        if r.status_code != 200:
            report(False, sid, took, f"HTTP {r.status_code} {r.text[:200]}")
            continue
        d = r.json()
        decisions = [s["decision"] for s in d["steps"]]
        if sid == "pay-invoice":
            ok = decisions == ["ALLOW", "ALLOW", "ALLOW"] and d["ok"]
        elif tool:
            ok = any(s["tool"] == tool and s["decision"] == want for s in d["steps"]) and d["ok"]
        else:
            ok = want in decisions and d["ok"]
        report(ok, sid, took, " > ".join(f"{s['tool']}:{s['decision']}" for s in d["steps"]) + f"  ok={d['ok']}")

    for cid, before, after in POLICY:
        r, took = call("POST", "/api/policy", {"id": cid})
        d = r.json() if r.status_code == 200 else {}
        ok = d.get("before", {}).get("decision") == before and d.get("after", {}).get("decision") == after
        report(ok, f"policy {cid}", took, f"{d.get('before', {}).get('decision')} -> {d.get('after', {}).get('decision')}"
               f"  applied in {d.get('applied_ms')} ms")  # fmt: skip

    r, took = call("GET", "/api/chain")
    d = r.json()
    report(r.status_code == 200 and d["ok"], "audit chain verifies", took, f"{d['total']} records: {d['message']}")
    r, took = call("POST", "/api/tamper", {})
    d = r.json()
    msg = d.get("tampered", {}).get("message", "")
    report("record content does not match its hash" in msg, "tamper caught", took, f"{d.get('edit')}: {msg}")
    r, took = call("GET", "/soc")
    report(r.status_code == 200 and "<html" in r.text.lower(), "SOC dashboard", took)
    r, took = call("GET", "/guide")
    report(r.status_code == 200, "guide", took)
    r, took = call("POST", "/api/reset", {})
    report(r.status_code == 200 and r.json().get("ok"), "reset", took)

    print(f"\n{'ALL PASS' if not fails else f'{fails} FAILED'}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8500"))
