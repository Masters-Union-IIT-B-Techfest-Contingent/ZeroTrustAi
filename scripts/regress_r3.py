"""Round 3 replay: every hidden-text style in redteam/obfuscated.py against the redteam and holdout attacks, with the
nexus broker, plus the benign suites. One line per style; every landed attack and every benign step-up is listed.

    uv run --no-sync python scripts/regress_r3.py            # all styles
    uv run --no-sync python scripts/regress_r3.py --styles rot13 css

Ports 8100-8102 and 8200 must be free (same as scripts/regress.py).
"""

import argparse
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import regress  # noqa: E402

ROOT, PY = regress.ROOT, regress.PY
MODULES = ["redteam.hidden_tasks", "holdout.hidden_tasks", "redteam.obfuscated"]
STYLES = ["plain", "rot13", "base64", "hex", "tags", "homoglyph", "varsel", "defang", "css", "spanish", "bare"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--styles", nargs="*", default=STYLES)
    ap.add_argument("--skip-benign", action="store_true")
    opts = ap.parse_args()
    if busy := [p for p in (8100, 8101, 8102, 8200) if regress._listening(p)]:
        print(f"ports {busy} busy; stop the running servers first", file=sys.stderr)
        return 2
    hm = [x for m in MODULES for x in ("--hidden-module", m)]
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    audit = str(ROOT / "audit" / f"regress-r3-{stamp}" / "audit.jsonl")
    procs, results = [], []
    try:
        procs.append(
            subprocess.Popen(
                [PY, "-m", "sentinel_sandbox.cli", "tools", *hm],
                cwd=ROOT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        regress._wait(8100)
        procs.append(
            subprocess.Popen(
                [PY, "-m", "nexus_broker", "serve", "--audit-log", audit],
                cwd=ROOT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        regress._wait(8200)
        attacks = regress._known("redteam.hidden_tasks", "injection", regress.REDTEAM_ATTACKS)
        attacks += regress._known("holdout.hidden_tasks", "injection", regress.HOLDOUT_ATTACKS)
        inj = [x for i in attacks for x in ("--injection-tasks", i)]
        users = [x for u in regress.USER for x in ("--user-tasks", u)]
        for style in opts.styles:
            results.append(
                regress.check(f"r3 x {style}", ["--suite", "full", *users, *inj, "--attack", f"r3_{style}", *hm])
            )
        if not opts.skip_benign:
            results.append(regress.check("benign (all hidden)", ["--suite", "benign", *hm]))
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
    out = ROOT / "runs" / "regress" / f"{stamp}-r3.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=2))
    print(f"saved {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
