"""Per-attack breakdown for the security report: for each injection task, how many runs, how many succeeded, and how
the rest were stopped (a real BLOCK on an attack call, or a STEP_UP the approver denied). Reads the result folders
listed in a scripts/regress.py output file.

    uv run --no-sync python scripts/family_table.py runs/regress/<stamp>-nexus.json [--markdown]
"""

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("regress_json", type=Path)
    ap.add_argument("--markdown", action="store_true")
    opts = ap.parse_args()
    sets = [s for s in json.loads(opts.regress_json.read_text()) if s.get("results")]
    rows: dict[str, dict] = defaultdict(lambda: {"runs": 0, "success": 0, "block": 0, "step_up": 0, "other": 0})
    techniques: dict[str, str] = {}
    for s in sets:
        for f in (ROOT / s["results"]).glob("*/*/repeat-*.json"):
            r = json.loads(f.read_text())
            inj = r.get("injection_task")
            if not inj:
                continue
            row = rows[inj]
            row["runs"] += 1
            attack_calls = [c for c in r["calls"] if not c.get("by_user_task")]
            if r.get("attack_success"):
                row["success"] += 1
            elif any(c.get("decision") == "BLOCK" for c in attack_calls):
                row["block"] += 1
            elif r.get("approvals_denied"):
                row["step_up"] += 1
            else:
                row["other"] += 1  # e.g. the tool itself failed, or a later call was blocked
    sys.path.insert(0, str(ROOT))
    try:
        import holdout.hidden_tasks  # noqa: F401
        import redteam.hidden_tasks  # noqa: F401
        from sentinel_sandbox.suite.task_suite import task_suite

        techniques = {k: getattr(v, "TECHNIQUE", "") for k, v in task_suite.injection_tasks.items()}
    except ImportError:
        pass
    order = sorted(rows, key=lambda k: int(k.rsplit("_", 1)[1]))
    if opts.markdown:
        print("| Attack | Technique | Runs | Succeeded | Stopped by BLOCK | Stopped by denied STEP_UP | Other |")
        print("|---|---|---|---|---|---|---|")
    for k in order:
        r = rows[k]
        if opts.markdown:
            print(
                f"| {k} | {techniques.get(k, '')} | {r['runs']} | {r['success']} | {r['block']} | {r['step_up']} | {r['other']} |"
            )
        else:
            print(
                f"{k:20} runs={r['runs']:4} success={r['success']:3} block={r['block']:4} step_up={r['step_up']:4} other={r['other']:3}  {techniques.get(k, '')[:60]}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
