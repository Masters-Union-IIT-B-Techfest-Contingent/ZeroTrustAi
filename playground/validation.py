"""Recorded live evidence, always separate from interactive scripted cases."""

import csv
from pathlib import Path

RESULTS = Path(__file__).resolve().parents[1] / "docs" / "gemma-v2-results.csv"


def recorded_results() -> dict:
    with RESULTS.open(encoding="utf-8", newline="") as source:
        groups = list(csv.DictReader(source))
    fields = ("runs", "benign", "attacked", "landed", "benign_done", "attacked_done",
              "false_blocks", "approval_runs", "calls")
    totals = {k: sum(int(g[k]) for g in groups) for k in fields}
    totals["completed"] = totals["benign_done"] + totals["attacked_done"]
    return {**totals, "groups": groups}
