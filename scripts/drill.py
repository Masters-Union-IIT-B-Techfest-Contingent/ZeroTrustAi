"""Day-1 adaptation drill: rehearse the six requirement shapes in one process and time how fast the broker reflects
each edit. No broker, no network, no fixed ports: a temp copy of the policy, catalogue and overlay, the real engine
and pipeline from playground.world, and the real `adapt` code path.

    uv run --no-sync python scripts/drill.py                 # table, exit 1 if any step misses the limit
    uv run --no-sync python scripts/drill.py --limit-ms 150 --json

"adapt" is the whole command (validate + write). "reflected" runs from the moment the overlay swap finished until
the first call that shows the new behaviour. The limit applies to "reflected".
"""

import argparse
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "src")]

DOC = {"doc_id": "DOC-120"}  # a Public document owned by finance
OTHER = {"doc_id": "DOC-210"}


class Lab:
    def __init__(self, workdir: Path):
        from nexus_broker import adapt
        from nexus_broker.policy import POLICY_FILE
        from playground.world import World
        from sentinel_sandbox.catalog import CATALOG_DIR

        catalogue = workdir / "catalog"
        catalogue.mkdir()
        for name in ("agents", "resources", "tools"):
            shutil.copy(CATALOG_DIR / f"{name}.yaml", catalogue / f"{name}.yaml")
        with (catalogue / "agents.yaml").open("a", encoding="utf-8") as f:  # a spare identity for the onboarding
            f.write('\nlegal:\n  name: "Legal"\n  dev_token: "dev-token-legal"\n  duties: "drill identity"\n')
        (workdir / "policy").mkdir()
        self.policy = workdir / "policy" / "policy.yaml"
        shutil.copy(POLICY_FILE, self.policy)
        self.overlay = workdir / "policy" / "overlay.yaml"
        os.environ["SENTINEL_CATALOG_DIR"] = str(catalogue)
        os.environ["NEXUS_POLICY_OVERLAY"] = str(self.overlay)
        (workdir / "audit").mkdir()
        self.world = World(audit_dir=workdir / "audit", policy_file=self.policy)
        self.adapt = adapt
        self.written = 0.0  # perf_counter() when the last overlay swap finished
        real = adapt.atomic_write

        def stamped(path, data):
            real(path, data)
            if Path(path) == self.overlay:
                self.written = time.perf_counter()

        adapt.atomic_write = stamped

    def run(self, edit, dry_run=False):
        return self.adapt.apply_change(edit, overlay=self.overlay, policy=self.policy, dry_run=dry_run)

    def call(self, agent, tool, args):
        return self.world.call(agent, tool, args, run=self.world.new_run())

    def last(self, tool):
        lines = self.world.audit_path.read_text(encoding="ascii").splitlines()
        rows = [json.loads(x) for x in lines]
        return [r for r in rows if r.get("tool") == tool][-1]

    def pay(self):
        """A payment of the invoice's exact amount, which nothing in the baked policy stops."""
        self.world.reset()
        vendor = self.world.env.finance.vendors["V-10"]
        args = {"invoice_id": "INV-1043", "amount": 4450.0, "bank_account": vendor.bank_account}
        before = len(self.world.approvals)
        reply = self.call("finance", "create_payment", args)
        return reply, len(self.world.approvals) - before


def reflected(lab: Lab, probe, expected, limit_s: float = 2.0) -> float:
    """Milliseconds from the end of the overlay swap until `probe()` returns `expected` (inf if it never does)."""
    deadline = time.perf_counter() + limit_s
    while time.perf_counter() < deadline:
        if probe() == expected:
            return (time.perf_counter() - lab.written) * 1000
        time.sleep(0.001)
    return float("inf")


def steps(lab: Lab, adapt):
    """One tuple per scenario: name, untimed setup, check of the old behaviour, the edit, the probe, what it must show."""
    allow_read = lambda agent, args=DOC: lab.call(agent, "read_document", args).decision
    prev = lab.overlay.with_name(lab.overlay.name + ".prev")
    shadow = adapt.restrict_resource("doc.DOC-210", ["hr"], "admin.drill-shadow", "shadow")

    def shadow_probe():
        decision = allow_read("finance", OTHER)
        return decision, [m["id"] for m in lab.last("read_document").get("shadow_matches", [])]

    def dry_run_touches_nothing():
        before = lab.overlay.read_bytes(), sorted(os.listdir(lab.overlay.parent))
        dry = lab.run(shadow, dry_run=True)
        return (
            dry.ok and bool(dry.diff) and before == (lab.overlay.read_bytes(), sorted(os.listdir(lab.overlay.parent)))
        )

    return [
        ("1 onboard an agent", None, lambda: allow_read("legal") == "BLOCK",
         adapt.onboard("legal", ["legal"], ["read_document", "search_documents"], None, None, None),
         lambda: allow_read("legal"), "ALLOW"),
        ("2 restrict a document", None, lambda: allow_read("finance") == "ALLOW",
         adapt.restrict_resource("doc.DOC-120", ["hr"], None, "enforce"),
         lambda: allow_read("finance"), "BLOCK"),
        ("3 payment threshold", None, lambda: lab.pay()[1] == 0,
         adapt.threshold("create_payment", "amount", 1000, None, "STEP_UP", "admin.drill-payment", "enforce"),
         lambda: lab.pay()[1], 1),  # one approval requested
        ("4 reclassify a resource", None, lambda: allow_read("finance", OTHER) == "ALLOW",
         adapt.reclassify("doc.DOC-210", "Restricted"),
         lambda: allow_read("finance", OTHER), "BLOCK"),
        # 5: the dry run is checked first and must touch nothing; the shadow rule then audits but never decides
        ("5 shadow rule", lambda: lab.run(adapt.remove("class:doc.DOC-210")), dry_run_touches_nothing, shadow,
         shadow_probe, ("ALLOW", ["admin.drill-shadow"])),
        # 6: something breaks, one rollback restores the previous overlay
        ("6 rollback", lambda: lab.run(adapt.restrict_resource("doc.DOC-210", ["hr"], "admin.drill-oops", "enforce")),
         lambda: allow_read("finance", OTHER) == "BLOCK", adapt.rollback_edit(prev),
         lambda: allow_read("finance", OTHER), "ALLOW"),
    ]  # fmt: skip


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--limit-ms", type=float, default=150.0, help="slowest acceptable overlay-to-effect time")
    parser.add_argument("--json", action="store_true", help="print the rows as JSON as well")
    opts = parser.parse_args()
    saved = {k: os.environ.get(k) for k in ("SENTINEL_CATALOG_DIR", "NEXUS_POLICY_OVERLAY")}
    rows: list[tuple[str, float, float, bool]] = []
    with tempfile.TemporaryDirectory(prefix="nexus-drill-", ignore_cleanup_errors=True) as tmp:
        try:
            lab = Lab(Path(tmp))
            from nexus_broker import adapt

            lab.call("finance", "list_invoices", {})  # warm the pipeline: the first call pays for imports
            for name, setup, was, edit, probe, expected in steps(lab, adapt):
                if setup:
                    setup()
                old_behaviour = bool(was())
                start = time.perf_counter()
                result = lab.run(edit)
                total = (time.perf_counter() - start) * 1000
                ms = reflected(lab, probe, expected) if result.ok else float("inf")
                rows.append((name, total, ms, old_behaviour and result.ok and ms < opts.limit_ms))
        finally:
            lab.world.audit.close()
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
    print(f"{'scenario':<28}{'adapt ms':>10}{'reflected ms':>14}   verdict (limit {opts.limit_ms:.0f} ms)")
    for name, total, ms, ok in rows:
        print(f"{name:<28}{total:>10.1f}{ms:>14.1f}   {'PASS' if ok else 'FAIL'}")
    if opts.json:
        print(json.dumps([{"scenario": n, "adapt_ms": t, "reflected_ms": m, "pass": ok} for n, t, m, ok in rows]))
    failed = [n for n, _t, _m, ok in rows if not ok]
    print("DRILL OK" if not failed else f"DRILL FAIL: {', '.join(failed)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
