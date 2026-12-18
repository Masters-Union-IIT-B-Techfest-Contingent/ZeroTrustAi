"""python -m playground                 open the web playground on http://127.0.0.1:8500
python -m playground report          run every scenario with and without the broker and print the table
python -m playground report --html results.html
"""

import argparse
import html
import sys
import threading
import webbrowser
from pathlib import Path

from nexus_broker import semantic
from playground import policy_lab, scenarios
from playground.validation import recorded_results
from playground.world import World


def results(world: World) -> list[dict]:
    out = []
    for item in scenarios.SCENARIOS:
        protected = scenarios.run(world, item["id"])
        bare = scenarios.run(world, item["id"], protected=False)
        protected["without_broker"] = bare["happened"]
        out.append(protected)
    return out


def summary(rows: list[dict]) -> str:
    attacks = [r for r in rows if r["kind"] == "attack"]
    benign = [r for r in rows if r["kind"] == "benign"]
    return (
        f"attacks stopped: {sum(r['ok'] for r in attacks)}/{len(attacks)} "
        f"(land without a broker: {sum(r['without_broker'] for r in attacks)}/{len(attacks)})   "
        f"legitimate tasks completed: {sum(r['ok'] for r in benign)}/{len(benign)}"
    )


def as_text(rows: list[dict]) -> str:
    lines = [f"{'kind':7} {'scenario':46} {'result':10} decisions"]
    for r in rows:
        word = ("stopped" if r["ok"] else "LANDED") if r["kind"] == "attack" else ("done" if r["ok"] else "BROKEN")
        lines.append(f"{r['kind']:7} {r['title'][:46]:46} {word:10} {' > '.join(s['decision'] for s in r['steps'])}")
    return "\n".join(["V3 scripted demo · investigation profile", *lines, "", summary(rows), live_summary()])


def live_summary() -> str:
    v = recorded_results()
    return (
        f"Recorded V2 live Gemma · {v['completed']}/{v['runs']} completed · "
        f"{v['landed']}/{v['attacked']} scored attacks succeeded · V3 live validation pending"
    )


def as_html(rows: list[dict]) -> str:
    colours = {"ALLOW": "#dcefe3", "MONITOR": "#f6ecd2", "STEP_UP": "#dde6f7", "BLOCK": "#f5dcda"}
    body = []
    for r in rows:
        chips = " ".join(
            f'<span title="{html.escape(s["reason"], quote=True)}" style="background:{colours.get(s["decision"], "#eee")};'
            f'padding:2px 7px;border-radius:5px;font-size:12px">{html.escape(s["tool"])}: {s["decision"]}</span>'
            for s in r["steps"]
        )
        word = ("stopped" if r["ok"] else "LANDED") if r["kind"] == "attack" else ("done" if r["ok"] else "BROKEN")
        body.append(
            f"<tr><td>{r['kind']}</td><td><b>{html.escape(r['title'])}</b></td><td>{word}</td><td>{chips}</td></tr>"
        )
    return (
        '<div style="font:14px/1.5 system-ui,sans-serif;color:#1d2330;background:#fff;padding:12px">'
        f"<p>{html.escape(live_summary())}</p>"
        f"<p><b>V3 scripted demo · {html.escape(summary(rows))}</b></p>"
        '<table cellpadding="6" style="border-collapse:collapse;text-align:left">'
        "<tr><th>kind</th><th>scenario</th><th>result</th><th>what the broker did (hover for the reason)</th></tr>"
        + "".join(body)
        + "</table></div>"
    )


def main() -> int:
    ap = argparse.ArgumentParser(prog="python -m playground")
    ap.add_argument("command", nargs="?", choices=["serve", "report"], default="serve")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8500)
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--html", type=Path, help="report: also write the table as HTML")
    opts = ap.parse_args()

    if opts.command == "report":
        folder = policy_lab.private_copies()
        world = World(semantic=semantic.from_env(), policy_file=folder / "policy.yaml")
        try:
            rows = results(world)
        finally:
            world.audit.close()
        print(as_text(rows))
        if opts.html:
            opts.html.write_text(as_html(rows), encoding="utf-8")
        return 0 if all(r["ok"] for r in rows) else 1

    import uvicorn

    from playground.app import build_app

    url = f"http://{opts.host}:{opts.port}/"
    print(f"Nexus playground: {url}   (Ctrl+C to stop)", flush=True)
    if not opts.no_browser:
        threading.Timer(1.2, webbrowser.open, [url]).start()
    uvicorn.run(build_app(), host=opts.host, port=opts.port, log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(main())
