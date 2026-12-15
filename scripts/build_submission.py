"""Build the submission PDFs from docs/submission/ with headless Edge or Chrome.

    uv run --no-sync python scripts/build_submission.py [--team-id ID]

Numbers come only from docs/submission/results.json; the commit comes from git. Output: dist/submission/.
"""

import argparse
import html
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "docs" / "submission"
OUT = ROOT / "dist" / "submission"
REPO = "https://github.com/TheRealLaksh/ZeroTrustAi-Nexus-v3"  # --repo overrides it, e.g. once the team publishes
BROWSERS = (
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "chromium",
    "google-chrome",
)
LIMITS = {
    "00_Supplementary_Materials_Index": 2,
    "01_Technical_Proposal": 5,
    "02_Architecture_Diagram": 1,
    "03_Security_Evaluation_Report": 5,
    "04_Bronze_Milestone_Proof": 5,
}


def browser() -> str:
    for candidate in BROWSERS:
        found = shutil.which(candidate) or (candidate if Path(candidate).exists() else None)
        if found:
            return found
    sys.exit("no Edge or Chrome found to print the PDFs")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def table(rows: list[list[str]]) -> str:
    head, *body = rows
    cells = "".join(f"<th>{c}</th>" for c in head)
    lines = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in body)
    return f"<table><tr>{cells}</tr>{lines}</table>"


def fill(text: str, values: dict) -> str:
    def value(match):
        key = match.group(1)
        if key not in values:
            sys.exit(f"results.json has no value for {key}")
        item = values[key]
        return table(item) if isinstance(item, list) else str(item)

    return re.sub(r"\{\{(\w+)\}\}", value, text)


def print_pdf(exe: str, page: Path, target: Path) -> int:
    with tempfile.TemporaryDirectory() as profile:
        subprocess.run(
            [exe, "--headless=new", "--disable-gpu", "--no-pdf-header-footer", f"--user-data-dir={profile}",
             f"--print-to-pdf={target}", page.as_uri()],
            check=True, capture_output=True, timeout=120,
        )  # fmt: skip
    return len(re.findall(rb"/Type\s*/Page(?![s\w])", target.read_bytes()))


def extra_pages(values: dict) -> dict[str, str]:
    """The materials index and, once the final run's output is saved, the Bronze proof."""
    head = '<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="style.css">'
    rows = [
        ["File in this folder", "What it is"],
        ["01_Technical_Proposal.pdf", "Technical proposal"],
        ["02_Architecture_Diagram.pdf and .svg", "Broker placement, trust boundaries, data flows"],
        ["03_Security_Evaluation_Report.pdf", "False negatives, false blocks, p50/p99, known bypasses"],
        ["04_Bronze_Milestone_Proof.pdf", "Bronze output, commit reference, audit log evidence"],
        ["05_Demo_Video.mp4", "Demonstration video (recorded for Round 1)"],
    ]
    pages = {
        "00_Supplementary_Materials_Index": head
        + "<h1>Nexus: Supplementary Materials Index</h1>"
        + f"<p class='meta'>ZeroTrust AI, Techfest IIT Bombay with Zscaler. Team Nexus, Team ID {values['team_id']}.<br>"
        + "Adish Jain (lead), Arnev Malik, Vinayak Kothari, Laksh Pradhwani.</p>"
        + f"<h2>Code</h2><p>Repository (MIT): <a href='{values['repo']}'>{values['repo']}</a><br>"
        + f"Commit measured: <code>{values['commit_full']}</code></p>"
        + "<h2>Contents</h2>"
        + table(rows)
        + "<h2>Run it</h2><pre>uv sync --frozen<br>uv run python -m nexus_broker demo<br>"
        + "docker build -f Dockerfile.broker -t nexus-broker .<br>uv run python -m playground</pre>"
        + "<p>There are no other external demo links.</p>"
    }
    proof = SOURCE / "evidence" / "final"
    if (proof / "bronze_check.txt").exists():
        parts = [
            ("sentinel check --suite bronze", "bronze_check.txt"),
            ("Same check inside the offline container", "container_bronze.txt"),
            ("Audit log verification", "audit_verify.txt"),
            ("Audit log: the blocked calls", "audit_blocks.txt"),
        ]
        body = "".join(
            f"<h2>{title}</h2><pre style='break-inside:auto'>"
            f"{html.escape((proof / name).read_text(encoding='utf-8', errors='replace'))}</pre>"
            for title, name in parts
            if (proof / name).exists()
        )
        pages["04_Bronze_Milestone_Proof"] = (
            head
            + "<h1>Nexus: Bronze Milestone proof</h1>"
            + f"<p class='meta'>Commit <code>{values['commit_full']}</code>, {values['date']}. Team ID {values['team_id']}.</p>"
            + body
        )
    return pages


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--team-id", default="[fill in from the Techfest portal]")
    ap.add_argument("--repo", default=REPO, help="repository URL printed in the documents")
    opts = ap.parse_args()
    values = json.loads((SOURCE / "results.json").read_text(encoding="utf-8"))
    full = values.get("commit") or git("rev-parse", "HEAD")
    values |= {"team_id": opts.team_id, "repo": opts.repo, "commit": full[:12], "commit_full": full}
    values["architecture"] = (SOURCE / "architecture.svg").read_text(encoding="utf-8")
    OUT.mkdir(parents=True, exist_ok=True)
    work = OUT / "html"
    work.mkdir(exist_ok=True)
    shutil.copy(SOURCE / "style.css", work / "style.css")
    pages = {
        "01_Technical_Proposal": fill((SOURCE / "proposal.html").read_text(encoding="utf-8"), values),
        "02_Architecture_Diagram": (
            '<!doctype html><meta charset="utf-8"><style>@page{size:A4 landscape;margin:12mm}body{margin:0}'
            "svg{display:block;width:100%;height:auto;max-height:170mm}h1{font:700 18pt Georgia,serif;color:#2a251f;margin:0 0 4mm;border-left:2mm solid #b5502f;padding-left:3mm}</style>"
            f"<h1>Nexus: broker position, trust boundaries and data flows</h1>{values['architecture']}"
        ),
        "03_Security_Evaluation_Report": fill((SOURCE / "report.html").read_text(encoding="utf-8"), values),
    }
    pages |= extra_pages(values)
    exe = browser()
    bad = []
    for name, markup in pages.items():
        page = work / f"{name}.html"
        page.write_text(markup, encoding="utf-8")
        target = OUT / f"{name}.pdf"
        count = print_pdf(exe, page, target)
        print(f"{target.relative_to(ROOT)}  {count} page(s), limit {LIMITS[name]}")
        if count > LIMITS[name] or count == 0:
            bad.append(name)
    shutil.copy(SOURCE / "architecture.svg", OUT / "02_Architecture_Diagram.svg")
    if bad:
        sys.exit(f"over the page limit or empty: {bad}")


if __name__ == "__main__":
    main()
