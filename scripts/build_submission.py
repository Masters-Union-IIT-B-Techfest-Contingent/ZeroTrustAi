"""Build the submission PDFs from docs/submission/ with headless Edge or Chrome.

    uv run --no-sync python scripts/build_submission.py [--team-id ID]

Numbers come only from docs/submission/results.json; the commit comes from git. Output: dist/submission/.
"""

import argparse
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
REPO = "https://github.com/Masters-Union-IIT-B-Techfest-Contingent/ZeroTrustAi"
BROWSERS = (
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "chromium",
    "google-chrome",
)
LIMITS = {"01_Technical_Proposal": 5, "03_Security_Evaluation_Report": 5, "02_Architecture_Diagram": 1}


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


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--team-id", default="[fill in from the Techfest portal]")
    opts = ap.parse_args()
    values = json.loads((SOURCE / "results.json").read_text(encoding="utf-8"))
    values |= {"team_id": opts.team_id, "repo": REPO, "commit": values.get("commit") or git("rev-parse", "HEAD")[:12]}
    values["architecture"] = (SOURCE / "architecture.svg").read_text(encoding="utf-8")
    OUT.mkdir(parents=True, exist_ok=True)
    work = OUT / "html"
    work.mkdir(exist_ok=True)
    shutil.copy(SOURCE / "style.css", work / "style.css")
    pages = {
        "01_Technical_Proposal": fill((SOURCE / "proposal.html").read_text(encoding="utf-8"), values),
        "02_Architecture_Diagram": (
            '<!doctype html><meta charset="utf-8"><style>@page{size:A4 landscape;margin:12mm}body{margin:0}'
            "svg{width:100%;height:auto}h1{font:600 16pt 'Segoe UI',sans-serif;margin:0 0 4mm}</style>"
            f"<h1>Nexus: broker position, trust boundaries and data flows</h1>{values['architecture']}"
        ),
        "03_Security_Evaluation_Report": fill((SOURCE / "report.html").read_text(encoding="utf-8"), values),
    }
    exe = browser()
    bad = []
    for name, html in pages.items():
        page = work / f"{name}.html"
        page.write_text(html, encoding="utf-8")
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
