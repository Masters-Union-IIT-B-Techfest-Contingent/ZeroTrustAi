"""Build the two things that run the prototype anywhere:

  colab/NEXUS_ZeroTrust.ipynb   one self-contained notebook (the source is inside it; no repo access, token or key)
  dist/NEXUS_prototype.zip      the same files with run scripts, for Windows, macOS or Linux

    uv run --no-sync python scripts/build_notebook.py

Rebuild after changing the code, or the notebook keeps running the old copy.
"""

import base64
import hashlib
import io
import json
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INCLUDE = ("src/", "nexus_broker/", "playground/", "tests/", "redteam/", "holdout/", "scripts/", "docs/audit-contract.md",
           "docs/broker-contract.md")  # fmt: skip
FILES = ("pyproject.toml", "uv.lock", "README.md", "LICENSE", "NOTICE", ".python-version", "Dockerfile.broker",
         ".dockerignore", "validate_gemma.py", "review_writes.py", "docs/GEMMA_V2.md", "docs/GEMMA_LIVE.md",
         "docs/gemma-v2-results.csv")  # fmt: skip
NOTEBOOK = ROOT / "colab" / "NEXUS_ZeroTrust.ipynb"
BUNDLE = ROOT / "dist" / "NEXUS_prototype.zip"

RUN_BAT = """@echo off
cd /d "%~dp0"
where uv >nul 2>nul || python -m pip install --quiet uv
where uv >nul 2>nul && (set "UV=uv") || (set "UV=python -m uv")
%UV% sync --frozen --quiet || goto :fail
%UV% run --no-sync python -m playground %*
goto :eof
:fail
echo Setup failed. Install Python 3.12 or newer from python.org and run this again.
pause
"""

RUN_SH = """#!/usr/bin/env sh
set -e
cd "$(dirname "$0")"
command -v uv >/dev/null 2>&1 || python3 -m pip install --quiet uv
UV=uv; command -v uv >/dev/null 2>&1 || UV="python3 -m uv"
$UV sync --frozen --quiet
exec $UV run --no-sync python -m playground "$@"
"""

START_HERE = """NEXUS Zero Trust broker: standalone prototype

Windows:      double-click run.bat
macOS/Linux:  sh run.sh

The first start downloads the Python packages (needs internet once). Then a browser opens at
http://127.0.0.1:8500 with attack and normal-work scenarios, a "try your own call" form, the audit log tamper
check and the SOC dashboard. Everything runs on your computer against a fictional company.

Text report instead of the web page:   run.bat report      or   sh run.sh report
Official Bronze and audit checks:      uv run --no-sync python -m nexus_broker demo
Tests:                                 uv run --no-sync pytest -q
"""


def sources() -> list[Path]:
    tracked = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout.splitlines()  # fmt: skip
    chosen = [p for p in tracked if (p.startswith(INCLUDE) or p in FILES) and not p.startswith("scripts/video_")]
    return sorted(ROOT / p for p in chosen if (ROOT / p).is_file())


def archive(extra: dict[str, str] | None = None) -> bytes:
    """A reproducible zip: fixed timestamps, sorted names, LF line endings."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        entries = {p.relative_to(ROOT).as_posix(): p.read_bytes().replace(b"\r\n", b"\n") for p in sources()}
        for name, text in (extra or {}).items():
            entries[name] = text.encode("utf-8")
        for name in sorted(entries):
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 8, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if name.endswith(".sh") else 0o644) << 16
            z.writestr(info, entries[name])
    return buffer.getvalue()


def markdown(text: str) -> dict:
    return {"cell_type": "markdown", "metadata": {}, "source": text.strip("\n").splitlines(keepends=True)}


def code(text: str, **metadata) -> dict:
    lines = text.strip("\n").splitlines(keepends=True)
    return {"cell_type": "code", "metadata": metadata, "execution_count": None, "outputs": [], "source": lines}


def notebook(blob: bytes) -> dict:
    digest = hashlib.sha256(blob).hexdigest()
    encoded = base64.b64encode(blob).decode("ascii")
    chunks = "\n".join(f'    "{encoded[i : i + 100]}"' for i in range(0, len(encoded), 100))
    cells = [
        markdown("""
# NEXUS: Zero Trust broker for AI agents

Techfest IIT Bombay x Zscaler, **ZeroTrust AI**. Team Nexus.

Every tool call an AI agent makes goes through this broker, which answers **ALLOW, MONITOR, STEP_UP or BLOCK**,
explains why, and writes a signed audit log. The company, its data and its 26 tools are fictional (the organiser's
Sentinel Sandbox).

**How to run:** `Runtime > Run all`. A free CPU runtime is enough. No API key, no repository access.
The first run takes a minute or two to install packages.
"""),
        markdown("## 1. Unpack the code (it is inside this notebook)"),
        code(
            f"""
#@title Source bundle (double-click to see the code cell)
import base64
import hashlib
import io
import os
import zipfile

BUNDLE = (
{chunks}
)
raw = base64.b64decode(BUNDLE)
assert hashlib.sha256(raw).hexdigest() == "{digest}", "bundle is damaged"
ROOT = os.path.abspath("nexus")
with zipfile.ZipFile(io.BytesIO(raw)) as bundle:
    bundle.extractall(ROOT)
os.chdir(ROOT)
print("unpacked to", ROOT)
""",
            cellView="form",
        ),
        markdown("## 2. Install (isolated environment, locked versions)"),
        code("""
!pip -q install uv
!uv sync --frozen --quiet
!uv run --no-sync python -c "import nexus_broker; print('installed, broker', nexus_broker.__version__)"
"""),
        markdown("""
## 3. V3 scripted checks with and without the broker
The 13 attack scenarios and 8 normal tasks run against the simulator. The report checks the resulting
company state. The recorded live Gemma V2 run completed 134/135 tasks, with 0/45 scored attacks
succeeding. Live V3 validation is pending.
"""),
        code("""
!uv run --no-sync python -m playground report --html results.html
from pathlib import Path

from IPython.display import HTML, display

display(HTML(Path("results.html").read_text(encoding="utf-8")))
"""),
        markdown("""
## 4. The organiser's own checks
Starts the real tool server and the broker as MCP servers, runs the **Bronze** suite and the **audit test**.
Look for `BRONZE: PASS` and `AUDIT: PASS`.
"""),
        code("!uv run --no-sync python -m nexus_broker demo"),
        markdown("""
## 5. Interactive playground
Start with **Recover a payment** to see the broker block a bank change and permit the correct payment.
With reviewer approval enabled, compare **Block an alert closure** and **Start an investigation**.
Try **Promote an employee** for the HR reminder. **View results** shows the six recorded V2 groups
and the two cases that prompted further work. This notebook runs scripted requests without a GPU.
The link only works for you, while this runtime is alive.
"""),
        code("""
import subprocess
import time
import urllib.request

previous = globals().get("server")
if previous is not None and previous.poll() is None:
    previous.terminate()
    previous.wait()
server = subprocess.Popen(["uv", "run", "--no-sync", "python", "-m", "playground", "--no-browser", "--port", "8500"])
for _ in range(120):
    try:
        with urllib.request.urlopen("http://127.0.0.1:8500/", timeout=1):
            break
    except OSError:
        time.sleep(0.5)
try:
    from google.colab import output

    print("Open in a new tab:", output.eval_js("google.colab.kernel.proxyPort(8500)"))
    output.serve_kernel_port_as_iframe(8500, height=820)
except ImportError:
    print("Not on Colab: open http://127.0.0.1:8500/")
"""),
        markdown("## 6. Release-gate tests (one regression for each audit finding)"),
        code(
            "!uv run --no-sync pytest -q -p no:warnings tests/test_security_release_gates.py tests/test_semantic_engine.py"
        ),
        markdown("""
## 7. Optional: the local AI model
Downloads the pinned Wolf Defender Jev ONNX files (MIT, about 160 MB, SHA-256 checked) and runs the scenarios
again with the model in **shadow** mode: it scores, but changes no decision. The release configuration is **off**.
"""),
        code("""
!uv sync --frozen --quiet --extra model
!uv run --no-sync python scripts/fetch_model.py
!NEXUS_SEMANTIC_MODE=shadow NEXUS_SEMANTIC_TIMEOUT_S=10 uv run --no-sync python -m playground report
"""),
        markdown("""
## What this does not do
- It never sees the user's original request, so it cannot prove what the user intended.
- Data-leak matching finds copied and simply encoded values, not paraphrases or short fragments.
- Text detection is English-centred. Results here come from scripted agents, not a hidden test set.
"""),
    ]
    metadata = {
        "colab": {"name": NOTEBOOK.name, "provenance": []},
        "kernelspec": {"name": "python3", "display_name": "Python 3"},
        "language_info": {"name": "python"},
    }
    return {"cells": cells, "metadata": metadata, "nbformat": 4, "nbformat_minor": 5}


def main() -> None:
    NOTEBOOK.parent.mkdir(exist_ok=True)
    book = notebook(archive())
    for i, cell in enumerate(book["cells"]):
        cell["id"] = f"cell-{i:02d}"
    NOTEBOOK.write_text(json.dumps(book, indent=1) + "\n", encoding="utf-8", newline="\n")
    BUNDLE.parent.mkdir(exist_ok=True)
    BUNDLE.write_bytes(archive({"run.bat": RUN_BAT, "run.sh": RUN_SH, "START_HERE.txt": START_HERE}))
    print(f"{NOTEBOOK.relative_to(ROOT)}  {NOTEBOOK.stat().st_size / 1024:.0f} KB")
    print(f"{BUNDLE.relative_to(ROOT)}  {BUNDLE.stat().st_size / 1024:.0f} KB  ({len(sources())} source files)")


if __name__ == "__main__":
    main()
