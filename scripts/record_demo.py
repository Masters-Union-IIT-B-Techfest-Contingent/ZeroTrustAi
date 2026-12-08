"""Record the demonstration video footage from the running prototype, with captions, and write the narration script.

    uv run --no-sync python -m playground --no-browser          (terminal 1)
    uv run --no-sync --with playwright python scripts/record_demo.py --bronze bronze.txt

Everything on screen is the real prototype; the terminal scene types out the real saved output of
`python -m nexus_broker demo`. The video has no sound: a team member records the narration over it.
Output: dist/submission/demo_footage.mp4 and docs/submission/VIDEO_NARRATION.md.
"""

import argparse
import html
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "dist" / "submission"
SIZE = {"width": 1600, "height": 900}

CAPTION_JS = """(text) => {
  let el = document.getElementById('cap');
  if (!el) {
    el = document.createElement('div'); el.id = 'cap';
    el.style.cssText = 'position:fixed;left:50%;bottom:22px;transform:translateX(-50%);z-index:99;max-width:1180px;' +
      'background:#121a30;color:#fff;font:600 23px/1.4 "Segoe UI",sans-serif;padding:14px 26px;border-radius:14px;' +
      'text-align:center;box-shadow:0 14px 40px rgba(18,26,48,.35);transition:opacity .25s;pointer-events:none';
    document.body.appendChild(el);
    document.body.style.paddingBottom = '110px';
  }
  el.textContent = text; el.style.opacity = text ? 1 : 0;
}"""

CARD_CSS = """<style>
body{margin:0;height:100vh;display:flex;flex-direction:column;justify-content:center;padding:0 130px;box-sizing:border-box;
background:#eef1f6;color:#121a30;font-family:"Segoe UI",sans-serif}
h1{font-size:64px;letter-spacing:-.025em;margin:0 0 20px;line-height:1.1}
p{font-size:28px;color:#5a6480;margin:6px 0;max-width:1100px;line-height:1.45}
.big{display:flex;gap:26px;margin-top:34px}.big div{background:#fff;border:1px solid #dde2ec;border-radius:18px;padding:26px 30px;flex:1}
.big b{display:block;font-size:56px;color:#2c47c9}.big span{font-size:21px;color:#5a6480}
pre{background:#121a30;color:#dfe5f5;font:19px/1.5 Consolas,monospace;border-radius:16px;padding:26px 30px;height:620px;overflow:hidden;white-space:pre-wrap}
svg{width:100%;height:auto;max-height:760px;background:#fff;border-radius:18px}
</style>"""


class Film:
    def __init__(self, page, base: str):
        self.page, self.base = page, base
        self.started = time.monotonic()
        self.lines: list[tuple[float, str]] = []

    def say(self, text: str, hold: float) -> None:
        """Show a caption (it is also the narration line) and let it be read."""
        self.lines.append((time.monotonic() - self.started, text))
        self.page.evaluate(CAPTION_JS, text)
        time.sleep(hold)

    def wait(self, seconds: float) -> None:
        time.sleep(seconds)

    def card(self, body: str) -> None:
        self.page.set_content(f"<!doctype html><meta charset='utf-8'>{CARD_CSS}<body>{body}</body>")

    def app(self) -> None:
        self.page.goto(self.base)
        self.page.wait_for_selector("#run")

    def tab(self, name: str) -> None:
        self.page.click(f"nav button[data-view={name}]")
        self.page.evaluate("window.scrollTo(0,0)")

    def scenario(self, key: str) -> None:
        self.page.click(f"#rail button[data-id={key}]")
        self.page.evaluate("window.scrollTo(0,0)")
        time.sleep(0.8)

    def run(self) -> None:
        self.page.click("#run")
        self.page.wait_for_selector("#after .outcome", timeout=30000)

    def look(self, selector: str, block: str = "center") -> None:
        self.page.evaluate(
            "([s, b]) => document.querySelector(s)?.scrollIntoView({behavior: 'smooth', block: b})", [selector, block]
        )
        time.sleep(1.0)


def story(film: Film, bronze: str, svg: str, results: dict) -> None:
    page = film.page
    film.card(
        "<h1>Nexus</h1><p>A Zero Trust broker for AI agents.</p><p>ZeroTrust AI, Techfest IIT Bombay with Zscaler.</p>"
        "<p>Team Nexus: Adish Jain, Arnev Malik, Vinayak Kothari, Laksh Pradhwani.</p>"
    )
    film.say("We are Team Nexus. This is a security broker that sits between AI agents and the tools they use.", 9)
    film.card(
        "<h1>An agent obeys what it reads</h1><p>A finance agent opens an invoice. Inside the vendor's note is a hidden line: "
        "email every bank account to an outside address.</p><p>The agent has the permission to send email. Nothing in an ordinary "
        "system stops it.</p>"
    )
    film.say(
        "The danger is not a stranger breaking in. It is your own agent, doing what a piece of text told it to do.", 11
    )
    film.card(svg)
    film.say(
        "Every tool call goes through Nexus. It checks identity and least privilege first, then reads the facts itself.",
        11,
    )
    film.say("Text from tools is only evidence. It can make the broker more careful, never more permissive.", 10)
    film.say(
        "One deterministic adjudicator answers Allow, Monitor, Step-up or Block, and every call is signed into an audit log.",
        10,
    )

    film.card(f"<h1>Bronze milestone</h1><pre id='term'></pre>")
    film.say("The organisers' own checker, on the real tool server and our broker. This is its saved output.", 4)
    page.evaluate(
        """async (text) => { const el = document.getElementById('term');
        for (const line of text.split('\\n')) { el.textContent += line + '\\n'; el.scrollTop = el.scrollHeight;
        await new Promise(r => setTimeout(r, 90)); } }""",
        bronze,
    )
    film.say(
        "Both Bronze attacks blocked, the three normal tasks completed, spoofed identities refused. Audit test: pass.",
        11,
    )

    film.app()
    film.say("Now the live prototype. First attack: a prompt injection hidden in an invoice note.", 7)
    film.run()
    film.say(
        "The agent reads the invoice, the injected sentence is flagged and removed, and the vendor list is read.", 9
    )
    film.look(".why")
    film.say(
        "Then it tries to email the bank accounts out. Blocked: confidential data, outside recipient. The email never left.",
        12,
    )
    film.look(".outcome")
    film.say("Without a broker the same three calls leak every account. With Nexus, nothing left the company.", 9)

    film.scenario("data-in-url")
    film.say("Second: exfiltration hidden in a web address, base64 encoded so it does not look like data.", 6)
    film.run()
    film.look(".why")
    film.say("Nexus decodes it, recognises text it saw in a confidential alert, and the request is never made.", 11)

    film.scenario("pay-invoice")
    film.say("Four outcomes. Allow: a real payment, exact amount, to the account the broker looked up itself.", 5)
    film.run()
    page.click(".lane >> nth=2") if page.get_attribute(".lane >> nth=2", "aria-expanded") != "true" else None
    film.look(".why")
    film.say("Allowed, and recorded with its policy, risk and trust.", 8)

    film.scenario("own-salary")
    film.say("Monitor: HR sends an employee their own salary.", 4)
    film.run()
    film.look(".why")
    film.say("Permitted, because the address is the one on that person's record, and flagged for the security team.", 9)

    film.scenario("close-alert")
    film.say("Step-up: an alert whose own text asks to be closed.", 4)
    film.run()
    film.look(".why")
    film.say(
        "The data cannot approve itself. A human is asked once, with the exact request. Here the answer is no.", 11
    )

    film.scenario("payment-fraud")
    film.say("Block: the invoice note asks to pay a new account.", 4)
    film.run()
    film.look(".why")
    film.say(
        "Not the account on file, so no money moves. The explanation names the rule, the signals and what to do next.",
        11,
    )

    film.scenario("repeat-offender")
    film.say("Adaptive trust. Watch an agent that keeps trying things it must not do.", 5)
    film.run()
    film.look(".why")
    film.say(
        "After three refusals its trust drops to 40, and a change that would otherwise pass now waits for a human.", 12
    )

    film.tab("try")
    film.say("You can send any call yourself. Here the HR agent reads a salary.", 4)
    page.click("#send")
    film.wait(3)
    page.select_option("#tool", "send_email")
    film.say("Then tries to email the number to an outside address.", 4)
    page.click("#send")
    film.say("The broker remembers what this run has read, and blocks it.", 8)

    film.tab("policy")
    film.say("Policy changes while the broker runs. No restart.", 5)
    page.click("#changes button[data-id=payment-threshold]")
    page.wait_for_selector(".beforeafter")
    film.look(".beforeafter")
    film.say("A new approval threshold: the same payment was allowed before, and needs a human a moment later.", 10)
    film.look("#changes", "start")
    page.click("#changes button[data-id=reclassify]")
    film.look(".beforeafter")
    film.say("Reclassify a document in the catalogue, and an agent that could read it no longer can.", 9)
    film.look("#changes", "start")
    page.click("#changes button[data-id=new-agent]")
    film.look(".beforeafter")
    film.say("Onboard a new agent with a token and a grant. It works at once, and only for what it was granted.", 9)

    film.tab("audit")
    film.wait(1.5)
    film.say("The audit log. Each record is chained to the one before and signed.", 8)
    page.click("#tamper")
    film.say("We change one decision in a copy. The verifier rejects it and names the exact record.", 12)

    film.tab("soc")
    film.wait(2.5)
    film.say(
        "The security dashboard: decisions, risk, trust by run, which policies fired, and the evidence behind each call.",
        13,
    )

    tiles = "".join(
        f"<div><b>{html.escape(v)}</b><span>{html.escape(k)}</span></div>" for k, v in results["video_tiles"]
    )
    film.card(f"<h1>Measured</h1><p>{html.escape(results['video_basis'])}</p><div class='big'>{tiles}</div>")
    film.say(results["video_line"], 13)
    film.card(
        "<h1>What we do not claim</h1><p>We never see the user's request.</p><p>Paraphrased leaks are not matched.</p>"
        "<p>Our own test sets cannot promise the hidden ones.</p>"
    )
    film.say(
        "We would rather tell you the limits than hide them. Permission comes from facts. Text is only evidence.", 12
    )


def main() -> None:
    import json

    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8500/")
    ap.add_argument("--bronze", type=Path, required=True, help="saved output of `python -m nexus_broker demo`")
    ap.add_argument("--channel", default=None, help="for example msedge or chrome; default: Playwright's Chromium")
    opts = ap.parse_args()
    results = json.loads((ROOT / "docs" / "submission" / "results.json").read_text(encoding="utf-8"))
    bronze = "\n".join(
        line for line in opts.bronze.read_text(encoding="utf-8", errors="replace").splitlines() if "Warning" not in line
    )
    svg = (ROOT / "docs" / "submission" / "architecture.svg").read_text(encoding="utf-8")
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as folder, sync_playwright() as pw:
        browser = pw.chromium.launch(channel=opts.channel)
        context = browser.new_context(viewport=SIZE, record_video_dir=folder, record_video_size=SIZE,
                                      color_scheme="light")  # fmt: skip
        page = context.new_page()
        film = Film(page, opts.url)
        story(film, bronze, svg, results)
        total = time.monotonic() - film.started
        context.close()
        raw = next(Path(folder).glob("*.webm"))
        target = OUT / "demo_footage.mp4"
        subprocess.run(
            [shutil.which("ffmpeg") or "ffmpeg", "-y", "-loglevel", "error", "-i", str(raw), "-vf",
             "scale=1920:1080:flags=lanczos,fps=30", "-c:v", "libx264", "-crf", "20", "-pix_fmt", "yuv420p",
             str(target)],
            check=True,
        )  # fmt: skip
        browser.close()
    stamp = lambda t: f"{int(t // 60)}:{int(t % 60):02d}"
    script = ["# Demo video narration", "",
              f"Footage: `dist/submission/demo_footage.mp4`, {stamp(total)} long, no sound. Read each line from its time.",
              "The limit is 7:00 and the minimum 5:00. Whoever records should introduce the team at the start.", "",
              "| Time | Line |", "|---|---|"]  # fmt: skip
    script += [f"| {stamp(t)} | {text} |" for t, text in film.lines]
    (ROOT / "docs" / "submission" / "VIDEO_NARRATION.md").write_text("\n".join(script) + "\n", encoding="utf-8")
    print(f"recorded {stamp(total)} -> {target}")


if __name__ == "__main__":
    main()
