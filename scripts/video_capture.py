# ruff: noqa: BLE001
"""Capture the running playground for the video: real UI motion, at 2x, with the position of every element shown.

    uv run --no-sync python -m playground --no-browser                         (terminal 1)
    uv run --no-sync --with playwright python scripts/video_capture.py         (terminal 2)

The page runs in slow motion while frames are taken, so its own animations come out smooth at full resolution.
Output: dist/video/capture/<clip>/*.jpg and dist/video/capture/clips.json
"""

import argparse
import base64
import json
import os
import shutil
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "dist" / "video" / "capture"
VIEW = {"width": 1600, "height": 1300}
SLOW = 5

SLOW_JS = f"""
  const later = window.setTimeout;
  window.setTimeout = (f, ms, ...a) => later(f, (ms || 0) * {SLOW}, ...a);
  addEventListener('DOMContentLoaded', () => {{
    const s = document.createElement('style');
    s.textContent = '::-webkit-scrollbar{{display:none}} .rail{{max-height:none!important}}';
    document.head.appendChild(s);
  }});
"""

RECTS_JS = """(wanted) => {
  const out = {};
  for (const [name, selector] of Object.entries(wanted)) {
    const all = [...document.querySelectorAll(selector)];
    if (!all.length) continue;
    const boxes = all.map(e => e.getBoundingClientRect()).filter(r => r.width > 0);
    if (!boxes.length) continue;
    const x = Math.min(...boxes.map(r => r.left)), y = Math.min(...boxes.map(r => r.top));
    const x2 = Math.max(...boxes.map(r => r.right)), y2 = Math.max(...boxes.map(r => r.bottom));
    out[name] = [x, y, x2 - x, y2 - y];
  }
  return out;
}"""


class Camera:
    def __init__(self, page, cdp):
        self.page, self.cdp = page, cdp
        self.clips: dict[str, dict] = {}

    def shot(self) -> bytes:
        return base64.b64decode(
            self.cdp.send("Page.captureScreenshot", {"format": "jpeg", "quality": 90})["data"]
        )

    def rects(self, wanted: dict) -> dict:
        return self.page.evaluate(RECTS_JS, wanted)

    def clip(self, name: str, action=None, seconds: float = 0.0, until: str = "", wanted: dict | None = None):
        """Frames from the moment of `action`, timed in the page's own (not slowed) seconds."""
        folder = OUT / name
        folder.mkdir(parents=True, exist_ok=True)
        before = self.rects(wanted or {})
        frames, last, index = [], None, 0

        def keep(at: float, data: bytes) -> None:
            nonlocal last, index
            if data == last:
                return
            (folder / f"{index:04d}.jpg").write_bytes(data)
            frames.append([round(at, 3), f"{name}/{index:04d}.jpg"])
            last, index = data, index + 1

        keep(0.0, self.shot())
        if action:
            action()
        start = time.monotonic()
        settled = None
        while action:
            at = (time.monotonic() - start) / SLOW
            keep(at + 0.02, self.shot())
            if until and settled is None and self.page.query_selector(until):
                settled = at
            done_waiting = (settled is not None and at > settled + seconds) if until else at > seconds
            if done_waiting or at > 20:
                break
        self.clips[name] = {"frames": frames, "rects": self.rects(wanted or {}), "before": before,
                            "length": frames[-1][0]}  # fmt: skip
        print(f"{name}: {len(frames)} frames, {frames[-1][0]:.2f}s", flush=True)


SCENARIO = {
    "run": "#run", "title": "#stage .head h2", "head": "#stage .head", "rail": "#rail button[aria-current=true]",
    "lanes": ".lanes", "lane0": ".lanes > div:nth-child(2) .lane", "lane1": ".lanes > div:nth-child(3) .lane",
    "lane2": ".lanes > div:nth-child(4) .lane", "why": ".why", "reason": ".why > div:first-child p",
    "facts": ".why dl", "badge": ".why .badge", "meters": ".why > div:last-child", "outcome": ".outcome",
    "stage": "#stage", "lane_last": ".lanes > div:last-child .lane", "trustlanes": ".lanes > div:nth-child(n+4) .lane",
}  # fmt: skip


def scenarios(cam: Camera) -> None:
    page = cam.page
    for name, key, pick in [
        ("injection", "exfil-vendors", None), ("url", "data-in-url", None), ("allow", "pay-invoice", "last"),
        ("monitor", "own-salary", None), ("stepup", "approved-bank-change", None), ("block", "close-alert", None),
        ("trust", "repeat-offender", "last"),
    ]:  # fmt: skip
        page.click(f"#rail button[data-id={key}]")
        page.evaluate("window.scrollTo(0,0)")
        time.sleep(0.4)
        if name in ("injection", "url"):  # the idle path animates; keep one loop of it
            cam.clip(f"{name}_ready", action=lambda: None, seconds=2.4, wanted=SCENARIO)
        else:
            cam.clip(f"{name}_ready", wanted=SCENARIO)
        cam.clip(name, action=lambda: page.click("#run"), until="#after .outcome", seconds=0.8, wanted=SCENARIO)
        if pick:
            lane = page.locator(".lane").last
            if lane.get_attribute("aria-expanded") != "true":
                for other in page.locator(".lane[aria-expanded=true]").all():
                    other.click()
                cam.clip(f"{name}_open", action=lane.click, seconds=0.5, wanted=SCENARIO)


def memory(cam: Camera) -> None:
    page = cam.page
    wanted = {"form": "#v-try .two > div:first-child", "reply": "#reply", "send": "#send", "tool": "#tool",
              "args": "#args", "agent": "#agent", "why_reason": "#reply p", "facts": "#reply dl"}  # fmt: skip
    page.click("nav button[data-view=try]")
    page.click("#reset")
    time.sleep(2.5)
    cam.clip("memory_ready", wanted=wanted)
    cam.clip("memory_read", action=lambda: page.click("#send"), until="#reply .badge", seconds=0.5, wanted=wanted)
    page.select_option("#tool", "send_email")
    time.sleep(0.4)
    cam.clip("memory_fill", wanted=wanted)
    page.evaluate("document.getElementById('reply').innerHTML = '<div class=empty></div>'")
    cam.clip("memory_send", action=lambda: page.click("#send"), until="#reply .badge", seconds=0.5, wanted=wanted)


def policy(cam: Camera) -> None:
    page = cam.page
    wanted = {"changes": "#changes", "c1": "#changes button[data-id=payment-threshold]",
              "c2": "#changes button[data-id=reclassify]", "c3": "#changes button[data-id=new-agent]",
              "out": "#changeOut", "before": ".beforeafter > div:nth-child(1)", "edit": ".beforeafter > div:nth-child(2)",
              "after": ".beforeafter > div:nth-child(3)", "probe": "#changeOut > p", "panel": "#v-policy .panel"}  # fmt: skip
    page.click("nav button[data-view=policy]")
    time.sleep(0.8)
    cam.clip("policy_ready", wanted=wanted)
    for name, key in [("policy1", "payment-threshold"), ("policy2", "reclassify"), ("policy3", "new-agent")]:
        page.evaluate("document.getElementById('changeOut').innerHTML = ''")
        cam.clip(name, action=lambda k=key: page.click(f"#changes button[data-id={k}]"), until=".beforeafter",
                 seconds=0.6, wanted=wanted)  # fmt: skip


def audit_and_soc(cam: Camera) -> None:
    page = cam.page
    wanted = {"head": "#v-audit .head", "tamper": "#tamper", "verdict": "#verdict .note", "chain": "#chain",
              "first": "#chain .block:nth-of-type(1)", "panel": "#v-audit .panel"}  # fmt: skip
    page.click("nav button[data-view=audit]")
    page.wait_for_selector("#chain .block")
    time.sleep(2)
    cam.clip("audit_ready", wanted=wanted)
    cam.clip("audit_tamper", action=lambda: page.click("#tamper"), until="#chain .block.broken", seconds=0.8,
             wanted=wanted)  # fmt: skip
    page.click("nav button[data-view=soc]")
    time.sleep(6)
    cam.clip("soc", wanted={"frame": "#soc"})
    frame = page.frame_locator("#soc")
    try:
        offset = page.locator("#soc").bounding_box()
        inner = page.query_selector("#soc").content_frame().evaluate(
            """() => { const out = {}; const pick = (n, e) => { if (e) { const r = e.getBoundingClientRect();
                 out[n] = [r.left, r.top, r.width, r.height]; } };
               const heads = [...document.querySelectorAll('h2,h3')];
               const box = t => heads.find(h => h.textContent.includes(t))?.parentElement;
               pick('actions', box('Agent actions')); pick('trust', box('Trust by run'));
               pick('policies', box('olic')); pick('table', document.querySelector('table'));
               return out; }"""
        )
        for name, (x, y, w, h) in inner.items():
            cam.clips["soc"]["rects"][name] = [x + offset["x"], y + offset["y"], w, h]
        # A second still further down the dashboard, for the policies and evidence.
        page.query_selector("#soc").content_frame().evaluate("window.scrollTo(0, 520)")
        time.sleep(1)
        cam.clip("soc_lower", wanted={"frame": "#soc"})
    except Exception as error:  # the dashboard layout may change; the first still is enough
        print(f"dashboard detail skipped: {error}", flush=True)
    del frame


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8500/")
    ap.add_argument("--channel", default="msedge")
    opts = ap.parse_args()
    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel=opts.channel, args=["--mute-audio", "--hide-scrollbars"])
        context = browser.new_context(viewport=VIEW, device_scale_factor=2, color_scheme="light")
        context.add_init_script(SLOW_JS)
        page = context.new_page()
        cdp = context.new_cdp_session(page)
        page.goto(opts.url)
        page.wait_for_selector("#run")
        cdp.send("Animation.enable")
        cdp.send("Animation.setPlaybackRate", {"playbackRate": 1 / SLOW})
        cam = Camera(page, cdp)
        scenarios(cam)
        memory(cam)
        policy(cam)
        audit_and_soc(cam)
        # Written before closing, and the page emptied first: closing a page that is still animating can stall.
        (OUT / "clips.json").write_text(json.dumps({"view": VIEW, "clips": cam.clips}), encoding="utf-8")
        print(f"{len(cam.clips)} clips -> {OUT}", flush=True)
        os._exit(0)  # closing the browser can stall for minutes on Windows; the driver takes it down with us


if __name__ == "__main__":
    main()
