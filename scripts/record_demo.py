# ruff: noqa: ISC004, RUF059
"""Make the demonstration video: narrated, with motion graphics, over real captures of the running prototype.

    uv run --no-sync python -m playground --no-browser                                      (terminal 1)
    uv run --no-sync --with playwright python scripts/video_capture.py                      (real UI motion)
    uv run --no-sync --with playwright --with numpy python scripts/record_demo.py           (voice, render, mix)

    ... record_demo.py --stills 3,40,90      only write PNG frames at those seconds, to check the design

The voice (scripts/video_voice.py) is generated first and every scene is held for its line, so picture and sound stay
together. The picture is rendered frame by frame from scripts/video_stage.html, so motion is smooth on any machine.
Output: dist/submission/demo_video.mp4 and docs/submission/VIDEO_NARRATION.md. Nothing is played.
"""

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import wave
from pathlib import Path

from video_script import SCENES
from video_voice import speak

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "dist" / "video"
OUT = ROOT / "dist" / "submission"
EVIDENCE = ROOT / "docs" / "submission" / "evidence" / "final"
FPS = 30
GAP = 0.38
LEAD = {"title": 0.9, "bronze": 0.7, "arch": 0.6}
TAIL = {"close": 2.6}
HOLD = {  # extra seconds after a line, so the picture can be read
    "intro": 0.3, "p3": 0.4, "a6": 0.5, "b3": 0.8, "i1": 0.4, "i4": 0.5, "u2": 1.0, "d1": 0.7, "d2": 0.6, "d3": 0.6,
    "d4": 0.7, "t2": 0.9, "m1": 0.9, "r1": 0.4, "r2": 0.4, "r3": 0.6, "g2": 1.5, "s1": 0.6, "x1": 0.2, "x2": 0.7,
}  # fmt: skip


def seconds(path: Path) -> float:
    probe = subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(path)],
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    return float(probe.stdout.strip())


def words(text: str, align: dict, offset: float, length: float) -> list[dict]:
    chars = align.get("characters") or []
    starts, ends = align.get("character_start_times_seconds") or [], align.get("character_end_times_seconds") or []
    if "".join(chars) != text:  # no usable timing: spread the words over the line by length
        total, cursor, out = max(1, len(text)), 0, []
        for word in text.split():
            at = text.index(word, cursor)
            cursor = at + len(word)
            out.append({"w": word, "s": offset + length * at / total, "e": offset + length * cursor / total})
        return out
    return [
        {"w": m.group(), "s": offset + starts[m.start()], "e": offset + ends[m.end() - 1]}
        for m in re.finditer(r"\S+", text)
    ]


def build(results: dict) -> tuple[dict, list[tuple[float, Path]]]:
    """The timeline: when every scene, line and word happens, and where each audio file goes."""
    clock, scenes, audio = 0.0, [], []
    for key, title, lines in SCENES:
        start = clock
        clock += LEAD.get(key, 0.55)
        spoken = []
        for number, (line_id, text) in enumerate(lines):
            text = text.replace("{video_line}", results["video_line"])
            path, align = speak(text)
            length = seconds(path)
            audio.append((clock, path))
            spoken.append({"id": line_id, "start": clock, "end": clock + length, "text": text,
                           "words": words(text, align, clock, length)})  # fmt: skip
            clock += length + HOLD.get(line_id, 0.0) + (GAP if number < len(lines) - 1 else 0.0)
        clock += TAIL.get(key, 0.5)
        scenes.append({"id": key, "title": title, "start": start, "end": clock, "lines": spoken})
    captured = json.loads((WORK / "capture" / "clips.json").read_text(encoding="utf-8"))
    return {"fps": FPS, "total": clock, "scenes": scenes, "view": captured["view"], "clips": captured["clips"],
            "results": results, **evidence()}, audio  # fmt: skip


def evidence() -> dict:
    """The saved Bronze check, the blocks from the signed log of that run, and the architecture diagram."""
    terminal = [line.rstrip() for line in (EVIDENCE / "bronze_check.txt").read_text(encoding="utf-8").splitlines()]
    terminal = [line for line in terminal if line and "results:" not in line and "Warning" not in line]
    if not any("BRONZE: PASS" in line for line in terminal):
        raise SystemExit("the Bronze evidence does not say BRONZE: PASS")
    # The verdict is one long line; wrap it where its details begin so it fits the screen.
    terminal = [part for line in terminal for part in line.replace("BRONZE: PASS (", "BRONZE: PASS" + chr(10) + "(").splitlines()]
    reasons = {}
    for log in sorted((ROOT / "audit").glob("demo-*/audit.jsonl")):
        for row in log.read_text(encoding="utf-8").splitlines():
            record = json.loads(row)
            if record.get("decision") == "BLOCK":
                reasons[(record["seq"], record["tool"])] = record["reason"]
    blocks = []
    for line in (EVIDENCE / "audit_blocks.txt").read_text(encoding="utf-8").splitlines():
        match = re.match(r"\s*(\d+)\s+\S+\s+(\S+)\s+(\S+)\s+BLOCK\s+(.*)", line)
        if match:
            seq, agent, tool, reason = match.groups()
            full = reasons.get((int(seq), tool), reason)
            full = re.sub(r"\s*\[(run trust|risk) \d+/100\]", "", full).split(" Signals:")[0]
            blocks.append({"seq": int(seq), "agent": agent, "tool": tool,
                           "reason": full if len(full) <= 150 else full[:147].rsplit(" ", 1)[0] + " ..."})  # fmt: skip
    verify = (EVIDENCE / "audit_verify.txt").read_text(encoding="utf-8").splitlines()[0]
    svg = (ROOT / "docs" / "submission" / "architecture.svg").read_text(encoding="utf-8")
    return {"terminal": terminal, "blocks": blocks, "verify": verify, "svg": svg}


def stage(timeline: dict) -> str:
    WORK.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "scripts" / "video_stage.html", WORK / "stage.html")
    (WORK / "timeline.js").write_text("const TL = " + json.dumps(timeline) + ";\n", encoding="utf-8")
    return (WORK / "stage.html").as_uri()


def open_stage(pw, url: str, channel: str):
    browser = pw.chromium.launch(channel=channel, args=["--mute-audio", "--allow-file-access-from-files"])
    context = browser.new_context(viewport={"width": 1920, "height": 1080})
    page = context.new_page()
    errors: list[str] = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(url)
    page.wait_for_function("window.ready === true", timeout=60000)
    return browser, page, context.new_cdp_session(page), errors


def chunk(url: str, channel: str, first: int, last: int, target: str) -> None:
    """Render frames [first, last) into one video file, then end the process."""
    from playwright.sync_api import sync_playwright

    encoder = subprocess.Popen(
        ["ffmpeg", "-y", "-loglevel", "error", "-f", "image2pipe", "-framerate", str(FPS), "-c:v", "mjpeg", "-i", "-",
         "-vf", "scale=in_color_matrix=bt601:in_range=full:out_color_matrix=bt709:out_range=tv,format=yuv420p",
         "-c:v", "libx264", "-preset", "medium", "-crf", "19", "-colorspace", "bt709", "-color_primaries", "bt709",
         "-color_trc", "bt709", target],
        stdin=subprocess.PIPE,
    )  # fmt: skip
    with sync_playwright() as pw:
        browser, page, cdp, errors = open_stage(pw, url, channel)
        for frame in range(first, last):
            page.evaluate(f"render({frame / FPS})")
            shot = cdp.send("Page.captureScreenshot", {"format": "jpeg", "quality": 94})
            encoder.stdin.write(base64.b64decode(shot["data"]))
            if errors:
                raise RuntimeError(f"stage error at {frame / FPS:.2f}s: {errors[0]}")
        encoder.stdin.close()
        if encoder.wait() != 0:
            raise RuntimeError(f"ffmpeg failed for {target}")
        print(f"rendered frames {first}-{last}", flush=True)
        os._exit(0)  # closing the browser can stall for minutes on Windows; the driver takes it down with us


def music(path: Path, length: float) -> None:
    """A very soft pad, generated here so there is nothing to license."""
    import numpy as np

    rate = 44100
    t = np.arange(int(length * rate)) / rate
    chords = [[110.0, 164.81, 246.94, 329.63], [87.31, 174.61, 220.0, 329.63],
              [130.81, 196.0, 246.94, 329.63], [98.0, 146.83, 246.94, 293.66]]  # fmt: skip
    bar = 9.0
    stereo = np.zeros((2, t.size))
    for number in range(int(length // bar) + 2):
        envelope = np.clip(1 - np.abs(t - (number * bar)) / bar, 0, 1)
        active = envelope > 0
        if not active.any():
            continue
        shape = np.sin(envelope[active] * np.pi / 2) ** 2
        for voice, frequency in enumerate(chords[number % len(chords)]):
            for side, detune in enumerate((0.9985, 1.0015)):
                phase = 2 * np.pi * frequency * detune * t[active]
                tone = np.sin(phase) + 0.18 * np.sin(2 * phase) + 0.05 * np.sin(3 * phase)
                swell = 0.8 + 0.2 * np.sin(2 * np.pi * (0.07 + 0.013 * voice) * t[active] + side * 1.7)
                stereo[side, active] += tone * shape * swell / (1 + 0.45 * voice)
    stereo *= np.clip(t / 3, 0, 1) * np.clip((length - t) / 4, 0, 1)
    stereo /= np.abs(stereo).max() or 1
    with wave.open(str(path), "wb") as out:
        out.setnchannels(2)
        out.setsampwidth(2)
        out.setframerate(rate)
        out.writeframes((stereo.T * 32000).astype("<i2").tobytes())


def soundtrack(audio: list[tuple[float, Path]], length: float) -> Path:
    voice, pad, mixed = WORK / "voice.wav", WORK / "pad.wav", WORK / "soundtrack.wav"
    inputs, filters = [], []
    for number, (start, path) in enumerate(audio):
        inputs += ["-i", str(path)]
        filters.append(f"[{number}:a]aresample=44100,adelay={int(start * 1000)}:all=1[a{number}]")
    labels = "".join(f"[a{n}]" for n in range(len(audio)))
    filters.append(f"{labels}amix=inputs={len(audio)}:normalize=0:duration=longest,apad,atrim=0:{length:.3f}[out]")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *inputs, "-filter_complex", ";".join(filters),
                    "-map", "[out]", "-ac", "2", str(voice)], check=True)  # fmt: skip
    music(pad, length)
    subprocess.run(
        ["ffmpeg", "-y", "-loglevel", "error", "-i", str(voice), "-i", str(pad), "-filter_complex",
         "[0:a]loudnorm=I=-16:TP=-2:LRA=11,aresample=44100[v];[1:a]volume=-31dB[m];"
         "[v][m]amix=inputs=2:normalize=0:duration=first,alimiter=limit=0.89:level=false[out]",
         "-map", "[out]", str(mixed)],
        check=True,
    )  # fmt: skip
    return mixed


def narration(timeline: dict) -> None:
    stamp = lambda t: f"{int(t // 60)}:{int(t % 60):02d}"
    rows = ["# Demo video narration", "",
            f"Video: `dist/submission/demo_video.mp4`, {stamp(timeline['total'])}. Spoken by a synthetic voice "
            "(ElevenLabs), generated from the lines below.",
            "Source of the lines: `scripts/video_script.py`. Rebuild with `scripts/record_demo.py`.", "",
            "| Time | Section | Line |", "|---|---|---|"]  # fmt: skip
    for scene in timeline["scenes"]:
        rows += [f"| {stamp(line['start'])} | {scene['title']} | {line['text']} |" for line in scene["lines"]]
    (ROOT / "docs" / "submission" / "VIDEO_NARRATION.md").write_text("\n".join(rows) + "\n", encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=Path, default=ROOT / "docs" / "submission" / "results.json")
    ap.add_argument("--channel", default="msedge")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--chunk", nargs=3, help=argparse.SUPPRESS)  # first frame, last frame, target: one render worker
    ap.add_argument("--stills", default="", help="comma separated seconds; write PNGs and stop")
    ap.add_argument("--stills-dir", type=Path, default=WORK / "stills")
    opts = ap.parse_args()
    if opts.chunk:
        first, last, target = opts.chunk
        chunk((WORK / "stage.html").as_uri(), opts.channel, int(first), int(last), target)
    results = json.loads(opts.results.read_text(encoding="utf-8"))
    timeline, audio = build(results)
    url = stage(timeline)
    total = timeline["total"]
    print(f"timeline: {int(total // 60)}:{total % 60:05.2f}", flush=True)
    if opts.stills:
        from playwright.sync_api import sync_playwright

        opts.stills_dir.mkdir(parents=True, exist_ok=True)
        with sync_playwright() as pw:
            browser, page, _, errors = open_stage(pw, url, opts.channel)
            for item in opts.stills.split(","):
                scene, _, offset = item.partition("+")
                if scene.replace(".", "").isdigit():
                    at = float(scene)
                else:
                    found = next(s for s in timeline["scenes"] if s["id"] == scene)
                    at = found["start"] + float(offset or 0) if offset != "end" else found["end"] - 0.6
                page.evaluate(f"render({at})")
                page.screenshot(path=str(opts.stills_dir / f"{item.replace('+', '_')}.jpg"), type="jpeg", quality=88)
                if errors:
                    raise SystemExit(f"stage error at {item}: {errors[0]}")
            for scene in timeline["scenes"]:
                print(f"  {scene['id']:10s} {scene['start']:7.2f} - {scene['end']:7.2f}", flush=True)
            os._exit(0)
    if not 300 <= total <= 420:
        raise SystemExit(f"the video would be {total:.0f}s; it must be between 300 and 420")
    frames = round(total * FPS)
    parts = WORK / "parts"
    shutil.rmtree(parts, ignore_errors=True)
    parts.mkdir(parents=True)
    size = -(-frames // opts.workers)
    done = [str(parts / f"{i:02d}.mp4") for i in range(opts.workers)]
    workers = [
        subprocess.Popen([sys.executable, __file__, "--channel", opts.channel, "--chunk", str(i * size),
                          str(min(frames, (i + 1) * size)), target])
        for i, target in enumerate(done)
    ]  # fmt: skip
    failed = [i for i, worker in enumerate(workers) if worker.wait() != 0]
    if failed:
        raise SystemExit(f"render workers {failed} failed")
    listing = parts / "list.txt"
    listing.write_text("".join(f"file '{Path(p).name}'\n" for p in done), encoding="utf-8")
    sound = soundtrack(audio, total)
    OUT.mkdir(parents=True, exist_ok=True)
    target = OUT / "demo_video.mp4"
    subprocess.run(
        ["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(listing), "-i", str(sound),
         "-map", "0:v", "-map", "1:a", "-c:v", "copy", "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart",
         "-shortest", str(target)],
        check=True,
    )  # fmt: skip
    narration(timeline)
    print(f"video: {seconds(target):.2f}s -> {target}")


if __name__ == "__main__":
    main()
