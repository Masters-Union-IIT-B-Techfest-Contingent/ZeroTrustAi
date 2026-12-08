"""Speak each narration line with ElevenLabs (with word timing), cached so nothing is generated twice.

    python scripts/video_voice.py            all lines that do not depend on results.json
    python scripts/video_voice.py --credits  only show the credits left

Nothing is ever played. The key comes from ELEVENLABS_API_KEY or the file named by ELEVENLABS_KEY_FILE.
"""

import argparse
import base64
import hashlib
import json
import os
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from video_script import SCENES

ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / "dist" / "video" / "voice"
VOICE = "XWBnHn9U9jH8OYZ1nfdO"  # Prashant Nair - Warm Indian Narrator
MODEL = "eleven_v4"
API = "https://api.elevenlabs.io"


def _key() -> str:
    key = os.environ.get("ELEVENLABS_API_KEY")
    if key:
        return key.strip()
    return Path(os.environ["ELEVENLABS_KEY_FILE"]).read_text(encoding="utf-8-sig").strip()


def _call(path: str, body: dict | None = None) -> dict:
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(
        API + path, data=data, headers={"xi-api-key": _key(), "Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        return json.load(response)


def credits_left() -> int:
    sub = _call("/v1/user/subscription")
    return sub["character_limit"] - sub["character_count"]


def paths(text: str) -> tuple[Path, Path]:
    digest = hashlib.sha256(f"{VOICE}|{MODEL}|{text}".encode()).hexdigest()[:16]
    return CACHE / f"{digest}.mp3", CACHE / f"{digest}.json"


def speak(text: str) -> tuple[Path, dict]:
    """The audio file and the character timing for one line."""
    audio, timing = paths(text)
    if audio.exists() and timing.exists():
        return audio, json.loads(timing.read_text(encoding="utf-8"))
    CACHE.mkdir(parents=True, exist_ok=True)
    reply = _call(
        f"/v1/text-to-speech/{VOICE}/with-timestamps?output_format=mp3_44100_128", {"text": text, "model_id": MODEL}
    )
    audio.write_bytes(base64.b64decode(reply["audio_base64"]))
    align = reply.get("alignment") or reply.get("normalized_alignment") or {}
    timing.write_text(json.dumps(align), encoding="utf-8")
    return audio, align


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--credits", action="store_true")
    opts = ap.parse_args()
    before = credits_left()
    print(f"credits left: {before}")
    if opts.credits:
        return
    texts = [text for _, _, lines in SCENES for _, text in lines if "{" not in text]
    print(f"{len(texts)} lines, {sum(map(len, texts))} characters")
    with ThreadPoolExecutor(3) as pool:
        list(pool.map(speak, texts))
    print(f"credits left: {credits_left()}")


if __name__ == "__main__":
    main()
