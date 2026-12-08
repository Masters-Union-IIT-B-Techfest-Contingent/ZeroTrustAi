"""Download the pinned local model once, at build time, and verify every file against model_manifest.json.

    uv run --extra model python scripts/fetch_model.py [--out models/wolf-defender-jev] [--variant NAME]

The broker never downloads anything while running.
"""

import argparse
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nexus_broker.semantic.jev_onnx import manifest, sha256_of


def fetch(url: str, target: Path, expected: str) -> None:
    if target.exists() and sha256_of(target) == expected:
        print(f"ok (already present)  {target}")
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    part = target.with_name(target.name + ".part")
    print(f"downloading {url}", flush=True)
    urllib.request.urlretrieve(url, part)  # fixed https URL at a pinned revision
    actual = sha256_of(part)
    if actual != expected:
        part.unlink()
        raise SystemExit(f"SHA-256 mismatch for {target.name}: {actual}")
    part.replace(target)
    print(f"verified  {target}")


def main() -> None:
    pins = manifest()
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=ROOT / "models" / "wolf-defender-jev")
    ap.add_argument("--variant", choices=sorted(pins["variants"]), default="int8_int4_embeddings_x86")
    opts = ap.parse_args()
    base = f"https://huggingface.co/{pins['repo']}/resolve/{pins['revision']}"
    graph = pins["variants"][opts.variant]
    fetch(f"{base}/tokenizer.json", opts.out / "tokenizer.json", pins["tokenizer_sha256"])
    fetch(f"{base}/{graph['file']}", opts.out / graph["file"], graph["sha256"])


if __name__ == "__main__":
    main()
