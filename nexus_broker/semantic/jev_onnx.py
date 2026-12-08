"""Local ONNX adapter for Wolf Defender Jev (patronus-studio/wolf-defender-jev, MIT), written from the published input
format: input_ids/attention_mask hold `<bos> [CASE] scene <eos> [QUESTION] question <eos>`, question_pos points at
[QUESTION], and each option is `<bos> [OPTION] option <eos>`. Softmax over the options is the score.

Files are checked against model_manifest.json before loading; nothing is fetched here.
"""

import hashlib
import json
from pathlib import Path

MANIFEST = Path(__file__).with_name("model_manifest.json")
TOK_CASE, TOK_QUESTION, TOK_OPTION = 7, 8, 9
INPUTS = ["input_ids", "attention_mask", "question_pos", "option_input_ids", "option_attention_mask"]
MAX_CASE_TOKENS = 1024  # plan 10: bounded scene
MAX_QUESTION_TOKENS = 128
MAX_OPTION_TOKENS = 96


def manifest() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


class JevOnnx:
    name = "wolf-defender-jev"

    def __init__(self, session, tokenizer, bos: int, eos: int, revision: str, variant: str):
        self.session, self.tokenizer, self.bos, self.eos = session, tokenizer, bos, eos
        self.revision, self.variant = revision, variant

    @classmethod
    def load(cls, folder: str | Path, threads: int = 4) -> "JevOnnx":
        import onnxruntime as ort
        from tokenizers import Tokenizer

        folder, pins = Path(folder), manifest()
        present = [v for v in pins["variants"] if (folder / pins["variants"][v]["file"]).exists()]
        if not present:
            raise FileNotFoundError(f"no pinned ONNX graph under {folder}; run scripts/fetch_model.py")
        variant = present[0]
        graph = folder / pins["variants"][variant]["file"]
        checks = {graph: pins["variants"][variant]["sha256"], folder / "tokenizer.json": pins["tokenizer_sha256"]}
        for path, expected in checks.items():
            if sha256_of(path) != expected:
                raise ValueError(f"{path.name} does not match the pinned SHA-256")
        tokenizer = Tokenizer.from_file(str(folder / "tokenizer.json"))
        tokenizer.no_padding()
        tokenizer.no_truncation()
        options = ort.SessionOptions()
        options.intra_op_num_threads = threads
        session = ort.InferenceSession(str(graph), options, providers=["CPUExecutionProvider"])
        if [i.name for i in session.get_inputs()] != INPUTS:
            raise ValueError("not a Wolf Defender Jev graph")
        return cls(session, tokenizer, tokenizer.token_to_id("<bos>"), tokenizer.token_to_id("<eos>"),
                   pins["revision"], variant)  # fmt: skip

    def _ids(self, text: str, limit: int, keep_tail: bool = False) -> list[int]:
        ids = self.tokenizer.encode(text, add_special_tokens=False).ids
        if len(ids) <= limit:
            return ids
        return ids[: limit // 3] + ids[-(limit - limit // 3) :] if keep_tail else ids[:limit]

    def decide(self, scene: str, question: str, options: list[str]) -> list[float]:
        import numpy as np

        def pad(seqs):
            length = max(map(len, seqs))
            ids = np.zeros((len(seqs), length), dtype=np.int64)
            mask = np.zeros_like(ids)
            for i, seq in enumerate(seqs):
                ids[i, : len(seq)], mask[i, : len(seq)] = seq, 1
            return ids, mask

        case = self._ids(scene, MAX_CASE_TOKENS, keep_tail=True)
        asked = self._ids(question, MAX_QUESTION_TOKENS)
        ids, mask = pad([[self.bos, TOK_CASE, *case, self.eos, TOK_QUESTION, *asked, self.eos]])
        option_ids, option_mask = pad(
            [[self.bos, TOK_OPTION, *self._ids(o, MAX_OPTION_TOKENS), self.eos] for o in options]
        )
        feed = {
            "input_ids": ids,
            "attention_mask": mask,
            "question_pos": np.array([len(case) + 3], dtype=np.int64),
            "option_input_ids": option_ids,
            "option_attention_mask": option_mask,
        }
        logits = self.session.run(None, feed)[0][0].astype(np.float64)
        scores = np.exp(logits - logits.max())
        return (scores / scores.sum()).tolist()
