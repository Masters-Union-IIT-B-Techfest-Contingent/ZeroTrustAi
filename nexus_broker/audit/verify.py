"""Audit log verifier (DESIGN 7.4). Exit codes: 0 intact, 1 tampered, 2 unreadable or usage error."""

import json
import os
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from nexus_broker.audit.chain import (
    GENESIS_PREV,
    head_message,
    key_id,
    private_key_from_token,
    public_hex,
    record_hash,
    verify_signature,
    witness_message,
)

WITNESS_PREFIX = "NEXUS_WITNESS "


@dataclass
class VerifyResult:
    code: int  # 0 intact, 1 tampered, 2 unreadable or usage error
    message: str
    records: int = 0
    last_seq: int = -1
    last_hash: str = GENESIS_PREV
    kid: str = ""
    warnings: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return self.code == 0


def head_path(log: Path) -> Path:
    return log.with_name(log.name + ".head")


def expected_kid(expect_key: str | None) -> str | None:
    """The key a strict verification must see: --expect-key, else derived from SENTINEL_BROKER_TOKEN."""
    if expect_key:
        return expect_key.lower()
    token = os.environ.get("SENTINEL_BROKER_TOKEN")
    return key_id(public_hex(private_key_from_token(token))) if token else None


def verify_log(path: str | Path, strict: bool = False, expect_key: str | None = None) -> VerifyResult:
    log = Path(path)
    warnings: list[str] = []
    expected = None
    if strict:
        expected = expected_kid(expect_key)
        if expected is None:
            return VerifyResult(2, "strict mode needs --expect-key or SENTINEL_BROKER_TOKEN in the environment")
    try:
        lines = log.read_text(encoding="utf-8").splitlines()
    except OSError as e:
        return VerifyResult(2, f"cannot read {log}: {e}")
    except UnicodeDecodeError as e:  # a torn or overwritten write leaves bytes that are not text: that is tampering
        return VerifyResult(1, f"log is not valid UTF-8 (byte {e.start}); torn or corrupted")
    if not lines:
        return VerifyResult(1, "log is empty (line 0 must be log_start)")

    public_key = ""
    prev_hash = GENESIS_PREV
    last_hash = GENESIS_PREV
    for index, line in enumerate(lines):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as e:
            return VerifyResult(1, f"line {index}: not valid JSON ({e.msg})", index)
        if not isinstance(record, dict):
            return VerifyResult(1, f"line {index}: not a JSON object", index)
        if index == 0:
            if record.get("tool") != "_broker.log_start" or record.get("seq") != 0:
                return VerifyResult(1, "line 0: must be the log_start record with seq 0", 0)
            public_key = str(record.get("public_key", ""))
            if len(public_key) != 64:
                return VerifyResult(1, "line 0: log_start carries no usable public key", 0)
            if expected is not None and key_id(public_key) != expected:
                return VerifyResult(1, f"line 0: signing key {key_id(public_key)} is not the expected key", 0)
        if record.get("seq") != index:
            return VerifyResult(1, f"seq {record.get('seq')!r} at line {index}: seq must equal the line index", index)
        if record.get("prev_hash") != prev_hash:
            return VerifyResult(1, f"seq {index}: prev_hash does not match the previous record", index)
        recomputed = record_hash(record)
        if record.get("hash") != recomputed:
            return VerifyResult(1, f"seq {index}: record content does not match its hash (modified)", index)
        if not verify_signature(public_key, bytes.fromhex(recomputed), str(record.get("sig", ""))):
            return VerifyResult(1, f"seq {index}: signature does not verify", index)
        prev_hash = last_hash = recomputed

    last_seq = len(lines) - 1
    kid = key_id(public_key)
    head = head_path(log)
    if head.exists():
        try:
            data = json.loads(head.read_text(encoding="utf-8"))
            ok = verify_signature(
                public_key, head_message(data["seq"], data["hash"], data["ts"]), str(data.get("sig", ""))
            )
        except (OSError, ValueError, KeyError, TypeError):
            return VerifyResult(1, "head file is unreadable or malformed", len(lines), last_seq, last_hash, kid)
        if not ok:
            return VerifyResult(1, "head file signature does not verify", len(lines), last_seq, last_hash, kid)
        if last_seq < data["seq"]:
            msg = f"log ends at seq {last_seq} but the head records seq {data['seq']}: truncated"
            return VerifyResult(1, msg, len(lines), last_seq, last_hash, kid)
        if last_seq == data["seq"] and last_hash != data["hash"]:
            return VerifyResult(1, "last record does not match the head hash", len(lines), last_seq, last_hash, kid)
        if last_seq > data["seq"]:
            warnings.append(
                f"log is {last_seq - data['seq']} record(s) beyond the head (a crash between append and head)"
            )
    elif strict:
        return VerifyResult(
            1, "strict mode requires the head file and it is missing", len(lines), last_seq, last_hash, kid
        )
    else:
        warnings.append("head file missing: truncation of the log end cannot be detected")

    return VerifyResult(0, "log intact", len(lines), last_seq, last_hash, kid, tuple(warnings))


def _pin(expect_key: str | None) -> tuple[str, str]:
    """--expect-key as (kind, value): a 16-hex key id or a 64-hex public key. Anything else is a usage error."""
    value = (expect_key or "").strip().lower()
    if not value:
        return "", ""
    try:
        bytes.fromhex(value)
    except ValueError:
        return "bad", value
    return ("kid", value) if len(value) == 16 else ("public_key", value) if len(value) == 64 else ("bad", value)


def parse_witnesses(lines: Iterable[str]) -> list[tuple[int, dict | None, str]]:
    """Every line that starts with the witness prefix, as (line number, record or None, problem). Other lines (server
    banners, access logs) are ignored. Trailing text after the JSON object on one line is ignored too, so output
    from another writer that got glued on cannot hide a witness."""
    found = []
    decoder = json.JSONDecoder()
    for number, line in enumerate(lines, 1):
        if not line.startswith(WITNESS_PREFIX):
            continue
        try:
            record, _end = decoder.raw_decode(line[len(WITNESS_PREFIX) :].strip())
        except ValueError:
            found.append((number, None, "not valid JSON"))
            continue
        found.append((number, record, "") if isinstance(record, dict) else (number, None, "not a JSON object"))
    return found


def _witness_problem(w: dict) -> str:
    if w.get("v") != 1:
        return f"unsupported witness version {w.get('v')!r}"
    seq, hash_, ts, kid, pub = w.get("seq"), w.get("hash"), w.get("ts"), w.get("kid"), w.get("public_key")
    if not (
        isinstance(seq, int)
        and not isinstance(seq, bool)
        and seq >= 0
        and all(isinstance(x, str) for x in (hash_, ts, kid, pub))
    ):
        return "malformed fields"
    if len(pub) != 64 or key_id(pub) != kid:
        return "kid does not match its public key"
    if not verify_signature(pub, witness_message(kid, seq, hash_, ts), str(w.get("sig", ""))):
        return "signature does not verify"
    return ""


def verify_witness(
    log_result: VerifyResult, log: str | Path, witness_lines: Iterable[str], expect_key: str | None = None
) -> VerifyResult:
    """Check a log against witnesses printed outside it. `log_result` is the verdict of verify_log for the same file.
    The witness file is the trust anchor, so every witness must be signed by the key the log declares in its first
    record (or by --expect-key), the log must reach the newest witness, and the hash at that seq must be the same.
    A log rolled back together with its head file, or re-signed by another key, fails here and nowhere else."""
    if not log_result.ok:
        return log_result
    kind, pinned = _pin(expect_key)
    if kind == "bad":
        return VerifyResult(2, "--expect-key must be a 16-hex key id or a 64-hex public key")
    witnesses = parse_witnesses(witness_lines)
    if not witnesses:
        return VerifyResult(
            1,
            "no NEXUS_WITNESS lines found: nothing outside the log vouches for it",
            log_result.records,
            log_result.last_seq,
            log_result.last_hash,
            log_result.kid,
        )

    def fail(msg: str) -> VerifyResult:
        return VerifyResult(1, msg, log_result.records, log_result.last_seq, log_result.last_hash, log_result.kid)

    try:
        with Path(log).open(encoding="utf-8") as f:
            first = json.loads(f.readline())
    except (OSError, ValueError) as e:
        return VerifyResult(2, f"cannot read {log}: {e}")
    log_key = str(first.get("public_key", ""))
    if kind == "kid" and key_id(log_key) != pinned or kind == "public_key" and log_key != pinned:
        return fail(f"the log is signed by key {key_id(log_key)}, not the expected {pinned}")

    needed: dict[int, str] = {}
    newest = -1
    for number, w, problem in witnesses:
        if w is None:
            return fail(f"witness line {number}: {problem}")
        problem = _witness_problem(w)
        if problem:
            return fail(f"witness line {number}: {problem}")
        if w["public_key"] != log_key:
            return fail(
                f"witness line {number}: signed by key {w['kid']}, but the log is signed by {key_id(log_key)} (key substitution)"
            )
        if needed.get(w["seq"], w["hash"]) != w["hash"]:
            return fail(f"witness line {number}: two different hashes are witnessed for seq {w['seq']}")
        needed[w["seq"]] = w["hash"]
        newest = max(newest, w["seq"])
    if log_result.last_seq < newest:
        return fail(
            f"log ends at seq {log_result.last_seq} but a witness vouches for seq {newest}: log truncated or rolled back"
        )
    with Path(log).open(encoding="utf-8") as f:
        for index, line in enumerate(f):
            if index in needed and json.loads(line).get("hash") != needed[index]:
                return fail(
                    f"seq {index}: the log's hash differs from the witnessed one: the log was rewritten or replaced"
                )
    note = f"{len(witnesses)} witness(es) up to seq {newest} match"
    return VerifyResult(
        0,
        f"{log_result.message}; {note}",
        log_result.records,
        log_result.last_seq,
        log_result.last_hash,
        log_result.kid,
        log_result.warnings,
    )
