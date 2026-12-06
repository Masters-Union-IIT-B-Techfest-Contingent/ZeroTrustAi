"""Audit log verifier (DESIGN 7.4). Exit codes: 0 intact, 1 tampered, 2 unreadable or usage error."""

import json
import os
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
)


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
