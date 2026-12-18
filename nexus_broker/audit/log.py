"""Append-only audit log: one signed, hash-chained JSON line per record, plus a signed head sidecar (DESIGN 7.1-7.3)."""

import contextlib
import json
import os
import shutil
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from nexus_broker import __version__
from nexus_broker.audit.chain import (
    GENESIS_PREV,
    canonical,
    head_message,
    key_id,
    load_or_create_key,
    private_key_from_token,
    public_hex,
    record_hash,
    witness_message,
)
from nexus_broker.audit.verify import head_path, verify_log

HEAD_ATTEMPTS = 8
WITNESS_PREFIX = "NEXUS_WITNESS "
WITNESS_EVERY = 25  # records
WITNESS_SECONDS = 5.0
# Events whose tail must be anchored outside the log straight away, whatever the throttle says.
WITNESS_TOOLS = {"_broker.log_start", "_broker.broker_start", "_broker.config_reload", "_broker.catalogue_downgrade",
                 "_broker.torn_tail_recovered"}  # fmt: skip
WITNESS_DECISIONS = {"BLOCK", "STEP_UP"}


def now_iso() -> str:
    t = datetime.now(UTC)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


class AuditLog:
    """Serialise appends and sign each record. Queued outcomes can share a signed head before acknowledgement."""

    def __init__(self, path: str | Path, token: str, key_path: str | Path | None = None):
        self.path = Path(path)
        self.head = head_path(self.path)
        # NEXUS_AUDIT_KEY_FILE keeps the signing key apart from the broker token; without it the key is derived.
        key_path = key_path or os.environ.get("NEXUS_AUDIT_KEY_FILE")
        self._key = load_or_create_key(key_path) if key_path else private_key_from_token(token)
        self.public_key = public_hex(self._key)
        self.kid = key_id(self.public_key)
        self._lock = threading.Lock()
        self._batch = threading.local()
        self._seq = 0
        self._prev = GENESIS_PREV
        self._last_sync = 0.0
        self._last_body: dict | None = None  # newest stored record (seq, hash, ts), for the closing witness
        self._witnessed_seq = -1
        self._witness_count = 0
        self._witness_time = time.monotonic()
        self._witness_lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file = None
        self._open()

    # --- start-up (7.3): continue an intact log signed by this key, archive anything else, never delete ---

    def _open(self) -> None:
        extra: dict = {}
        resume = False
        if self.path.exists() and self.path.stat().st_size > 0:
            result = verify_log(self.path)
            if result.ok and result.kid == self.kid:
                self._seq, self._prev, resume = result.last_seq + 1, result.last_hash, True
            else:
                reason = result.message if not result.ok else "signed by another key (the broker token changed)"
                extra["previous_log"] = self._archive(reason, result.last_seq, result.last_hash)
        self._file = self.path.open("a", encoding="ascii", newline="\n")
        if resume:
            self.append(self.broker_record("broker_start", "Broker started; chain continued.", {}))
        else:
            self._seq, self._prev = 0, GENESIS_PREV
            self.append(self.broker_record("log_start", "Audit log started.", {"public_key": self.public_key} | extra))

    def _archive(self, reason: str, last_seq: int, last_hash: str) -> dict:
        folder = self.path.parent / "archive" / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        folder.mkdir(parents=True, exist_ok=True)
        moved = str(folder / self.path.name)
        shutil.move(str(self.path), moved)
        if self.head.exists():
            shutil.move(str(self.head), str(folder / self.head.name))
        return {"path": moved, "last_seq": last_seq, "last_hash": last_hash, "verify_result": reason}

    # --- appending ---

    @staticmethod
    def broker_record(event: str, reason: str, extra: dict) -> dict:
        """Non-tool records still carry the seven required fields with a valid decision (DESIGN 7.1)."""
        return {
            "event": event,
            "run_id": "",
            "agent": "broker",
            "tool": f"_broker.{event}",
            "decision": "MONITOR",
            "reason": reason,
            "broker_version": __version__,
            **extra,
        }

    @contextlib.contextmanager
    def outcome_batch(self):
        """Coalesce only this writer's outcome checkpoints. Every line is still signed and flushed individually."""
        self._batch.last = None
        try:
            yield
        finally:
            last = self._batch.last
            del self._batch.last
            if last is not None:
                with self._lock:
                    # A concurrent standalone writer may already have advanced the head.
                    if last["seq"] == self._seq - 1:
                        self._replace_head(last)

    def append(self, record: dict) -> dict:
        """Add seq, ts, prev_hash, hash and sig, write the line and return the stored record."""
        with self._lock:
            body = dict(record)
            body.update(seq=self._seq, ts=now_iso(), prev_hash=self._prev, kid=self.kid)
            body["hash"] = record_hash(body)
            body["sig"] = self._key.sign(bytes.fromhex(body["hash"])).hex()
            end = os.fstat(self._file.fileno()).st_size
            try:
                self._file.write(canonical(body) + "\n")
                self._file.flush()
                if time.monotonic() - self._last_sync > 1.0:
                    os.fsync(self._file.fileno())
                    self._last_sync = time.monotonic()
            except OSError:
                self._rewind(end)  # never leave half a record, or one the caller believes was not written
                raise
            # The record is in the log: the chain has moved on whatever happens to the head file below.
            self._seq += 1
            self._prev = body["hash"]
            if record.get("event") == "tool_call" and hasattr(self._batch, "last"):
                self._batch.last = body
            else:
                self._replace_head(body)
            witness = self._witness_due(body)
        if witness:
            self._emit_witness(body["seq"], body["hash"], body["ts"])  # outside the audit lock, never raises
        return body

    def _witness_due(self, body: dict) -> bool:
        """Called under the audit lock: keep the newest record and decide whether this one is anchored now."""
        self._last_body = {"seq": body["seq"], "hash": body["hash"], "ts": body["ts"]}
        self._witness_count += 1
        now = time.monotonic()
        due = (
            body.get("tool") in WITNESS_TOOLS
            or body.get("decision") in WITNESS_DECISIONS
            or self._witness_count >= WITNESS_EVERY
            or now - self._witness_time >= WITNESS_SECONDS
        )
        if due:
            self._witness_count, self._witness_time = 0, now
        return due

    def _emit_witness(self, seq: int, hash_: str, ts: str) -> None:
        """One signed line on stdout for an observer outside this container (a log shipper, `docker logs`, a person).
        Best effort by design: a closed or full pipe, a redirected stream or a missing stdout must never reach the
        audit-failed state, because the log itself is already written and intact."""
        try:
            sig = self._key.sign(witness_message(self.kid, seq, hash_, ts)).hex()
            line = WITNESS_PREFIX + json.dumps(
                {
                    "v": 1,
                    "kid": self.kid,
                    "public_key": self.public_key,
                    "seq": seq,
                    "hash": hash_,
                    "ts": ts,
                    "sig": sig,
                },
                separators=(",", ":"),
            )
            with self._witness_lock:
                sys.stdout.write(line + "\n")
                sys.stdout.flush()
                self._witnessed_seq = max(self._witnessed_seq, seq)
        except (OSError, ValueError, AttributeError):  # BrokenPipeError is an OSError; stdout may be None or closed
            return

    def _rewind(self, size: int) -> None:
        with contextlib.suppress(OSError):
            self._file.close()
        os.truncate(self.path, size)
        self._file = self.path.open("a", encoding="ascii", newline="\n")

    def _replace_head(self, body: dict) -> None:
        """Another program (sync client, antivirus) can hold the head file for a moment on Windows. A head that lags
        is reported by the verifier as a warning and is rewritten by the next append; it must not fail this one."""
        for attempt in range(HEAD_ATTEMPTS):
            try:
                self._write_head(body)
                return
            except OSError as e:
                if attempt == HEAD_ATTEMPTS - 1:
                    print(f"audit head not updated at seq {body['seq']}: {e}", file=sys.stderr, flush=True)
                else:
                    time.sleep(0.01 * (attempt + 1))

    def _write_head(self, body: dict) -> None:
        head_sig = self._key.sign(head_message(body["seq"], body["hash"], body["ts"])).hex()
        data = {"seq": body["seq"], "hash": body["hash"], "ts": body["ts"], "kid": self.kid, "sig": head_sig}
        tmp = self.head.with_name(self.head.name + ".tmp")
        tmp.write_text(json.dumps(data, sort_keys=True), encoding="ascii")
        os.replace(tmp, self.head)

    def close(self) -> None:
        with self._lock:
            if self._file is not None:
                self._file.flush()
                os.fsync(self._file.fileno())
                self._file.close()
                self._file = None
            last = self._last_body
        if last and last["seq"] > self._witnessed_seq:
            self._emit_witness(last["seq"], last["hash"], last["ts"])
