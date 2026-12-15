"""Record hashing and signing shared by the writer and the verifier (DESIGN 7.2)."""

import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

GENESIS_PREV = "0" * 64
HKDF_INFO = b"nexus-audit-ed25519-v1"


def canonical(record: dict) -> str:
    """The exact bytes that are hashed: sorted keys, no spaces, ASCII only (the sandbox reads logs as cp1252)."""
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def record_hash(record: dict) -> str:
    body = {k: v for k, v in record.items() if k not in ("hash", "sig")}
    return hashlib.sha256(canonical(body).encode("ascii")).hexdigest()


def head_message(seq: int, hash_: str, ts: str) -> bytes:
    return f"nexus-head|{seq}|{hash_}|{ts}".encode("ascii")


def private_key_from_token(token: str) -> Ed25519PrivateKey:
    """The signing seed is derived from the broker token, so no key file is needed and the key never touches disk."""
    seed = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=HKDF_INFO).derive(token.encode("utf-8"))
    return Ed25519PrivateKey.from_private_bytes(seed)


def witness_message(kid: str, seq: int, hash_: str, ts: str) -> bytes:
    """What a stdout witness signs: the canonical JSON of exactly these four fields."""
    return canonical({"kid": kid, "seq": seq, "hash": hash_, "ts": ts}).encode("ascii")


def load_or_create_key(path: str | Path) -> Ed25519PrivateKey:
    """An isolated signing key for deployments that keep it away from the broker token (NEXUS_AUDIT_KEY_FILE).
    Created with mode 0600 when absent; a file that is present but unusable stops the broker rather than being
    replaced, because a silently new key would orphan every log signed by the old one."""
    key_file = Path(path)
    try:
        return _read_key(key_file)
    except FileNotFoundError:
        pass
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    key_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:  # another process created it between our read and our create
        return _read_key(key_file)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return key


def _read_key(key_file: Path) -> Ed25519PrivateKey:
    data = key_file.read_bytes()
    if os.name == "posix" and key_file.stat().st_mode & 0o077:
        print(f"warning: audit key file {key_file} is readable by other users; use mode 0600", file=sys.stderr)
    try:
        key = load_pem_private_key(data, password=None)
    except ValueError as e:
        raise ValueError(f"audit key file {key_file} is not a PEM Ed25519 private key") from e
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"audit key file {key_file} does not hold an Ed25519 key")  # noqa: TRY004 (callers catch ValueError)
    return key


def public_hex(key: Ed25519PrivateKey | Ed25519PublicKey) -> str:
    pub = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def key_id(public_key_hex: str) -> str:
    """First 16 hex characters of SHA-256 of the raw public key."""
    return hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()[:16]


def verify_signature(public_key_hex: str, message: bytes, sig_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(bytes.fromhex(sig_hex), message)
    except Exception:  # noqa: BLE001  (any malformed key, signature or hex is a failed check)
        return False
    return True
