"""Record hashing and signing shared by the writer and the verifier (DESIGN 7.2)."""

import hashlib
import json

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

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
