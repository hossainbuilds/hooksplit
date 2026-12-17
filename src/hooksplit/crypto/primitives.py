"""Constant-time comparisons, Fernet at-rest encryption, Argon2id, and sortable IDs."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher as _Argon2Hasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

from hooksplit.exceptions import CryptoError

_CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_MIN_PASSWORD_LEN = 8
_MAX_PASSWORD_LEN = 256


def constant_time_equal(left: bytes | str, right: bytes | str) -> bool:
    """Compare two byte strings or two UTF-8 strings in constant time (INV-02)."""
    if isinstance(left, str) and isinstance(right, str):
        return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))
    if isinstance(left, bytes) and isinstance(right, bytes):
        return hmac.compare_digest(left, right)
    raise TypeError("constant_time_equal requires both operands to have matching str or bytes type")


def generate_secret_key() -> str:
    """Generate a fresh 32-byte URL-safe base64 Fernet master key."""
    return Fernet.generate_key().decode("ascii")


def _encode_crockford(value: int, length: int) -> str:
    chars = ["0"] * length
    for idx in range(length - 1, -1, -1):
        chars[idx] = _CROCKFORD_ALPHABET[value & 0x1F]
        value >>= 5
    return "".join(chars)


def generate_id(prefix: str, *, now_ms: int | None = None) -> str:
    """Generate a time-sortable prefixed ID (48-bit timestamp ms + 80-bit CSPRNG)."""
    clean_prefix = prefix.strip().lower()
    if not clean_prefix.isalpha():
        raise ValueError(f"ID prefix must be alphabetic, got {prefix!r}")
    ts_ms = int(time.time() * 1000) if now_ms is None else now_ms
    if ts_ms < 0 or ts_ms >= (1 << 48):
        raise ValueError(f"Timestamp ms out of 48-bit range: {ts_ms}")
    rand_int = int.from_bytes(secrets.token_bytes(10), "big")
    return f"{clean_prefix}_{_encode_crockford(ts_ms, 10)}{_encode_crockford(rand_int, 16)}"


@dataclass(frozen=True, slots=True)
class GeneratedToken:
    """Newly minted bearer token; raw value is masked in repr to prevent log leaks (INV-09)."""

    raw_token: str = field(repr=False)
    token_prefix: str
    token_sha256: str


def hash_api_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of a bearer API token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_api_token() -> GeneratedToken:
    """Mint a high-entropy 'hst_<base64url>' bearer token and its storage metadata."""
    raw = f"hst_{secrets.token_urlsafe(32)}"
    return GeneratedToken(
        raw_token=raw,
        token_prefix=raw[:12],
        token_sha256=hash_api_token(raw),
    )


class SecretBox:
    """Fernet authenticated symmetric encryption (AES-128-CBC + HMAC-SHA256) for secrets at rest."""

    def __init__(self, key: str | bytes) -> None:
        raw_key = key.encode("ascii") if isinstance(key, str) else key
        try:
            self._fernet = Fernet(raw_key)
        except (ValueError, TypeError) as exc:
            raise CryptoError("Invalid Fernet master key supplied to SecretBox") from exc

    def __repr__(self) -> str:
        return "SecretBox(<REDACTED>)"

    def encrypt_bytes(self, plaintext: bytes) -> bytes:
        return self._fernet.encrypt(plaintext)

    def decrypt_bytes(self, ciphertext: bytes) -> bytes:
        try:
            return self._fernet.decrypt(ciphertext)
        except InvalidToken as exc:
            raise CryptoError(
                "Failed to decrypt stored secret: "
                "master HOOKSPLIT_SECRET_KEY mismatch or data tampering"
            ) from exc

    def encrypt_json(self, payload: Mapping[str, Any]) -> bytes:
        serialized = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return self.encrypt_bytes(serialized)

    def decrypt_json(self, ciphertext: bytes) -> dict[str, Any]:
        raw = self.decrypt_bytes(ciphertext)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CryptoError("Decrypted secret payload is not valid UTF-8 JSON") from exc
        if not isinstance(parsed, dict):
            raise CryptoError("Decrypted secret payload must be a JSON object")
        return parsed


def resolve_or_create_dev_secret_box(
    *,
    configured_key: str | None,
    db_path: Path,
    is_loopback: bool,
) -> SecretBox:
    """Return SecretBox from configured_key, or persist a local dev key strictly on loopback."""
    if configured_key:
        return SecretBox(configured_key)
    if not is_loopback:
        raise CryptoError(
            "HOOKSPLIT_SECRET_KEY is required when running on non-loopback interfaces (INV-10)"
        )
    key_file = db_path.resolve().parent / f".{db_path.name}.dev.key"
    key_file.parent.mkdir(parents=True, exist_ok=True)
    if key_file.is_file():
        stored_key = key_file.read_text(encoding="ascii").strip()
        return SecretBox(stored_key)
    new_key = generate_secret_key()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(str(key_file), flags, 0o600)
    except FileExistsError:
        return SecretBox(key_file.read_text(encoding="ascii").strip())
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(new_key + "\n")
    return SecretBox(new_key)


class PasswordHasher:
    """Argon2id password hashing and constant-time verification for admin sessions."""

    def __init__(
        self,
        *,
        time_cost: int = 3,
        memory_cost: int = 65536,
        parallelism: int = 4,
    ) -> None:
        self._hasher = _Argon2Hasher(
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
        )

    def hash_password(self, password: str) -> str:
        if len(password) < _MIN_PASSWORD_LEN:
            raise CryptoError(f"Admin password must be at least {_MIN_PASSWORD_LEN} characters")
        if len(password) > _MAX_PASSWORD_LEN:
            raise CryptoError(f"Admin password must not exceed {_MAX_PASSWORD_LEN} characters")
        return self._hasher.hash(password)

    def verify_password(self, password_hash: str, candidate: str) -> bool:
        if not candidate or len(candidate) > _MAX_PASSWORD_LEN:
            return False
        try:
            return self._hasher.verify(password_hash, candidate)
        except VerifyMismatchError:
            return False
        except (VerificationError, InvalidHashError) as exc:
            raise CryptoError("Stored Argon2id password hash is malformed") from exc
