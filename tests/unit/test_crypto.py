"""Unit and security tests for HookSplit cryptographic primitives (INV-02, INV-09)."""

from __future__ import annotations

from pathlib import Path

import pytest

from hooksplit.crypto import (
    PasswordHasher,
    SecretBox,
    constant_time_equal,
    generate_api_token,
    generate_id,
    generate_secret_key,
    hash_api_token,
    resolve_or_create_dev_secret_box,
)
from hooksplit.exceptions import CryptoError


def test_constant_time_equal() -> None:
    assert constant_time_equal("sha256=abcdef", "sha256=abcdef") is True
    assert constant_time_equal("sha256=abcdef", "sha256=abcde0") is False
    assert constant_time_equal(b"\x01\x02\x03", b"\x01\x02\x03") is True
    assert constant_time_equal(b"\x01\x02\x03", b"\x01\x02\x04") is False
    with pytest.raises(TypeError):
        constant_time_equal("abc", b"abc")


def test_secret_box_roundtrip_and_tamper_rejection() -> None:
    key_a = generate_secret_key()
    key_b = generate_secret_key()
    box_a = SecretBox(key_a)
    box_b = SecretBox(key_b)

    assert key_a not in repr(box_a)

    payload = {"signing_secret": "whsec_live_987654321", "verify_token": "meta_verify_tok"}
    ciphertext = box_a.encrypt_json(payload)
    assert b"whsec_live_987654321" not in ciphertext
    assert box_a.decrypt_json(ciphertext) == payload

    with pytest.raises(CryptoError, match="mismatch or data tampering"):
        box_b.decrypt_json(ciphertext)

    tampered = bytearray(ciphertext)
    tampered[-5] ^= 0xFF
    with pytest.raises(CryptoError):
        box_a.decrypt_bytes(bytes(tampered))

    with pytest.raises(CryptoError):
        SecretBox("bad-key")


def test_dev_secret_box_persists_on_loopback_and_rejects_public(tmp_path: Path) -> None:
    db_path = tmp_path / "local.db"
    box1 = resolve_or_create_dev_secret_box(configured_key=None, db_path=db_path, is_loopback=True)
    ct = box1.encrypt_bytes(b"persisted-secret")
    box2 = resolve_or_create_dev_secret_box(configured_key=None, db_path=db_path, is_loopback=True)
    assert box2.decrypt_bytes(ct) == b"persisted-secret"

    with pytest.raises(CryptoError, match="INV-10"):
        resolve_or_create_dev_secret_box(configured_key=None, db_path=db_path, is_loopback=False)


def test_password_hasher_argon2id() -> None:
    hasher = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1)
    with pytest.raises(CryptoError, match="at least 8"):
        hasher.hash_password("short7!")
    with pytest.raises(CryptoError, match="exceed"):
        hasher.hash_password("x" * 300)

    digest = hasher.hash_password("StrongAdminPass!2026")
    assert digest.startswith("$argon2id$")
    assert hasher.verify_password(digest, "StrongAdminPass!2026") is True
    assert hasher.verify_password(digest, "WrongAdminPass!2026") is False
    assert hasher.verify_password(digest, "") is False

    with pytest.raises(CryptoError, match="malformed"):
        hasher.verify_password("not-an-argon-hash", "StrongAdminPass!2026")


def test_api_token_generation_and_masking() -> None:
    tok = generate_api_token()
    assert tok.raw_token.startswith("hst_")
    assert len(tok.raw_token) >= 44
    assert tok.token_prefix == tok.raw_token[:12]
    assert tok.token_sha256 == hash_api_token(tok.raw_token)
    assert tok.raw_token not in repr(tok)


def test_generate_id_time_ordering() -> None:
    early = generate_id("evt", now_ms=1_700_000_000_000)
    later = generate_id("evt", now_ms=1_700_000_000_001)
    assert early.startswith("evt_")
    assert later.startswith("evt_")
    assert len(early) == 30
    assert early < later

    with pytest.raises(ValueError, match="alphabetic"):
        generate_id("evt1")
