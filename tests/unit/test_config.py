"""Unit and security tests for AppConfig loading and fail-closed startup guards (INV-10)."""

from __future__ import annotations

from pathlib import Path

import pytest

from hooksplit.config import AppConfig, is_loopback_host
from hooksplit.crypto import PasswordHasher, generate_api_token, generate_secret_key
from hooksplit.exceptions import ConfigError


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", True),
        ("127.0.1.5", True),
        ("localhost", True),
        ("LOCALHOST", True),
        ("::1", True),
        ("[::1]", True),
        ("::ffff:127.0.0.1", True),
        ("0.0.0.0", False),
        ("::", False),
        ("[::]", False),
        ("192.168.1.10", False),
        ("10.0.0.2", False),
        ("hooks.example.com", False),
        ("", False),
    ],
)
def test_is_loopback_host_detection(host: str, expected: bool) -> None:
    assert is_loopback_host(host) is expected


def test_loopback_default_allows_server_validation() -> None:
    cfg = AppConfig.load(environ={})
    assert cfg.host == "127.0.0.1"
    assert cfg.is_loopback is True
    assert cfg.sqlite_synchronous == "FULL"
    cfg.validate_for_server()


@pytest.mark.parametrize("public_host", ["0.0.0.0", "::", "192.168.1.50", "hooks.example.com"])
def test_non_loopback_fails_closed_without_secret_key(public_host: str) -> None:
    token = generate_api_token().raw_token
    cfg = AppConfig.load(
        environ={
            "HOOKSPLIT_HOST": public_host,
            "HOOKSPLIT_ADMIN_TOKEN": token,
        }
    )
    with pytest.raises(ConfigError, match="HOOKSPLIT_SECRET_KEY"):
        cfg.validate_for_server()


def test_non_loopback_fails_closed_without_admin_credentials() -> None:
    key = generate_secret_key()
    cfg = AppConfig.load(
        environ={
            "HOOKSPLIT_HOST": "0.0.0.0",
            "HOOKSPLIT_SECRET_KEY": key,
        }
    )
    with pytest.raises(ConfigError, match="HOOKSPLIT_ADMIN_PASSWORD_HASH"):
        cfg.validate_for_server()


def test_non_loopback_passes_with_valid_secret_key_and_admin_credentials() -> None:
    key = generate_secret_key()
    pwd_hash = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1).hash_password(
        "CorrectHorseBattery9!"
    )
    cfg = AppConfig.load(
        environ={
            "HOOKSPLIT_HOST": "0.0.0.0",
            "HOOKSPLIT_SECRET_KEY": key,
            "HOOKSPLIT_ADMIN_PASSWORD_HASH": pwd_hash,
        }
    )
    cfg.validate_for_server()
    # INV-09: repr must never leak secret_key or password hash
    rendered = repr(cfg)
    assert key not in rendered
    assert pwd_hash not in rendered


def test_toml_env_and_override_precedence(tmp_path: Path) -> None:
    toml_file = tmp_path / "hooksplit.toml"
    toml_file.write_text(
        """
        [hooksplit]
        host = "127.0.0.1"
        port = 9001
        sqlite_synchronous = "NORMAL"
        retention_days = 7
        allow_private_targets = ["bot:8000", "172.18.0.0/16"]
        """,
        encoding="utf-8",
    )
    cfg = AppConfig.load(
        config_file=toml_file,
        environ={"HOOKSPLIT_PORT": "9002", "HOOKSPLIT_MCP_ALLOW_PROD_REPLAY": "true"},
        overrides={"retention_days": 21},
    )
    assert cfg.port == 9002
    assert cfg.sqlite_synchronous == "NORMAL"
    assert cfg.retention_days == 21
    assert cfg.mcp_allow_prod_replay is True
    assert cfg.allow_private_targets == ("bot:8000", "172.18.0.0/16")


def test_invalid_config_values_raise_config_error() -> None:
    with pytest.raises(ConfigError, match="HOOKSPLIT_SECRET_KEY"):
        AppConfig.load(environ={"HOOKSPLIT_SECRET_KEY": "not-a-valid-fernet-key"})
    with pytest.raises(ConfigError, match="Argon2id"):
        AppConfig.load(environ={"HOOKSPLIT_ADMIN_PASSWORD_HASH": "bcrypt$bad"})
    with pytest.raises(ConfigError, match="hst_"):
        AppConfig.load(environ={"HOOKSPLIT_ADMIN_TOKEN": "short_token"})
    with pytest.raises(ConfigError, match="port"):
        AppConfig.load(environ={"HOOKSPLIT_PORT": "70000"})
    with pytest.raises(ConfigError, match="HOOKSPLIT_SQLITE_SYNCHRONOUS"):
        AppConfig.load(environ={"HOOKSPLIT_SQLITE_SYNCHRONOUS": "OFF"})
    with pytest.raises(ConfigError, match="boolean"):
        AppConfig.load(environ={"HOOKSPLIT_MCP_ALLOW_PROD_REPLAY": "maybe"})
