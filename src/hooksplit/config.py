"""Configuration loading and fail-closed startup validation (INV-09, INV-10)."""

from __future__ import annotations

import ipaddress
import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast

from cryptography.fernet import Fernet

from hooksplit.exceptions import ConfigError

SqliteSynchronousMode = Literal["FULL", "NORMAL"]
LogFormatMode = Literal["json", "console"]


def is_loopback_host(host: str) -> bool:
    """Return True strictly for localhost or loopback IPv4/IPv6 literals."""
    normalized = host.strip().lower()
    if not normalized:
        return False
    if normalized == "localhost":
        return True
    stripped = normalized.strip("[]")
    try:
        addr = ipaddress.ip_address(stripped)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped.is_loopback
    return addr.is_loopback


def _validate_fernet_key(raw_key: str) -> None:
    try:
        Fernet(raw_key.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ConfigError(
            "HOOKSPLIT_SECRET_KEY must be a valid 32-byte URL-safe base64 Fernet key. "
            "Run 'hooksplit init-admin' to generate one."
        ) from exc


def _parse_bool(val: Any, name: str) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        lowered = val.strip().lower()
        if lowered in {"1", "true", "yes", "on"}:
            return True
        if lowered in {"0", "false", "no", "off", ""}:
            return False
    raise ConfigError(f"Invalid boolean value for {name}: {val!r}")


def _parse_int(val: Any, name: str, *, minimum: int, maximum: int) -> int:
    if isinstance(val, bool):
        raise ConfigError(f"Invalid integer value for {name}: {val!r}")
    try:
        parsed = int(val)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"Invalid integer value for {name}: {val!r}") from exc
    if not (minimum <= parsed <= maximum):
        raise ConfigError(f"{name} must be between {minimum} and {maximum}, got {parsed}")
    return parsed


def _parse_targets(val: Any) -> tuple[str, ...]:
    if val is None:
        return ()
    if isinstance(val, (list, tuple)):
        items = [str(item).strip() for item in val]
    elif isinstance(val, str):
        items = [part.strip() for part in val.split(",")]
    else:
        raise ConfigError("allow_private_targets must be a comma-separated string or list")
    return tuple(item for item in items if item)


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Immutable validated application configuration."""

    host: str = "127.0.0.1"
    port: int = 8787
    db_path: Path = Path("./hooksplit.db")
    secret_key: str | None = field(default=None, repr=False)
    admin_password_hash: str | None = field(default=None, repr=False)
    admin_token: str | None = field(default=None, repr=False)
    sqlite_synchronous: SqliteSynchronousMode = "FULL"
    max_body_bytes: int = 5_242_880
    max_header_bytes: int = 32_768
    allow_private_targets: tuple[str, ...] = ()
    retention_days: int = 14
    dlq_retention_days: int = 30
    mcp_allow_prod_replay: bool = False
    log_format: LogFormatMode = "json"

    def __post_init__(self) -> None:
        if not self.host or not self.host.strip():
            raise ConfigError("host must not be empty")
        if not (1 <= self.port <= 65535):
            raise ConfigError(f"port must be between 1 and 65535, got {self.port}")
        if self.sqlite_synchronous not in {"FULL", "NORMAL"}:
            raise ConfigError(
                f"sqlite_synchronous must be 'FULL' or 'NORMAL', got {self.sqlite_synchronous!r}"
            )
        if not (1024 <= self.max_body_bytes <= 52_428_800):
            raise ConfigError("max_body_bytes must be between 1024 and 52428800")
        if not (2048 <= self.max_header_bytes <= 262_144):
            raise ConfigError("max_header_bytes must be between 2048 and 262144")
        if not (1 <= self.retention_days <= 3650):
            raise ConfigError("retention_days must be between 1 and 3650")
        if not (1 <= self.dlq_retention_days <= 3650):
            raise ConfigError("dlq_retention_days must be between 1 and 3650")
        if self.log_format not in {"json", "console"}:
            raise ConfigError(f"log_format must be 'json' or 'console', got {self.log_format!r}")

        if self.secret_key is not None:
            _validate_fernet_key(self.secret_key)
        if self.admin_password_hash is not None and not self.admin_password_hash.startswith(
            "$argon2id$"
        ):
            raise ConfigError("HOOKSPLIT_ADMIN_PASSWORD_HASH must be a valid Argon2id hash")
        if self.admin_token is not None and (
            not self.admin_token.startswith("hst_") or len(self.admin_token) < 36
        ):
            raise ConfigError(
                "HOOKSPLIT_ADMIN_TOKEN must start with 'hst_' and be at least 36 characters"
            )

    @property
    def is_loopback(self) -> bool:
        """True if bound exclusively to a loopback interface."""
        return is_loopback_host(self.host)

    def validate_for_server(self) -> None:
        """Enforce INV-10 fail-closed authentication when binding non-loopback interfaces."""
        if self.is_loopback:
            return
        if not self.secret_key:
            raise ConfigError(
                f"Refusing to bind non-loopback host {self.host!r} without HOOKSPLIT_SECRET_KEY "
                "(INV-10). Run 'hooksplit init-admin' to configure credentials."
            )
        if not self.admin_password_hash and not self.admin_token:
            raise ConfigError(
                f"Refusing to bind non-loopback host {self.host!r} without "
                "HOOKSPLIT_ADMIN_PASSWORD_HASH or HOOKSPLIT_ADMIN_TOKEN (INV-10)."
            )

    @classmethod
    def load(
        cls,
        *,
        config_file: Path | None = None,
        environ: Mapping[str, str] | None = None,
        overrides: Mapping[str, Any] | None = None,
    ) -> AppConfig:
        """Load configuration with precedence: overrides > environ > config_file > defaults."""
        env = os.environ if environ is None else environ
        raw: dict[str, Any] = {}

        resolved_toml = config_file
        if resolved_toml is None and "HOOKSPLIT_CONFIG" in env:
            resolved_toml = Path(env["HOOKSPLIT_CONFIG"])

        if resolved_toml is not None:
            if not resolved_toml.is_file():
                raise ConfigError(f"Configuration file not found: {resolved_toml}")
            try:
                toml_data = tomllib.loads(resolved_toml.read_text(encoding="utf-8"))
            except (OSError, tomllib.TOMLDecodeError) as exc:
                raise ConfigError(f"Failed to parse TOML file {resolved_toml}: {exc}") from exc
            section = toml_data.get("hooksplit", toml_data)
            if not isinstance(section, dict):
                raise ConfigError("TOML [hooksplit] section must be a table")
            raw.update(section)

        env_map: dict[str, str] = {
            "HOOKSPLIT_HOST": "host",
            "HOOKSPLIT_PORT": "port",
            "HOOKSPLIT_DB_PATH": "db_path",
            "HOOKSPLIT_SECRET_KEY": "secret_key",
            "HOOKSPLIT_ADMIN_PASSWORD_HASH": "admin_password_hash",
            "HOOKSPLIT_ADMIN_TOKEN": "admin_token",
            "HOOKSPLIT_SQLITE_SYNCHRONOUS": "sqlite_synchronous",
            "HOOKSPLIT_MAX_BODY_BYTES": "max_body_bytes",
            "HOOKSPLIT_MAX_HEADER_BYTES": "max_header_bytes",
            "HOOKSPLIT_ALLOW_PRIVATE_TARGETS": "allow_private_targets",
            "HOOKSPLIT_RETENTION_DAYS": "retention_days",
            "HOOKSPLIT_DLQ_RETENTION_DAYS": "dlq_retention_days",
            "HOOKSPLIT_MCP_ALLOW_PROD_REPLAY": "mcp_allow_prod_replay",
            "HOOKSPLIT_LOG_FORMAT": "log_format",
        }
        for env_key, field_name in env_map.items():
            if env_key in env and env[env_key] != "":
                raw[field_name] = env[env_key]

        if overrides:
            for key, value in overrides.items():
                if value is not None:
                    raw[key] = value

        sync_raw = str(raw.get("sqlite_synchronous", "FULL")).strip().upper()
        if sync_raw not in {"FULL", "NORMAL"}:
            raise ConfigError(
                f"HOOKSPLIT_SQLITE_SYNCHRONOUS must be FULL or NORMAL, got {sync_raw!r}"
            )

        log_raw = str(raw.get("log_format", "json")).strip().lower()
        if log_raw not in {"json", "console"}:
            raise ConfigError(f"HOOKSPLIT_LOG_FORMAT must be json or console, got {log_raw!r}")

        return cls(
            host=str(raw.get("host", "127.0.0.1")).strip(),
            port=_parse_int(raw.get("port", 8787), "port", minimum=1, maximum=65535),
            db_path=Path(raw.get("db_path", "./hooksplit.db")),
            secret_key=str(raw["secret_key"]).strip() if raw.get("secret_key") else None,
            admin_password_hash=(
                str(raw["admin_password_hash"]).strip() if raw.get("admin_password_hash") else None
            ),
            admin_token=str(raw["admin_token"]).strip() if raw.get("admin_token") else None,
            sqlite_synchronous=cast(SqliteSynchronousMode, sync_raw),
            max_body_bytes=_parse_int(
                raw.get("max_body_bytes", 5_242_880),
                "max_body_bytes",
                minimum=1024,
                maximum=52_428_800,
            ),
            max_header_bytes=_parse_int(
                raw.get("max_header_bytes", 32_768),
                "max_header_bytes",
                minimum=2048,
                maximum=262_144,
            ),
            allow_private_targets=_parse_targets(raw.get("allow_private_targets")),
            retention_days=_parse_int(
                raw.get("retention_days", 14),
                "retention_days",
                minimum=1,
                maximum=3650,
            ),
            dlq_retention_days=_parse_int(
                raw.get("dlq_retention_days", 30),
                "dlq_retention_days",
                minimum=1,
                maximum=3650,
            ),
            mcp_allow_prod_replay=_parse_bool(
                raw.get("mcp_allow_prod_replay", False),
                "mcp_allow_prod_replay",
            ),
            log_format=cast(LogFormatMode, log_raw),
        )
