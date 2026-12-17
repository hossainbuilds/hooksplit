"""Domain exception hierarchy for HookSplit."""

from __future__ import annotations


class HookSplitError(Exception):
    """Base exception for all HookSplit domain errors."""


class ConfigError(HookSplitError):
    """Raised when configuration is invalid or violates fail-closed startup guards."""


class CryptoError(HookSplitError):
    """Raised on encryption, decryption, key format, or password hashing errors."""


class StorageError(HookSplitError):
    """Raised when a SQLite storage or transaction operation fails."""


class MigrationError(StorageError):
    """Raised when a database schema migration fails validation or execution."""


class NotFoundError(StorageError):
    """Raised when a requested entity does not exist."""


class ConflictError(StorageError):
    """Raised when an operation violates a uniqueness or state constraint."""


class SSRFBlockedError(HookSplitError):
    """Raised when an outbound target URL or resolved IP violates SSRF safety policy (INV-04)."""
