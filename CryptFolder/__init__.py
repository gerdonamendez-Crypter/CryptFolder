"""DataVault — streaming authenticated encryption for files and folders."""

from __future__ import annotations

__version__ = "1.0.0"

from .exceptions import (
    VaultAuthError,
    VaultCryptoError,
    VaultError,
    VaultFormatError,
    VaultUsageError,
)

__all__ = [
    "__version__",
    "VaultError",
    "VaultAuthError",
    "VaultCryptoError",
    "VaultFormatError",
    "VaultUsageError",
]
