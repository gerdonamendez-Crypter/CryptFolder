"""Exception hierarchy mapping errors to CLI exit codes."""

from __future__ import annotations


class VaultError(Exception):
    """Base class for all DataVault errors (exit code 1)."""

    exit_code = 1


class VaultFormatError(VaultError):
    """Malformed, truncated or unsupported vault file structure."""


class VaultAuthError(VaultError):
    """Wrong password/key or tampered ciphertext (authentication failed)."""


class VaultCryptoError(VaultError):
    """Cryptographic parameter or primitive failure."""


class VaultUsageError(VaultError):
    """Invalid user input or conflicting command-line options."""

    exit_code = 2
