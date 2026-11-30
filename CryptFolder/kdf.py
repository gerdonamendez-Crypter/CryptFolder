"""Key derivation: scrypt (memory-hard, default) and PBKDF2-HMAC-SHA256 (fallback)."""

from __future__ import annotations

import base64
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import util
from .exceptions import VaultCryptoError, VaultUsageError


def generate_salt() -> bytes:
    return util.random_bytes(util.SALT_LEN)


def validate_kdf_params(
    kdf_id: int,
    n: int,
    r: int,
    p: int,
    iterations: int,
    *,
    strict: bool = True,
) -> None:
    """Reject weak parameters.

    ``strict=True`` raises :class:`VaultCryptoError` (used while parsing untrusted
    headers); ``strict=False`` raises :class:`VaultUsageError` (used while building
    a new vault from CLI flags).
    """
    exc = VaultCryptoError if strict else VaultUsageError
    if kdf_id == util.KDF_SCRYPT:
        if n < util.MIN_SCRYPT_N:
            raise exc(f"scrypt n={n} is too weak (minimum {util.MIN_SCRYPT_N})")
        if r < util.MIN_SCRYPT_R:
            raise exc(f"scrypt r={r} is too weak (minimum {util.MIN_SCRYPT_R})")
        if p < util.MIN_SCRYPT_P:
            raise exc(f"scrypt p={p} is invalid")
        if n > util.MAX_SCRYPT_N:
            raise exc(f"scrypt n={n} exceeds supported maximum 2^22")
    elif kdf_id == util.KDF_PBKDF2:
        if iterations < util.MIN_PBKDF2_ITERS:
            raise exc(
                f"pbkdf2 iterations={iterations} is too weak "
                f"(minimum {util.MIN_PBKDF2_ITERS})"
            )
        if iterations > util.MAX_PBKDF2_ITERS:
            raise exc(f"pbkdf2 iterations={iterations} exceeds supported maximum")
    else:
        raise exc(f"unknown kdf id {kdf_id}")


def derive_key(
    password: bytes,
    salt: bytes,
    kdf_id: int,
    n: int,
    r: int,
    p: int,
    iterations: int,
) -> bytes:
    """Derive a 32-byte AES/ChaCha key from a password using the header parameters."""
    validate_kdf_params(kdf_id, n, r, p, iterations, strict=True)
    if kdf_id == util.KDF_SCRYPT:
        kdf: Scrypt | PBKDF2HMAC = Scrypt(salt=salt, length=util.KEY_LEN, n=n, r=r, p=p)
    elif kdf_id == util.KDF_PBKDF2:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=util.KEY_LEN,
            salt=salt,
            iterations=iterations,
        )
    else:
        raise VaultCryptoError(f"unknown kdf id {kdf_id}")
    return kdf.derive(password)


def load_keyfile(path: str | Path) -> bytes:
    """Load a 32-byte key from a raw binary file or a base64 text file."""
    data = Path(path).read_bytes()
    if len(data) == util.KEY_LEN:
        return data
    joined = b"".join(data.split())
    try:
        key = base64.b64decode(joined, validate=True)
    except Exception as exc:
        raise VaultUsageError(
            f"keyfile {path} is neither a raw {util.KEY_LEN}-byte key nor valid base64"
        ) from exc
    if len(key) != util.KEY_LEN:
        raise VaultUsageError(
            f"keyfile {path} must decode to {util.KEY_LEN} bytes, got {len(key)}"
        )
    return key


def new_keyfile_bytes() -> bytes:
    """Return a base64 text representation of a fresh random 32-byte key."""
    raw = util.random_bytes(util.KEY_LEN)
    return base64.b64encode(raw) + b"\n"
