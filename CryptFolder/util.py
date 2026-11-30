"""Shared constants and small helpers for DataVault."""

from __future__ import annotations

import hashlib
import os
from pathlib import PurePosixPath
from typing import Any

MAGIC = b"DVLT"
FORMAT_VERSION = (1, 0)

ALG_AES256GCM = 1
ALG_CHACHA20POLY1305 = 2
KDF_SCRYPT = 1
KDF_PBKDF2 = 2

ALG_NAMES = {
    ALG_AES256GCM: "aes256gcm",
    ALG_CHACHA20POLY1305: "chacha20poly1305",
}
KDF_NAMES = {KDF_SCRYPT: "scrypt", KDF_PBKDF2: "pbkdf2"}
ALG_DISPLAY = {
    ALG_AES256GCM: "AES-256-GCM",
    ALG_CHACHA20POLY1305: "ChaCha20-Poly1305",
}

TRAILER_MAGIC = b"\x00DVLTAIL\x01"

SALT_LEN = 16
KEY_LEN = 32
NONCE_PREFIX_LEN = 4
FILE_UID_LEN = 16
HEADER_TAG_LEN = 16  # AEAD tag appended to every ciphertext chunk

MIN_CHUNK_SIZE = 64 * 1024
MAX_CHUNK_SIZE = 64 * 1024 * 1024
DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024

MIN_SCRYPT_N = 1 << 14
MIN_SCRYPT_R = 8
MIN_SCRYPT_P = 1
MAX_SCRYPT_N = 1 << 22
MIN_PBKDF2_ITERS = 200_000
MAX_PBKDF2_ITERS = 10_000_000

DEFAULT_SCRYPT_N = 1 << 16
DEFAULT_SCRYPT_R = 8
DEFAULT_SCRYPT_P = 1
DEFAULT_PBKDF2_ITERS = 600_000

MAX_META_LEN = 1 << 24  # 16 MiB encrypted metadata cap


def new_sha256() -> Any:
    return hashlib.sha256()


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


def human_size(num: float) -> str:
    value = float(num)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if abs(value) < 1024.0 or unit == "GiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} GiB"


def parse_size(text: str) -> int:
    """Parse ``4mib``, ``256kib``, ``1048576`` style strings into byte counts."""
    cleaned = str(text).strip().lower().replace("_", "")
    units = {"gib": 1024**3, "mib": 1024**2, "kib": 1024, "b": 1}
    for name, multiplier in units.items():
        if cleaned.endswith(name):
            body = cleaned[: -len(name)].strip()
            try:
                value = float(body)
            except ValueError as exc:
                raise ValueError(f"invalid size: {text!r}") from exc
            return int(value * multiplier)
    try:
        return int(float(cleaned))
    except ValueError as exc:
        raise ValueError(f"invalid size: {text!r}") from exc


def sanitize_filename(name: Any, fallback: str = "decrypted.bin") -> str:
    """Reduce an archived/recorded filename to a safe bare name."""
    text = str(name or "").replace("\\", "/")
    bare = PurePosixPath(text).name
    if bare in ("", ".", ".."):
        return fallback
    return bare
