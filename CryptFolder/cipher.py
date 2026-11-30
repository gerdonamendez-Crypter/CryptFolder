"""AEAD cipher selection and per-chunk nonce/AAD construction.

Nonce scheme: every chunk uses a 96-bit nonce built as
``nonce_prefix (4 random bytes, stored in the public header) || counter (8 bytes,
big-endian)``. Counter 0 is reserved for the encrypted metadata blob; body
chunks count up from 1. Because the prefix is unique per file and counters are
never repeated, nonce reuse is impossible within a file.

AAD binding: each ciphertext is bound to the file UID, the SHA-256 digest of
the full public header, the context (metadata vs body) and the chunk counter.
This prevents chunk reordering, cross-file chunk splicing and header-parameter
substitution attacks.
"""

from __future__ import annotations

import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from . import util
from .exceptions import VaultCryptoError, VaultFormatError

CTX_META = 0x01
CTX_BODY = 0x02

ALG_KEY_LEN = {
    util.ALG_AES256GCM: 32,
    util.ALG_CHACHA20POLY1305: 32,
}


def new_nonce_prefix() -> bytes:
    return util.random_bytes(util.NONCE_PREFIX_LEN)


def new_file_uid() -> bytes:
    return util.random_bytes(util.FILE_UID_LEN)


def build_aead(alg_id: int, key: bytes) -> AESGCM | ChaCha20Poly1305:
    if alg_id == util.ALG_AES256GCM:
        return AESGCM(key)
    if alg_id == util.ALG_CHACHA20POLY1305:
        return ChaCha20Poly1305(key)
    raise VaultFormatError(f"unknown cipher id {alg_id}")


def chunk_nonce(prefix: bytes, counter: int) -> bytes:
    """Build the 96-bit nonce for one chunk."""
    if len(prefix) != util.NONCE_PREFIX_LEN:
        raise VaultCryptoError("nonce prefix must be exactly 4 bytes")
    if counter < 0 or counter >= (1 << 64):
        raise VaultCryptoError("chunk counter out of range")
    return prefix + counter.to_bytes(8, "big")


def chunk_aad(file_uid: bytes, header_digest: bytes, context: int, counter: int) -> bytes:
    """Build the associated-data blob that binds a ciphertext to its position."""
    if len(file_uid) != util.FILE_UID_LEN:
        raise VaultCryptoError("file uid must be exactly 16 bytes")
    if context not in (CTX_META, CTX_BODY):
        raise VaultCryptoError("unknown chunk context")
    return file_uid + bytes([context]) + struct.pack(">Q", counter) + header_digest
