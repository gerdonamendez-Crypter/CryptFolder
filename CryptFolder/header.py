"""Public (unencrypted) vault header: parse, serialize and authenticate via digest.

Layout (all integers little-endian):

======  =========  ==========================================================
offset  size       field
======  =========  ==========================================================
0x00    4          magic ``DVLT``
0x04    1          format version major (1)
0x05    1          format version minor (0)
0x06    1          cipher id (1 = AES-256-GCM, 2 = ChaCha20-Poly1305)
0x07    1          KDF id (1 = scrypt, 2 = PBKDF2-HMAC-SHA256)
0x08    2          salt length (8..64)
0x0A    salt_len   KDF salt
+0x00   4          scrypt n
+0x04   2          scrypt r
+0x06   2          scrypt p
+0x08   4          pbkdf2 iterations (0 when scrypt is used)
+0x0C   4          nonce prefix (random, per file)
+0x10   16         file UID (random, per file)
+0x20   4          chunk size in bytes
+0x24   8          encrypted metadata length (ciphertext incl. 16B tag)
======  =========  ==========================================================

Every field above is covered by the header digest (SHA-256 over the serialized
header), which is folded into each chunk's AAD — so any tampering with public
parameters causes authentication failure, not silent misinterpretation.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Any

from . import util
from .exceptions import VaultFormatError

TAIL_STRUCT = struct.Struct("<IHHI4s16sIQ")  # n, r, p, iters, prefix, uid, chunk, meta_len


@dataclass
class PublicHeader:
    """All public (non-secret) parameters needed to decrypt a vault file."""

    alg_id: int
    kdf_id: int
    salt: bytes
    scrypt_n: int
    scrypt_r: int
    scrypt_p: int
    pbkdf2_iters: int
    nonce_prefix: bytes
    file_uid: bytes
    chunk_size: int
    meta_len: int
    version: tuple[int, int] = field(default=util.FORMAT_VERSION)

    def to_bytes(self) -> bytes:
        major, minor = self.version
        return (
            util.MAGIC
            + bytes((major, minor))
            + bytes((self.alg_id, self.kdf_id))
            + struct.pack("<H", len(self.salt))
            + self.salt
            + TAIL_STRUCT.pack(
                self.scrypt_n,
                self.scrypt_r,
                self.scrypt_p,
                self.pbkdf2_iters,
                self.nonce_prefix,
                self.file_uid,
                self.chunk_size,
                self.meta_len,
            )
        )

    @property
    def size(self) -> int:
        return 10 + len(self.salt) + TAIL_STRUCT.size

    @property
    def digest(self) -> bytes:
        return hashlib.sha256(self.to_bytes()).digest()

    def validate(self) -> None:
        from .kdf import validate_kdf_params

        if self.version != util.FORMAT_VERSION:
            raise VaultFormatError(
                f"unsupported format version {self.version[0]}.{self.version[1]}"
            )
        if self.alg_id not in util.ALG_NAMES:
            raise VaultFormatError(f"unknown cipher id {self.alg_id}")
        if self.kdf_id not in util.KDF_NAMES:
            raise VaultFormatError(f"unknown kdf id {self.kdf_id}")
        if len(self.salt) < 8 or len(self.salt) > 64:
            raise VaultFormatError(f"invalid salt length {len(self.salt)}")
        if len(self.nonce_prefix) != util.NONCE_PREFIX_LEN:
            raise VaultFormatError("nonce prefix must be 4 bytes")
        if len(self.file_uid) != util.FILE_UID_LEN:
            raise VaultFormatError("file uid must be 16 bytes")
        if not util.MIN_CHUNK_SIZE <= self.chunk_size <= util.MAX_CHUNK_SIZE:
            raise VaultFormatError(
                f"chunk size {self.chunk_size} outside supported range "
                f"[{util.MIN_CHUNK_SIZE}, {util.MAX_CHUNK_SIZE}]"
            )
        validate_kdf_params(
            self.kdf_id,
            self.scrypt_n,
            self.scrypt_r,
            self.scrypt_p,
            self.pbkdf2_iters,
            strict=True,
        )
        if self.meta_len < util.HEADER_TAG_LEN or self.meta_len > util.MAX_META_LEN:
            raise VaultFormatError("encrypted metadata length out of range")

    @classmethod
    def from_bytes(cls, data: bytes) -> PublicHeader:
        if len(data) < 14:
            raise VaultFormatError("header truncated")
        if data[:4] != util.MAGIC:
            raise VaultFormatError("not a DataVault file (bad magic)")
        version = (data[4], data[5])
        if version != util.FORMAT_VERSION:
            raise VaultFormatError(
                f"unsupported format version {version[0]}.{version[1]}"
            )
        alg_id, kdf_id = data[6], data[7]
        (salt_len,) = struct.unpack("<H", data[8:10])
        start = 10 + salt_len
        if len(data) < start + TAIL_STRUCT.size:
            raise VaultFormatError("header truncated")
        n, r, p, iters, nonce_prefix, file_uid, chunk_size, meta_len = TAIL_STRUCT.unpack(
            data[start : start + TAIL_STRUCT.size]
        )
        header = cls(
            alg_id=alg_id,
            kdf_id=kdf_id,
            salt=data[10:start],
            scrypt_n=n,
            scrypt_r=r,
            scrypt_p=p,
            pbkdf2_iters=iters,
            nonce_prefix=nonce_prefix,
            file_uid=file_uid,
            chunk_size=chunk_size,
            meta_len=meta_len,
            version=version,
        )
        header.validate()
        return header

    def describe(self) -> dict[str, Any]:
        return {
            "version": f"{self.version[0]}.{self.version[1]}",
            "cipher": util.ALG_DISPLAY.get(self.alg_id, f"id {self.alg_id}"),
            "kdf": util.KDF_NAMES.get(self.kdf_id, f"id {self.kdf_id}"),
            "scrypt_n": self.scrypt_n,
            "scrypt_r": self.scrypt_r,
            "scrypt_p": self.scrypt_p,
            "pbkdf2_iters": self.pbkdf2_iters,
            "chunk_size": self.chunk_size,
            "meta_len": self.meta_len,
            "file_uid": self.file_uid.hex(),
            "nonce_prefix": self.nonce_prefix.hex(),
        }
