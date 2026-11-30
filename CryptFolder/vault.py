"""Streaming encrypt/decrypt core: framed AEAD chunks, encrypted metadata, trailer.

File body layout (after the public header)::

    metadata ciphertext (header.meta_len bytes, chunk counter 0)
    body frame: u32 LE cipher length || ciphertext (counter 1, 2, ...)
    trailer: TRAILER_MAGIC || u32 LE json length || json

The trailer stores the SHA-256 over all ciphertext (metadata + body) and the
body chunk count, enabling fast no-key integrity checks via ``datavault verify``.
The trailer is a convenience channel, not a security boundary: actual
confidentiality and integrity come from the AEAD tags and AAD bindings.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag

from . import cipher as _cipher
from . import kdf as _kdf
from . import util
from .exceptions import VaultAuthError, VaultError, VaultFormatError, VaultUsageError
from .header import TAIL_STRUCT, PublicHeader

_FRAME = struct.Struct("<I")


@dataclass(frozen=True)
class VaultParams:
    """Parameters for creating a new vault file."""

    alg_id: int = util.ALG_AES256GCM
    kdf_id: int = util.KDF_SCRYPT
    scrypt_n: int = util.DEFAULT_SCRYPT_N
    scrypt_r: int = util.DEFAULT_SCRYPT_R
    scrypt_p: int = util.DEFAULT_SCRYPT_P
    pbkdf2_iters: int = util.DEFAULT_PBKDF2_ITERS
    chunk_size: int = util.DEFAULT_CHUNK_SIZE

    def validate(self) -> None:
        if self.alg_id not in util.ALG_NAMES:
            raise VaultUsageError(f"unknown cipher id {self.alg_id}")
        if not util.MIN_CHUNK_SIZE <= self.chunk_size <= util.MAX_CHUNK_SIZE:
            raise VaultUsageError(
                f"chunk size must be between {util.MIN_CHUNK_SIZE} and "
                f"{util.MAX_CHUNK_SIZE} bytes"
            )
        _kdf.validate_kdf_params(
            self.kdf_id,
            self.scrypt_n,
            self.scrypt_r,
            self.scrypt_p,
            self.pbkdf2_iters,
            strict=False,
        )


def _read_exact(fh: BinaryIO, n: int) -> bytes:
    data = fh.read(n)
    if data is None or len(data) < n:
        raise VaultFormatError("unexpected end of file")
    return data


def _read_header(fh: BinaryIO) -> PublicHeader:
    head = _read_exact(fh, 10)
    if head[:4] != util.MAGIC:
        raise VaultFormatError("not a DataVault file (bad magic)")
    (salt_len,) = struct.unpack("<H", head[8:10])
    if not 8 <= salt_len <= 64:
        raise VaultFormatError(f"invalid salt length {salt_len}")
    tail = _read_exact(fh, salt_len + TAIL_STRUCT.size)
    return PublicHeader.from_bytes(head + tail)


class VaultWriter:
    """Buffers plaintext writes and emits framed AEAD chunks plus a trailer."""

    def __init__(self, fh: BinaryIO, header: PublicHeader, key: bytes):
        self._fh = fh
        self._header = header
        self._aead = _cipher.build_aead(header.alg_id, key)
        self._digest = header.digest
        self._hasher = hashlib.sha256()
        self._buf = bytearray()
        self._counter = 0  # counter 0 reserved for the metadata blob
        self._chunks = 0
        self._finalized = False

    @property
    def ciphertext_digest(self) -> str:
        return self._hasher.copy().hexdigest()

    def write_metadata(self, meta: dict[str, Any]) -> None:
        if self._counter != 0:
            raise VaultFormatError("metadata must be written before body chunks")
        plain = json.dumps(
            meta, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        self._header.meta_len = len(plain) + util.HEADER_TAG_LEN
        if self._header.meta_len > util.MAX_META_LEN:
            raise VaultFormatError("encrypted metadata too large")
        self._digest = self._header.digest
        nonce = _cipher.chunk_nonce(self._header.nonce_prefix, 0)
        aad = _cipher.chunk_aad(self._header.file_uid, self._digest, _cipher.CTX_META, 0)
        ct = self._aead.encrypt(nonce, plain, aad)
        self._fh.write(self._header.to_bytes())
        self._fh.write(ct)
        self._hasher.update(ct)
        self._counter = 1

    def write(self, data: bytes) -> int:
        if self._finalized:
            raise VaultFormatError("writer already finalized")
        if self._counter == 0:
            raise VaultFormatError("metadata must be written before body chunks")
        self._buf.extend(data)
        chunk = self._header.chunk_size
        while len(self._buf) >= chunk:
            self._emit(bytes(self._buf[:chunk]))
            del self._buf[:chunk]
        return len(data)

    def flush(self) -> None:
        flush = getattr(self._fh, "flush", None)
        if flush:
            flush()

    def _emit(self, plain: bytes) -> None:
        nonce = _cipher.chunk_nonce(self._header.nonce_prefix, self._counter)
        aad = _cipher.chunk_aad(
            self._header.file_uid, self._digest, _cipher.CTX_BODY, self._counter
        )
        ct = self._aead.encrypt(nonce, plain, aad)
        self._fh.write(_FRAME.pack(len(ct)))
        self._fh.write(ct)
        self._hasher.update(ct)
        self._counter += 1
        self._chunks += 1

    def finalize(self) -> dict[str, Any]:
        """Flush the last partial chunk and append the trailer. Returns it."""
        if self._finalized:
            raise VaultFormatError("writer already finalized")
        if self._counter == 0:
            raise VaultFormatError("metadata was never written")
        if self._buf:
            self._emit(bytes(self._buf))
            self._buf.clear()
        trailer = {
            "format": "DataVault-1",
            "chunks": self._chunks,
            "cipher_sha256": self._hasher.copy().hexdigest(),
        }
        blob = json.dumps(trailer, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self._fh.write(util.TRAILER_MAGIC)
        self._fh.write(_FRAME.pack(len(blob)))
        self._fh.write(blob)
        self._finalized = True
        return trailer


class VaultReader:
    """Sequential reader that authenticates the metadata, every chunk and the trailer."""

    def __init__(self, fh: BinaryIO, key: bytes, header: PublicHeader | None = None):
        self._fh = fh
        # ``header`` may be supplied when the caller already parsed it (stream
        # position is then assumed to sit right after the header).
        self._header = header if header is not None else _read_header(fh)
        self._digest = self._header.digest
        self._aead = _cipher.build_aead(self._header.alg_id, key)
        self._hasher = hashlib.sha256()
        meta_ct = _read_exact(fh, self._header.meta_len)
        self._hasher.update(meta_ct)
        nonce = _cipher.chunk_nonce(self._header.nonce_prefix, 0)
        aad = _cipher.chunk_aad(self._header.file_uid, self._digest, _cipher.CTX_META, 0)
        try:
            meta_plain = self._aead.decrypt(nonce, meta_ct, aad)
        except InvalidTag as exc:
            raise VaultAuthError(
                "authentication failed: wrong password/key or corrupted metadata"
            ) from exc
        self._metadata: dict[str, Any] = json.loads(meta_plain.decode("utf-8"))
        self._buf = bytearray()
        self._counter = 1
        self._chunks_seen = 0
        self._trailer: dict[str, Any] | None = None
        self._eof = False
        self._closed = False

    @property
    def header(self) -> PublicHeader:
        return self._header

    @property
    def metadata(self) -> dict[str, Any]:
        return self._metadata

    @property
    def trailer(self) -> dict[str, Any] | None:
        return self._trailer

    def read(self, n: int = 1) -> bytes:
        if self._closed:
            raise VaultFormatError("reader is closed")
        if n <= 0:
            return b""
        while len(self._buf) < n and not self._eof:
            self._refill()
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def read_all(self) -> bytes:
        """Consume (and authenticate) everything up to and including the trailer."""
        if self._closed:
            raise VaultFormatError("reader is closed")
        parts = []
        while not self._eof:
            self._refill()
            if self._buf:
                parts.append(bytes(self._buf))
                self._buf.clear()
        return b"".join(parts)

    def _refill(self) -> None:
        if self._trailer is not None:
            self._eof = True
            return
        peek = self._fh.read(4)
        if len(peek) < 4:
            raise VaultFormatError("truncated vault file (missing trailer)")
        if peek[0] == 0x00:
            # Body frame lengths are >= 16, so a leading zero byte means trailer.
            self._read_trailer(peek)
            return
        (ln,) = _FRAME.unpack(peek)
        limit = self._header.chunk_size + util.HEADER_TAG_LEN
        if ln < util.HEADER_TAG_LEN or ln > limit:
            raise VaultFormatError(f"invalid chunk length {ln}")
        ct = _read_exact(self._fh, ln)
        self._hasher.update(ct)
        nonce = _cipher.chunk_nonce(self._header.nonce_prefix, self._counter)
        aad = _cipher.chunk_aad(
            self._header.file_uid, self._digest, _cipher.CTX_BODY, self._counter
        )
        try:
            plain = self._aead.decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise VaultAuthError(
                "authentication failed: wrong password/key or tampered ciphertext"
            ) from exc
        self._counter += 1
        self._chunks_seen += 1
        self._buf.extend(plain)

    def _read_trailer(self, peek: bytes) -> None:
        rest = _read_exact(self._fh, len(util.TRAILER_MAGIC) - 4)
        if peek + rest != util.TRAILER_MAGIC:
            raise VaultFormatError("bad trailer magic")
        (ln,) = _FRAME.unpack(_read_exact(self._fh, 4))
        blob = _read_exact(self._fh, ln)
        try:
            trailer = json.loads(blob.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultFormatError("unreadable trailer") from exc
        if int(trailer.get("chunks", -1)) != self._chunks_seen:
            raise VaultAuthError("chunk count mismatch: file truncated or tampered")
        if str(trailer.get("cipher_sha256", "")) != self._hasher.hexdigest():
            raise VaultAuthError("ciphertext digest mismatch: file tampered")
        self._trailer = trailer

    def close(self) -> None:
        """Force trailer verification, then release the underlying stream."""
        if self._closed:
            return
        if self._trailer is None:
            self.read_all()
        self._closed = True

    def __enter__(self) -> VaultReader:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            self.close()
        except VaultError:
            if exc_type is None:
                raise


# ---------------------------------------------------------------------------
# High-level operations
# ---------------------------------------------------------------------------


def _resolve_key(secret: bytes, use_keyfile: bool, header: PublicHeader) -> bytes:
    if use_keyfile:
        if len(secret) != util.KEY_LEN:
            raise VaultUsageError("keyfile key must be 32 bytes")
        return secret
    return _kdf.derive_key(
        secret,
        header.salt,
        header.kdf_id,
        header.scrypt_n,
        header.scrypt_r,
        header.scrypt_p,
        header.pbkdf2_iters,
    )


def encrypt_path(
    src: Path,
    dst: Path,
    secret: bytes,
    use_keyfile: bool,
    params: VaultParams,
) -> dict[str, Any]:
    """Encrypt a file or directory tree into ``dst``. Returns the trailer."""
    params.validate()
    src = Path(src)
    dst = Path(dst)
    if src.is_dir():
        container, size = "tar", 0
    elif src.is_file():
        container, size = "raw", src.stat().st_size
    else:
        raise VaultUsageError(f"no such file or directory: {src}")

    header = PublicHeader(
        alg_id=params.alg_id,
        kdf_id=params.kdf_id,
        salt=_kdf.generate_salt(),
        scrypt_n=params.scrypt_n,
        scrypt_r=params.scrypt_r,
        scrypt_p=params.scrypt_p,
        pbkdf2_iters=params.pbkdf2_iters,
        nonce_prefix=_cipher.new_nonce_prefix(),
        file_uid=_cipher.new_file_uid(),
        chunk_size=params.chunk_size,
        meta_len=0,
    )
    key = _resolve_key(secret, use_keyfile, header)
    meta: dict[str, Any] = {"filename": src.name, "container": container}
    if container == "raw":
        meta["size"] = size

    with open(dst, "wb") as out:
        writer = VaultWriter(out, header, key)
        writer.write_metadata(meta)
        if container == "raw":
            with open(src, "rb") as fh:
                while True:
                    block = fh.read(params.chunk_size)
                    if not block:
                        break
                    writer.write(block)
        else:
            from .tarutil import pack_directory

            pack_directory(src, writer)
        trailer = writer.finalize()
        out.flush()
        os.fsync(out.fileno())
    return trailer


def decrypt_path(
    src: Path,
    secret: bytes,
    use_keyfile: bool,
    output: Path | None,
    overwrite: bool,
) -> Path:
    """Decrypt ``src`` back to a file or directory. Returns the output path."""
    from .tarutil import unpack_stream
    from .util import sanitize_filename

    src = Path(src)
    if not src.is_file():
        raise VaultUsageError(f"no such file: {src}")

    with open(src, "rb") as fh:
        header = _read_header(fh)
        key = _resolve_key(secret, use_keyfile, header)
        reader = VaultReader(fh, key, header=header)
        meta = reader.metadata
        container = str(meta.get("container", "raw"))
        bare = sanitize_filename(meta.get("filename"))
        if container == "tar":
            base_dir = Path(output).expanduser() if output else src.parent / bare
            if base_dir.exists() and not overwrite:
                raise VaultUsageError(
                    f"output directory exists: {base_dir} (use --overwrite)"
                )
            base_dir.mkdir(parents=True, exist_ok=True)
            unpack_stream(reader, base_dir)
            reader.read_all()
            reader.close()
            return base_dir
        out_path = Path(output).expanduser() if output else src.parent / bare
        if out_path.exists() and not overwrite:
            raise VaultUsageError(f"output file exists: {out_path} (use --overwrite)")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "wb") as out:
            while True:
                block = reader.read(reader.header.chunk_size)
                if not block:
                    break
                out.write(block)
            out.flush()
            os.fsync(out.fileno())
        reader.close()
        return out_path


def walk_stream(fh: BinaryIO) -> tuple[PublicHeader, hashlib._Hash, int, dict[str, Any]]:
    """Parse header + frames + trailer without decrypting (no key needed)."""
    head = _read_exact(fh, 10)
    if head[:4] != util.MAGIC:
        raise VaultFormatError("not a DataVault file (bad magic)")
    (salt_len,) = struct.unpack("<H", head[8:10])
    if not 8 <= salt_len <= 64:
        raise VaultFormatError(f"invalid salt length {salt_len}")
    tail = _read_exact(fh, salt_len + TAIL_STRUCT.size)
    header = PublicHeader.from_bytes(head + tail)

    hasher = hashlib.sha256()
    meta_ct = _read_exact(fh, header.meta_len)
    hasher.update(meta_ct)
    chunks = 0
    while True:
        peek = fh.read(4)
        if len(peek) < 4:
            raise VaultFormatError("truncated vault file (missing trailer)")
        if peek[0] == 0x00:
            rest = _read_exact(fh, len(util.TRAILER_MAGIC) - 4)
            if peek + rest != util.TRAILER_MAGIC:
                raise VaultFormatError("bad trailer magic")
            (ln,) = _FRAME.unpack(_read_exact(fh, 4))
            blob = _read_exact(fh, ln)
            trailer = json.loads(blob.decode("utf-8"))
            return header, hasher, chunks, trailer
        (ln,) = _FRAME.unpack(peek)
        if ln < util.HEADER_TAG_LEN or ln > header.chunk_size + util.HEADER_TAG_LEN:
            raise VaultFormatError(f"invalid chunk length {ln}")
        hasher.update(_read_exact(fh, ln))
        chunks += 1


def verify_file(fh: BinaryIO) -> dict[str, Any]:
    """Walk the whole file and compare the recorded ciphertext digest. No key needed."""
    header, hasher, chunks, trailer = walk_stream(fh)
    if int(trailer.get("chunks", -1)) != chunks:
        raise VaultAuthError("chunk count mismatch: file truncated or tampered")
    if str(trailer.get("cipher_sha256", "")) != hasher.hexdigest():
        raise VaultAuthError("ciphertext digest mismatch: file tampered")
    return trailer


def inspect_file(fh: BinaryIO) -> tuple[PublicHeader, dict[str, Any]]:
    """Return the public header and trailer without any integrity enforcement."""
    header, _hasher, _chunks, trailer = walk_stream(fh)
    return header, trailer
