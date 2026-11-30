"""Tests for the streaming vault core: roundtrips, tampering, framing."""

from __future__ import annotations

import pytest

from datavault import util
from datavault.exceptions import VaultAuthError, VaultFormatError, VaultUsageError
from datavault.kdf import load_keyfile, new_keyfile_bytes
from datavault.vault import (
    VaultParams,
    VaultReader,
    VaultWriter,
    decrypt_path,
    encrypt_path,
    verify_file,
    walk_stream,
)

from .conftest import PASSWORD, make_file, split_vault


def _roundtrip(tmp_path, size: int, params: VaultParams):
    src = make_file(tmp_path / "secret data.bin", size)
    dst = tmp_path / "out.dvault"
    trailer = encrypt_path(src, dst, PASSWORD, False, params)
    out = decrypt_path(dst, PASSWORD, False, None, True)
    assert out.read_bytes() == src.read_bytes()
    assert out.name == src.name
    return trailer


def test_roundtrip_small(tmp_path, params):
    trailer = _roundtrip(tmp_path, 1024, params)
    assert trailer["chunks"] == 1


def test_roundtrip_empty(tmp_path, params):
    trailer = _roundtrip(tmp_path, 0, params)
    assert trailer["chunks"] == 0


def test_roundtrip_exact_chunk(tmp_path):
    trailer = _roundtrip(tmp_path, 64 * 1024, VaultParams(chunk_size=64 * 1024))
    assert trailer["chunks"] == 1


def test_roundtrip_chunk_plus_one(tmp_path):
    trailer = _roundtrip(tmp_path, 64 * 1024 + 1, VaultParams(chunk_size=64 * 1024))
    assert trailer["chunks"] == 2


def test_roundtrip_multi_chunk(tmp_path):
    trailer = _roundtrip(tmp_path, 300 * 1024, VaultParams(chunk_size=64 * 1024))
    assert trailer["chunks"] == 5


def test_roundtrip_unicode_name(tmp_path, params):
    src = make_file(tmp_path / "\u6570\u636e\u5e93-\u5907\u4efd.txt", 4096)
    trailer = encrypt_path(src, tmp_path / "v.dvault", PASSWORD, False, params)
    out = decrypt_path(tmp_path / "v.dvault", PASSWORD, False, None, True)
    assert out.name == src.name
    assert out.read_bytes() == src.read_bytes()
    assert trailer["chunks"] == 1


def test_wrong_password_fails(tmp_path, params):
    src = make_file(tmp_path / "f.bin", 4096)
    dst = tmp_path / "v.dvault"
    encrypt_path(src, dst, PASSWORD, False, params)
    with pytest.raises(VaultAuthError):
        decrypt_path(dst, b"wrong password", False, None, True)


def test_wrong_keyfile_fails(tmp_path, params):
    src = make_file(tmp_path / "f.bin", 4096)
    dst = tmp_path / "v.dvault"
    encrypt_path(src, dst, bytes(32), True, params)
    other = tmp_path / "other.key"
    other.write_bytes(new_keyfile_bytes())
    with pytest.raises(VaultAuthError):
        decrypt_path(dst, load_keyfile(other), True, None, True)


def test_keyfile_roundtrip(tmp_path, params):
    key_path = tmp_path / "k.key"
    key_path.write_bytes(new_keyfile_bytes())
    key = load_keyfile(key_path)
    src = make_file(tmp_path / "f.bin", 4096)
    dst = tmp_path / "v.dvault"
    encrypt_path(src, dst, key, True, params)
    out = decrypt_path(dst, key, True, None, True)
    assert out.read_bytes() == src.read_bytes()


def test_body_tamper_fails(tmp_path, params):
    src = make_file(tmp_path / "f.bin", 300 * 1024)
    dst = tmp_path / "v.dvault"
    encrypt_path(src, dst, PASSWORD, False, params)
    data = bytearray(dst.read_bytes())
    data[len(data) // 2] ^= 0xFF
    dst.write_bytes(bytes(data))
    with pytest.raises(VaultAuthError):
        decrypt_path(dst, PASSWORD, False, None, True)


def test_last_chunk_tamper_fails(tmp_path, params):
    src = make_file(tmp_path / "f.bin", 300 * 1024)
    dst = tmp_path / "v.dvault"
    encrypt_path(src, dst, PASSWORD, False, params)
    data = bytearray(dst.read_bytes())
    trailer_at = data.find(util.TRAILER_MAGIC)
    data[trailer_at - 1] ^= 0x01
    dst.write_bytes(bytes(data))
    with pytest.raises(VaultAuthError):
        decrypt_path(dst, PASSWORD, False, None, True)


def test_metadata_tamper_fails(tmp_path, params):
    src = make_file(tmp_path / "f.bin", 4096)
    dst = tmp_path / "v.dvault"
    encrypt_path(src, dst, PASSWORD, False, params)
    parts = split_vault(dst.read_bytes())
    meta = bytearray(parts["meta_ct"])
    meta[0] ^= 0x01
    dst.write_bytes(parts["header"] + bytes(meta) + b"".join(parts["frames"]) + parts["trailer"])
    with pytest.raises(VaultAuthError):
        decrypt_path(dst, PASSWORD, False, None, True)


def test_chunk_reorder_fails(tmp_path):
    src = make_file(tmp_path / "f.bin", 300 * 1024)
    dst = tmp_path / "v.dvault"
    params = VaultParams(chunk_size=64 * 1024)
    encrypt_path(src, dst, PASSWORD, False, params)
    parts = split_vault(dst.read_bytes())
    assert len(parts["frames"]) >= 2
    frames = parts["frames"]
    frames[0], frames[1] = frames[1], frames[0]
    dst.write_bytes(
        parts["header"] + parts["meta_ct"] + b"".join(frames) + parts["trailer"]
    )
    with pytest.raises(VaultAuthError):
        decrypt_path(dst, PASSWORD, False, None, True)


def test_trailer_hash_tamper_fails(tmp_path, params):
    src = make_file(tmp_path / "f.bin", 4096)
    dst = tmp_path / "v.dvault"
    encrypt_path(src, dst, PASSWORD, False, params)
    data = bytearray(dst.read_bytes())
    trailer_at = data.find(b"cipher_sha256")
    data[trailer_at + 20] ^= 0x01  # flip a hex character inside the digest
    dst.write_bytes(bytes(data))
    with pytest.raises(VaultAuthError):
        verify_file(dst.open("rb"))


def test_verify_ok(tmp_path, params):
    src = make_file(tmp_path / "f.bin", 300 * 1024)
    dst = tmp_path / "v.dvault"
    encrypt_path(src, dst, PASSWORD, False, params)
    trailer = verify_file(dst.open("rb"))
    assert trailer["chunks"] == 5
    assert len(trailer["cipher_sha256"]) == 64


def test_truncated_file_fails_verify(tmp_path, params):
    src = make_file(tmp_path / "f.bin", 4096)
    dst = tmp_path / "v.dvault"
    encrypt_path(src, dst, PASSWORD, False, params)
    data = dst.read_bytes()
    with pytest.raises(VaultFormatError):
        verify_file(
            __import__("io").BytesIO(data[: len(data) - 20])
        )


def test_bad_magic_fails(tmp_path, params):
    make_file(tmp_path / "f.bin", 16)
    dst = tmp_path / "v.dvault"
    encrypt_path(tmp_path / "f.bin", dst, PASSWORD, False, params)
    data = bytearray(dst.read_bytes())
    data[0:4] = b"NOPE"
    dst.write_bytes(bytes(data))
    with pytest.raises(VaultFormatError):
        decrypt_path(dst, PASSWORD, False, None, True)


def test_partial_reads_match_content(tmp_path, params):
    src = make_file(tmp_path / "f.bin", 100 * 1024, seed=99)
    dst = tmp_path / "v.dvault"
    encrypt_path(src, dst, PASSWORD, False, params)
    from datavault.kdf import derive_key

    header, _h, _c, _t = walk_stream(dst.open("rb"))
    key = derive_key(
        PASSWORD,
        header.salt,
        header.kdf_id,
        header.scrypt_n,
        header.scrypt_r,
        header.scrypt_p,
        header.pbkdf2_iters,
    )
    with open(dst, "rb") as fh:
        reader = VaultReader(fh, key)
        chunks = []
        while True:
            block = reader.read(1000)
            if not block:
                break
            chunks.append(block)
        reader.close()
    assert b"".join(chunks) == src.read_bytes()


def test_reader_close_verifies(tmp_path, params):
    src = make_file(tmp_path / "f.bin", 4096)
    dst = tmp_path / "v.dvault"
    encrypt_path(src, dst, PASSWORD, False, params)
    from datavault.kdf import derive_key

    header, _h, _c, _t = walk_stream(dst.open("rb"))
    key = derive_key(
        PASSWORD,
        header.salt,
        header.kdf_id,
        header.scrypt_n,
        header.scrypt_r,
        header.scrypt_p,
        header.pbkdf2_iters,
    )
    with open(dst, "rb") as fh:
        reader = VaultReader(fh, key)
        reader.close()
        assert reader.trailer is not None


def test_encrypt_rejects_missing_source(tmp_path, params):
    with pytest.raises(VaultUsageError):
        encrypt_path(tmp_path / "missing.bin", tmp_path / "v.dvault", PASSWORD, False, params)


def test_encrypt_rejects_bad_chunk_size(tmp_path):
    src = make_file(tmp_path / "f.bin", 16)
    bad = VaultParams(chunk_size=1024)
    with pytest.raises(VaultUsageError):
        encrypt_path(src, tmp_path / "v.dvault", PASSWORD, False, bad)


def test_writer_rejects_body_before_metadata(tmp_path, params):
    from datavault.header import PublicHeader

    header = PublicHeader(
        alg_id=params.alg_id,
        kdf_id=params.kdf_id,
        salt=util.random_bytes(16),
        scrypt_n=params.scrypt_n,
        scrypt_r=params.scrypt_r,
        scrypt_p=params.scrypt_p,
        pbkdf2_iters=params.pbkdf2_iters,
        nonce_prefix=util.random_bytes(4),
        file_uid=util.random_bytes(16),
        chunk_size=params.chunk_size,
        meta_len=0,
    )
    from datavault.kdf import derive_key

    key = derive_key(PASSWORD, header.salt, header.kdf_id, header.scrypt_n, header.scrypt_r, header.scrypt_p, header.pbkdf2_iters)
    writer = VaultWriter(__import__("io").BytesIO(), header, key)
    with pytest.raises(VaultFormatError):
        writer.write(b"data")


def test_directory_roundtrip(tmp_path, params):
    src_dir = tmp_path / "project"
    (src_dir / "nested" / "deep").mkdir(parents=True)
    make_file(src_dir / "readme.txt", 1000, seed=1)
    make_file(src_dir / "nested" / "data.bin", 70 * 1024, seed=2)
    make_file(src_dir / "nested" / "deep" / "\u6ce8\u91ca.md", 500, seed=3)
    dst = tmp_path / "project.dvault"
    encrypt_path(src_dir, dst, PASSWORD, False, params)
    out_dir = decrypt_path(dst, PASSWORD, False, None, True)
    assert out_dir.is_dir()
    assert (out_dir / "readme.txt").read_bytes() == (src_dir / "readme.txt").read_bytes()
    assert (
        out_dir / "nested" / "data.bin"
    ).read_bytes() == (src_dir / "nested" / "data.bin").read_bytes()
    assert (
        out_dir / "nested" / "deep" / "\u6ce8\u91ca.md"
    ).read_bytes() == (src_dir / "nested" / "deep" / "\u6ce8\u91ca.md").read_bytes()


def test_directory_decrypt_refuses_existing_target(tmp_path, params):
    src_dir = tmp_path / "project"
    src_dir.mkdir()
    make_file(src_dir / "a.txt", 10)
    dst = tmp_path / "project.dvault"
    encrypt_path(src_dir, dst, PASSWORD, False, params)
    (tmp_path / "project").mkdir(exist_ok=True)
    with pytest.raises(VaultUsageError):
        decrypt_path(dst, PASSWORD, False, None, False)
    out = decrypt_path(dst, PASSWORD, False, None, True)
    assert (out / "a.txt").read_bytes() == (src_dir / "a.txt").read_bytes()


def test_decrypt_refuses_existing_file_without_overwrite(tmp_path, params):
    src = make_file(tmp_path / "f.bin", 128)
    dst = tmp_path / "v.dvault"
    encrypt_path(src, dst, PASSWORD, False, params)
    target = tmp_path / "f.bin"  # same name as source -> exists
    with pytest.raises(VaultUsageError):
        decrypt_path(dst, PASSWORD, False, target, False)
    out = decrypt_path(dst, PASSWORD, False, target, True)
    assert out.read_bytes() == src.read_bytes()
