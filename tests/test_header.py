"""Tests for public header serialization, parsing and validation."""

from __future__ import annotations

import pytest

from datavault import util
from datavault.exceptions import VaultCryptoError, VaultFormatError
from datavault.header import PublicHeader


def make_header(**overrides) -> PublicHeader:
    defaults = dict(
        alg_id=util.ALG_AES256GCM,
        kdf_id=util.KDF_SCRYPT,
        salt=util.random_bytes(16),
        scrypt_n=1 << 14,
        scrypt_r=8,
        scrypt_p=1,
        pbkdf2_iters=0,
        nonce_prefix=util.random_bytes(4),
        file_uid=util.random_bytes(16),
        chunk_size=util.DEFAULT_CHUNK_SIZE,
        meta_len=100,
    )
    defaults.update(overrides)
    return PublicHeader(**defaults)


def test_roundtrip():
    header = make_header()
    parsed = PublicHeader.from_bytes(header.to_bytes())
    assert parsed.to_bytes() == header.to_bytes()
    assert parsed.digest == header.digest


def test_header_size():
    header = make_header()
    assert header.size == 10 + 16 + 44 == len(header.to_bytes())


def test_bad_magic():
    data = make_header().to_bytes()
    with pytest.raises(VaultFormatError):
        PublicHeader.from_bytes(b"XXXX" + data[4:])


def test_truncated_header():
    data = make_header().to_bytes()
    with pytest.raises(VaultFormatError):
        PublicHeader.from_bytes(data[:20])


def test_unsupported_version():
    data = bytearray(make_header().to_bytes())
    data[4] = 9
    with pytest.raises(VaultFormatError):
        PublicHeader.from_bytes(bytes(data))


def test_unknown_cipher_id():
    data = bytearray(make_header().to_bytes())
    data[6] = 42
    with pytest.raises(VaultFormatError):
        PublicHeader.from_bytes(bytes(data))


def test_unknown_kdf_id():
    data = bytearray(make_header().to_bytes())
    data[7] = 42
    with pytest.raises(VaultFormatError):
        PublicHeader.from_bytes(bytes(data))


def test_invalid_salt_length_field():
    data = bytearray(make_header().to_bytes())
    data[8:10] = (9999).to_bytes(2, "little")
    with pytest.raises(VaultFormatError):
        PublicHeader.from_bytes(bytes(data))


def test_salt_too_short_rejected():
    with pytest.raises(VaultFormatError):
        PublicHeader.from_bytes(make_header(salt=util.random_bytes(4)).to_bytes())


def test_chunk_size_out_of_range():
    with pytest.raises(VaultFormatError):
        PublicHeader.from_bytes(make_header(chunk_size=1024).to_bytes())


def test_weak_kdf_params_rejected_on_parse():
    with pytest.raises(VaultCryptoError):
        PublicHeader.from_bytes(make_header(scrypt_n=1024).to_bytes())


def test_meta_len_below_tag_rejected():
    with pytest.raises(VaultFormatError):
        PublicHeader.from_bytes(make_header(meta_len=8).to_bytes())


def test_digest_changes_with_meta_len():
    a = make_header(meta_len=100).digest
    b = make_header(meta_len=101).digest
    assert a != b


def test_describe_fields():
    d = make_header().describe()
    assert d["cipher"] == "AES-256-GCM"
    assert d["kdf"] == "scrypt"
    assert d["version"] == "1.0"
