"""Tests for key derivation and keyfile handling."""

from __future__ import annotations

import base64

import pytest

from datavault import util
from datavault.exceptions import VaultCryptoError, VaultUsageError
from datavault.kdf import derive_key, generate_salt, load_keyfile, new_keyfile_bytes, validate_kdf_params


def test_scrypt_deterministic():
    salt = generate_salt()
    a = derive_key(b"pw", salt, util.KDF_SCRYPT, 1 << 14, 8, 1, 0)
    b = derive_key(b"pw", salt, util.KDF_SCRYPT, 1 << 14, 8, 1, 0)
    assert a == b
    assert len(a) == 32


def test_scrypt_salt_changes_key():
    a = derive_key(b"pw", generate_salt(), util.KDF_SCRYPT, 1 << 14, 8, 1, 0)
    b = derive_key(b"pw", generate_salt(), util.KDF_SCRYPT, 1 << 14, 8, 1, 0)
    assert a != b


def test_password_changes_key():
    salt = generate_salt()
    a = derive_key(b"pw1", salt, util.KDF_SCRYPT, 1 << 14, 8, 1, 0)
    b = derive_key(b"pw2", salt, util.KDF_SCRYPT, 1 << 14, 8, 1, 0)
    assert a != b


def test_pbkdf2_derive():
    key = derive_key(b"pw", generate_salt(), util.KDF_PBKDF2, 0, 0, 0, 200_000)
    assert len(key) == 32


def test_weak_scrypt_n_rejected():
    with pytest.raises(VaultCryptoError):
        derive_key(b"pw", generate_salt(), util.KDF_SCRYPT, 1 << 10, 8, 1, 0)


def test_weak_pbkdf2_rejected():
    with pytest.raises(VaultCryptoError):
        derive_key(b"pw", generate_salt(), util.KDF_PBKDF2, 0, 0, 0, 1_000)


def test_validate_kdf_unknown_id():
    with pytest.raises(VaultCryptoError):
        validate_kdf_params(99, 0, 0, 0, 0)


def test_validate_non_strict_raises_usage_error():
    with pytest.raises(VaultUsageError):
        validate_kdf_params(util.KDF_SCRYPT, 1 << 10, 8, 1, 0, strict=False)


def test_load_keyfile_raw(tmp_path):
    raw = bytes(range(32))
    path = tmp_path / "key.bin"
    path.write_bytes(raw)
    assert load_keyfile(path) == raw


def test_load_keyfile_base64(tmp_path):
    raw = bytes(range(32))
    path = tmp_path / "key.b64"
    path.write_bytes(base64.b64encode(raw) + b"\n")
    assert load_keyfile(path) == raw


def test_load_keyfile_rejects_garbage(tmp_path):
    path = tmp_path / "key.txt"
    path.write_bytes(b"not a key at all")
    with pytest.raises(VaultUsageError):
        load_keyfile(path)


def test_load_keyfile_rejects_wrong_length(tmp_path):
    path = tmp_path / "key.b64"
    path.write_bytes(base64.b64encode(b"tooshort"))
    with pytest.raises(VaultUsageError):
        load_keyfile(path)


def test_new_keyfile_bytes_roundtrip(tmp_path):
    path = tmp_path / "k"
    path.write_bytes(new_keyfile_bytes())
    assert len(load_keyfile(path)) == 32
