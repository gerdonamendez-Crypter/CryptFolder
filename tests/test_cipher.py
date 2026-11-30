"""Tests for cipher selection, nonce and AAD construction."""

from __future__ import annotations

import pytest

from datavault import util
from datavault.cipher import (
    build_aead,
    chunk_aad,
    chunk_nonce,
    new_file_uid,
    new_nonce_prefix,
)
from datavault.exceptions import VaultCryptoError, VaultFormatError


def test_build_aead_aes():
    aead = build_aead(util.ALG_AES256GCM, bytes(32))
    ct = aead.encrypt(chunk_nonce(new_nonce_prefix(), 1), b"data", None)
    assert len(ct) == 4 + 16


def test_build_aead_chacha():
    aead = build_aead(util.ALG_CHACHA20POLY1305, bytes(32))
    ct = aead.encrypt(chunk_nonce(new_nonce_prefix(), 1), b"data", None)
    assert len(ct) == 4 + 16


def test_build_aead_unknown_alg():
    with pytest.raises(VaultFormatError):
        build_aead(42, bytes(32))


def test_chunk_nonce_layout():
    prefix = new_nonce_prefix()
    assert len(prefix) == 4
    nonce = chunk_nonce(prefix, 1)
    assert len(nonce) == 12
    assert nonce[:4] == prefix
    assert nonce[4:] == (1).to_bytes(8, "big")


def test_chunk_nonce_rejects_bad_prefix():
    with pytest.raises(VaultCryptoError):
        chunk_nonce(b"short", 1)


def test_chunk_nonce_rejects_negative():
    with pytest.raises(VaultCryptoError):
        chunk_nonce(new_nonce_prefix(), -1)


def test_nonces_unique_per_counter():
    prefix = new_nonce_prefix()
    nonces = {chunk_nonce(prefix, i) for i in range(1000)}
    assert len(nonces) == 1000


def test_chunk_aad_binds_context_and_counter():
    uid = new_file_uid()
    digest = bytes(range(32))
    a = chunk_aad(uid, digest, 1, 0)
    b = chunk_aad(uid, digest, 2, 0)
    c = chunk_aad(uid, digest, 1, 1)
    assert len(a) == 16 + 1 + 8 + 32
    assert len({a, b, c}) == 3


def test_chunk_aad_rejects_bad_uid():
    with pytest.raises(VaultCryptoError):
        chunk_aad(b"short", bytes(32), 1, 0)


def test_chunk_aad_rejects_bad_context():
    with pytest.raises(VaultCryptoError):
        chunk_aad(new_file_uid(), bytes(32), 9, 0)
