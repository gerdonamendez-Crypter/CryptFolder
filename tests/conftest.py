"""Shared fixtures and helpers for the DataVault test suite."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from datavault.vault import VaultParams

PASSWORD = b"correct horse battery staple"


@pytest.fixture()
def params() -> VaultParams:
    # Fast KDF for tests but still above the enforced minimums.
    return VaultParams(chunk_size=64 * 1024)


def make_file(path: Path, size: int, seed: int = 1234) -> Path:
    """Write a deterministic pseudo-random file of ``size`` bytes."""
    rng = bytearray()
    state = seed & 0xFFFFFFFF
    while len(rng) < size:
        state = (state * 1103515245 + 12345) & 0xFFFFFFFF
        rng.extend(state.to_bytes(4, "little"))
    path.write_bytes(bytes(rng[:size]))
    return path


def split_vault(data: bytes) -> dict:
    """Split raw vault bytes into header / meta ciphertext / frames / trailer."""
    (salt_len,) = struct.unpack("<H", data[8:10])
    header_size = 10 + salt_len + 44
    (meta_len,) = struct.unpack("<Q", data[header_size - 8 : header_size])
    meta_ct = data[header_size : header_size + meta_len]
    pos = header_size + meta_len
    frames = []
    while data[pos] != 0x00:
        (ln,) = struct.unpack("<I", data[pos : pos + 4])
        frames.append(data[pos : pos + 4 + ln])
        pos += 4 + ln
    trailer = data[pos:]
    return {
        "header": data[:header_size],
        "meta_ct": meta_ct,
        "frames": frames,
        "trailer": trailer,
        "header_size": header_size,
        "meta_len": meta_len,
    }


def vault_params_chunk(chunk: int) -> VaultParams:
    return VaultParams(chunk_size=chunk)
