"""Tests for the shred utility."""

from __future__ import annotations

import pytest

from datavault.exceptions import VaultUsageError
from datavault.shred import shred_file

from .conftest import make_file


def test_shred_removes_file(tmp_path):
    path = make_file(tmp_path / "f.bin", 4096, seed=7)
    size = shred_file(path)
    assert size == 4096
    assert not path.exists()


def test_shred_empty_file(tmp_path):
    path = tmp_path / "empty.bin"
    path.write_bytes(b"")
    assert shred_file(path) == 0
    assert not path.exists()


def test_shred_refuses_directory(tmp_path):
    directory = tmp_path / "d"
    directory.mkdir()
    with pytest.raises(VaultUsageError):
        shred_file(directory)


def test_shred_refuses_missing(tmp_path):
    with pytest.raises(VaultUsageError):
        shred_file(tmp_path / "missing.bin")


def test_shred_refuses_symlink(tmp_path):
    target = make_file(tmp_path / "t.bin", 10)
    link = tmp_path / "l.bin"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(VaultUsageError):
        shred_file(link)
    assert target.exists()
