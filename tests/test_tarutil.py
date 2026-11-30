"""Tests for safe tar packing/unpacking."""

from __future__ import annotations

import io
import tarfile

import pytest

from datavault.exceptions import VaultFormatError
from datavault.tarutil import pack_directory, unpack_stream

from .conftest import make_file


def test_roundtrip_nested(tmp_path):
    src = tmp_path / "src"
    (src / "a" / "b").mkdir(parents=True)
    make_file(src / "top.txt", 100, seed=1)
    make_file(src / "a" / "mid.bin", 5000, seed=2)
    make_file(src / "a" / "b" / "leaf-\u6570\u636e.txt", 777, seed=3)
    buf = io.BytesIO()
    counts = pack_directory(src, buf)
    assert counts["files"] == 3
    assert counts["dirs"] == 2
    buf.seek(0)
    dest = tmp_path / "out"
    result = unpack_stream(buf, dest)
    assert result["files"] == 3
    assert (dest / "top.txt").read_bytes() == (src / "top.txt").read_bytes()
    assert (dest / "a" / "mid.bin").read_bytes() == (src / "a" / "mid.bin").read_bytes()
    assert (dest / "a" / "b" / "leaf-\u6570\u636e.txt").read_bytes() == (
        src / "a" / "b" / "leaf-\u6570\u636e.txt"
    ).read_bytes()


def test_empty_directory_roundtrip(tmp_path):
    src = tmp_path / "empty"
    src.mkdir()
    buf = io.BytesIO()
    counts = pack_directory(src, buf)
    assert counts["files"] == 0
    buf.seek(0)
    result = unpack_stream(buf, tmp_path / "out")
    assert result["files"] == 0
    assert (tmp_path / "out").is_dir()


def test_symlinks_skipped(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    make_file(src / "real.txt", 100, seed=5)
    link = src / "link.txt"
    try:
        link.symlink_to(src / "real.txt")
    except OSError:
        pytest.skip("symlinks unavailable")
    buf = io.BytesIO()
    counts = pack_directory(src, buf)
    assert counts["files"] == 1
    assert len(counts["skipped"]) == 1
    buf.seek(0)
    dest = tmp_path / "out"
    unpack_stream(buf, dest)
    assert (dest / "real.txt").is_file()
    assert not (dest / "link.txt").exists()


def _craft_tar(member_name: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        payload = b"evil"
        info = tarfile.TarInfo(name=member_name)
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def test_traversal_member_rejected(tmp_path):
    data = _craft_tar("../evil.txt")
    with pytest.raises(VaultFormatError):
        unpack_stream(io.BytesIO(data), tmp_path / "out")
    assert not (tmp_path / "evil.txt").exists()


def test_absolute_member_rejected(tmp_path):
    data = _craft_tar("/etc/passwd")
    with pytest.raises(VaultFormatError):
        unpack_stream(io.BytesIO(data), tmp_path / "out")


def test_dotdot_inside_path_rejected(tmp_path):
    data = _craft_tar("a/../../evil.txt")
    with pytest.raises(VaultFormatError):
        unpack_stream(io.BytesIO(data), tmp_path / "out")


def test_special_members_skipped(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name="link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)
    result = unpack_stream(io.BytesIO(buf.getvalue()), tmp_path / "out")
    assert result["skipped"] == ["link"]
    assert not (tmp_path / "out" / "link").exists()
