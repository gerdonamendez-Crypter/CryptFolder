"""End-to-end CLI tests exercising every subcommand and exit code."""

from __future__ import annotations

import pytest

from datavault.cli import main

from .conftest import make_file


def test_version_command(capsys):
    assert main(["version"]) == 0
    assert "DataVault" in capsys.readouterr().out


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0


def test_unknown_command_exits_2():
    with pytest.raises(SystemExit) as excinfo:
        main(["nope"])
    assert excinfo.value.code == 2


def test_encrypt_decrypt_roundtrip(tmp_path, capsys):
    src = make_file(tmp_path / "notes.txt", 4096)
    assert main(["encrypt", str(src), "--password", "pw12345"]) == 0
    dst = tmp_path / "notes.txt.dvault"
    assert dst.exists()
    src.unlink()
    assert main(["decrypt", str(dst), "--password", "pw12345", "--overwrite"]) == 0
    assert src.read_bytes() == make_file(tmp_path / "expect.txt", 4096).read_bytes()


def test_wrong_password_exit_code(tmp_path, capsys):
    src = make_file(tmp_path / "f.bin", 1024)
    main(["encrypt", str(src), "--password", "right"])
    dst = tmp_path / "f.bin.dvault"
    assert main(["decrypt", str(dst), "--password", "wrong"]) == 1
    assert "error:" in capsys.readouterr().err


def test_verify_ok_and_tampered(tmp_path, capsys):
    src = make_file(tmp_path / "f.bin", 300 * 1024)
    dst = tmp_path / "f.bin.dvault"
    assert main(["encrypt", str(src), "--password", "pw", "--chunk-size", "64kib"]) == 0
    assert main(["verify", str(dst)]) == 0
    assert "OK" in capsys.readouterr().out
    data = bytearray(dst.read_bytes())
    data[len(data) // 2] ^= 0xFF
    dst.write_bytes(bytes(data))
    assert main(["verify", str(dst)]) == 1


def test_info_fields(tmp_path, capsys):
    src = make_file(tmp_path / "f.bin", 1024)
    main(["encrypt", str(src), "--password", "pw"])
    assert main(["info", str(tmp_path / "f.bin.dvault")]) == 0
    out = capsys.readouterr().out
    assert "AES-256-GCM" in out
    assert "scrypt" in out
    assert "chunks:" in out


def test_info_chacha(tmp_path, capsys):
    src = make_file(tmp_path / "f.bin", 1024)
    main(["encrypt", str(src), "--password", "pw", "--cipher", "chacha20poly1305"])
    assert main(["info", str(tmp_path / "f.bin.dvault")]) == 0
    assert "ChaCha20-Poly1305" in capsys.readouterr().out


def test_keygen_and_keyfile_roundtrip(tmp_path):
    key = tmp_path / "k.key"
    assert main(["keygen", "-o", str(key)]) == 0
    assert key.exists()
    src = make_file(tmp_path / "f.bin", 2048)
    assert main(["encrypt", str(src), "--keyfile", str(key)]) == 0
    src.unlink()
    assert main(["decrypt", str(tmp_path / "f.bin.dvault"), "--keyfile", str(key), "--overwrite"]) == 0
    assert src.stat().st_size == 2048


def test_keygen_refuses_overwrite(tmp_path):
    key = tmp_path / "k.key"
    main(["keygen", "-o", str(key)])
    assert main(["keygen", "-o", str(key)]) == 2
    assert main(["keygen", "-o", str(key), "--overwrite"]) == 0


def test_password_and_keyfile_mutually_exclusive(tmp_path):
    src = make_file(tmp_path / "f.bin", 64)
    key = tmp_path / "k.key"
    main(["keygen", "-o", str(key)])
    assert main(["encrypt", str(src), "--password", "pw", "--keyfile", str(key)]) == 2


def test_empty_password_rejected(tmp_path):
    src = make_file(tmp_path / "f.bin", 64)
    assert main(["encrypt", str(src), "--password", ""]) == 2


def test_overwrite_refusal(tmp_path):
    src = make_file(tmp_path / "f.bin", 64)
    main(["encrypt", str(src), "--password", "pw"])
    assert main(["encrypt", str(src), "--password", "pw"]) == 2
    assert main(["encrypt", str(src), "--password", "pw", "--overwrite"]) == 0


def test_erase_source(tmp_path):
    src = make_file(tmp_path / "f.bin", 4096)
    assert main(["encrypt", str(src), "--password", "pw", "--erase-source"]) == 0
    assert not src.exists()
    assert (tmp_path / "f.bin.dvault").exists()


def test_directory_cli_roundtrip(tmp_path):
    src = tmp_path / "docs"
    (src / "sub").mkdir(parents=True)
    make_file(src / "a.txt", 1000, seed=1)
    make_file(src / "sub" / "b.txt", 2000, seed=2)
    assert main(["encrypt", str(src), "--password", "pw"]) == 0
    dst = tmp_path / "docs.dvault"
    assert dst.is_file()
    assert main(["decrypt", str(dst), "-o", str(tmp_path / "restored"), "--password", "pw"]) == 0
    assert (tmp_path / "restored" / "a.txt").read_bytes() == (src / "a.txt").read_bytes()
    assert (tmp_path / "restored" / "sub" / "b.txt").read_bytes() == (
        src / "sub" / "b.txt"
    ).read_bytes()


def test_bad_chunk_size_rejected(tmp_path):
    src = make_file(tmp_path / "f.bin", 64)
    assert main(["encrypt", str(src), "--password", "pw", "--chunk-size", "banana"]) == 2


def test_shred_command(tmp_path):
    target = make_file(tmp_path / "gone.bin", 512)
    assert main(["shred", str(target), "--yes"]) == 0
    assert not target.exists()


def test_shred_requires_confirmation(tmp_path, monkeypatch):
    target = make_file(tmp_path / "keep.bin", 64)
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO("no\n"))
    assert main(["shred", str(target)]) == 2
    assert target.exists()


def test_missing_input_rejected(tmp_path):
    assert main(["encrypt", str(tmp_path / "nope.bin"), "--password", "pw"]) == 2
    assert main(["decrypt", str(tmp_path / "nope.dvault"), "--password", "pw"]) == 2
