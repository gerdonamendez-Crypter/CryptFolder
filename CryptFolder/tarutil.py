"""Safe directory packing/unpacking via tar.gz streams.

Archives are streamed straight into the encryptor (no temp files). Extraction
validates every member path and refuses anything that could escape the
destination directory; symlinks, hardlinks and special files are skipped.
"""

from __future__ import annotations

import os
import shutil
import tarfile
from pathlib import Path, PurePosixPath
from typing import Any

from .exceptions import VaultFormatError


class _NoCloseWriter:
    """Shield the VaultWriter from tarfile closing its target stream."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def write(self, data: bytes) -> int:
        return self._inner.write(data)

    def flush(self) -> None:
        flush = getattr(self._inner, "flush", None)
        if flush:
            flush()

    def close(self) -> None:  # tarfile calls this; we must survive it
        pass


class _NoCloseReader:
    """Shield the VaultReader from tarfile closing its source stream."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def read(self, n: int = 1) -> bytes:
        return self._inner.read(n)

    def close(self) -> None:
        pass


def pack_directory(directory: Path, fileobj: Any) -> dict[str, Any]:
    """Write a gzipped tar of ``directory`` into ``fileobj``. Returns counters."""
    directory = Path(directory)
    files = dirs = 0
    skipped: list[str] = []
    with tarfile.open(
        fileobj=_NoCloseWriter(fileobj), mode="w|gz", format=tarfile.PAX_FORMAT, encoding="utf-8"
    ) as tf:
        for root, dirnames, filenames in os.walk(directory):
            dirnames.sort()
            filenames.sort()
            root_path = Path(root)
            for name in dirnames:
                path = root_path / name
                if path.is_symlink() or not path.is_dir():
                    skipped.append(str(path))
                    continue
                tf.add(path, arcname=path.relative_to(directory).as_posix(), recursive=False)
                dirs += 1
            for name in filenames:
                path = root_path / name
                if path.is_symlink() or not path.is_file():
                    skipped.append(str(path))
                    continue
                tf.add(path, arcname=path.relative_to(directory).as_posix(), recursive=False)
                files += 1
    return {"files": files, "dirs": dirs, "skipped": skipped}


def _safe_target(dest: Path, member: tarfile.TarInfo) -> Path:
    name = str(member.name or "")
    if not name or name.startswith(("/", "\\")) or ":" in name.split("/")[0]:
        raise VaultFormatError(f"unsafe path in archive: {name!r}")
    parts = [p for p in PurePosixPath(name).parts if p not in (".",)]
    if not parts or ".." in parts:
        raise VaultFormatError(f"unsafe path in archive: {name!r}")
    target = dest.joinpath(*parts).resolve()
    dest_resolved = dest.resolve()
    if target != dest_resolved and dest_resolved not in target.parents:
        raise VaultFormatError(f"unsafe path in archive: {name!r}")
    return target


def unpack_stream(fileobj: Any, dest_dir: Path) -> dict[str, Any]:
    """Extract a gzipped tar stream safely into ``dest_dir``. Returns counters."""
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    files = dirs = 0
    skipped: list[str] = []
    with tarfile.open(
        fileobj=_NoCloseReader(fileobj), mode="r|gz", encoding="utf-8"
    ) as tf:
        for member in tf:
            target = _safe_target(dest, member)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                dirs += 1
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                source = tf.extractfile(member)
                if source is None:
                    skipped.append(member.name)
                    continue
                with open(target, "wb") as out:
                    shutil.copyfileobj(source, out, 1024 * 1024)
                files += 1
            else:
                # Symlinks, hardlinks, devices, fifos are never recreated.
                skipped.append(member.name)
    return {"files": files, "dirs": dirs, "skipped": skipped}
