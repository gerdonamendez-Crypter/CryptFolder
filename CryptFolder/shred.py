"""Best-effort secure file deletion (multi-pass overwrite + unlink).

Honest limits (documented in SECURITY.md): on SSDs with wear levelling,
CoW filesystems (btrfs/ZFS) or journaled filesystems (ext4 with journal
recovery), overwritten blocks may survive elsewhere on the device. For
maximum assurance use full-disk encryption as well; shredding is a
defence-in-depth measure, not a guarantee.
"""

from __future__ import annotations

import os
from pathlib import Path

from .exceptions import VaultUsageError

_BLOCK = 1024 * 1024


def shred_file(path: Path, passes: int = 3) -> int:
    """Overwrite ``path`` with random bytes, then zeros, then unlink it.

    Returns the original file size in bytes.
    """
    path = Path(path)
    if path.is_symlink():
        raise VaultUsageError(f"refusing to shred a symlink: {path}")
    if path.is_dir():
        raise VaultUsageError(f"refusing to shred a directory: {path}")
    if not path.is_file():
        raise VaultUsageError(f"no such file: {path}")
    size = path.stat().st_size
    with open(path, "r+b") as fh:
        for _ in range(max(1, passes)):
            fh.seek(0)
            remaining = size
            while remaining > 0:
                block = os.urandom(min(_BLOCK, remaining))
                fh.write(block)
                remaining -= len(block)
            fh.flush()
            os.fsync(fh.fileno())
        fh.seek(0)
        remaining = size
        while remaining > 0:
            length = min(_BLOCK, remaining)
            fh.write(b"\x00" * length)
            remaining -= length
        fh.flush()
        os.fsync(fh.fileno())
    path.unlink()
    return size
