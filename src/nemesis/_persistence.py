"""File coordination shared by local stores. All writers must use the same path."""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl


@contextmanager
def writer_lock(path: Path) -> Iterator[None]:
    """Hold a kernel lock across the read/check/write sequence, even across replacement.

    Never unlink the sidecar. Waiting writers must all open the same inode. Closing
    this independently opened descriptor releases the lock, including on exceptions.
    """
    with path.with_name(path.name + ".lock").open("a+b") as handle:
        if sys.platform == "win32":
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        yield


@contextmanager
def reader_lock(path: Path) -> Iterator[None]:
    """Read a snapshot without requiring write access or creating sidecars.

    A legacy copy may lack the lock. Every writer creates it before mutating
    the journal and never removes it, so reject a race with its first writer.
    """
    sidecar = path.with_name(path.name + ".lock")
    try:
        handle = sidecar.open("rb")
    except FileNotFoundError:
        yield
        if sidecar.exists():
            raise OSError(f"{path} acquired a writer during replay; reopen the journal") from None
        return
    with handle:
        if sys.platform == "win32":
            msvcrt.locking(handle.fileno(), msvcrt.LK_RLCK, 1)
        else:
            fcntl.flock(handle.fileno(), fcntl.LOCK_SH)
        yield


def sync_parent(path: Path) -> None:
    """Persist a directory entry on platforms that support directory fsync."""
    if sys.platform != "win32":
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
