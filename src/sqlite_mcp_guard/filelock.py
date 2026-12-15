"""Minimal exclusive inter-process file lock (no third-party dependency).

Two MCP clients can easily run two servers against one audit log. Without a
lock both would extend the hash chain from the same entry and fork it, which
``verify`` could not tell apart from tampering.
"""

from __future__ import annotations

import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import IO

if sys.platform == "win32":
    import msvcrt

    def _try_lock(fh: IO[bytes]) -> None:
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)

    def _unlock(fh: IO[bytes]) -> None:
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _try_lock(fh: IO[bytes]) -> None:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _unlock(fh: IO[bytes]) -> None:
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


@contextmanager
def exclusive_lock(path: Path, timeout_s: float = 5.0) -> Iterator[None]:
    """Hold an exclusive lock on ``path``; raises ``TimeoutError`` if it stays busy."""
    deadline = time.monotonic() + timeout_s
    with path.open("a+b") as fh:
        while True:
            try:
                _try_lock(fh)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise TimeoutError("audit log is locked by another process") from None
                time.sleep(0.005)
        try:
            yield
        finally:
            _unlock(fh)
