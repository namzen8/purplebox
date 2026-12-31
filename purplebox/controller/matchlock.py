"""The single-match lock, shared by the CLI-exec'd and API-spawned match processes (M6.6).

One match runs at a time inside the controller. run.py holds an exclusive flock on a file in /tmp
that records the running match's id and pid; the API reads it to refuse a second start, to stop a
match by pid, and to finalise a match whose process died without writing a terminal status.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

LOCK_PATH = Path("/tmp/purplebox-match.lock")

# One exclusive advisory lock, portable across the Linux container (where matches run) and the
# Windows/macOS dev hosts (where only the unit tests touch it). _try_lock raises OSError when another
# open handle holds the lock; unlock releases it.
if sys.platform == "win32":
    import msvcrt

    # msvcrt locks a byte range from the current file position and is mandatory, so lock a byte far
    # past the JSON payload (which lives at offset 0) to keep holder()'s read from hitting a locked
    # region, and always restore the offset to 0 for the subsequent read/write.
    _LOCK_OFFSET = 1 << 30

    def _try_lock(fd: int) -> None:
        os.lseek(fd, _LOCK_OFFSET, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        finally:
            os.lseek(fd, 0, os.SEEK_SET)

    def unlock(fd: int) -> None:
        os.lseek(fd, _LOCK_OFFSET, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        finally:
            os.lseek(fd, 0, os.SEEK_SET)

else:
    import fcntl

    def _try_lock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def unlock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


def acquire(match_id: str | None, *, tries: int = 10, delay: float = 0.3) -> int:
    """Take the exclusive lock, retrying briefly so a just-released lock does not fail a new run.
    Returns the held fd (keep it open for the match's life); raises RuntimeError if it stays held."""
    fd = os.open(LOCK_PATH, os.O_WRONLY | os.O_CREAT, 0o644)
    for attempt in range(tries):
        try:
            _try_lock(fd)
        except OSError:
            if attempt == tries - 1:
                os.close(fd)
                raise RuntimeError("a match is already running") from None
            time.sleep(delay)
            continue
        os.ftruncate(fd, 0)
        os.write(fd, json.dumps({"match_id": match_id, "pid": os.getpid()}).encode())
        return fd
    os.close(fd)
    raise RuntimeError("a match is already running")


def holder() -> dict[str, Any] | None:
    """The running match {match_id, pid}, or None if no live process holds the lock. Liveness is read
    from the flock itself (the OS frees it when the holder exits), not from the recorded pid, so a
    stale lock file or a reused pid never looks like a running match."""
    try:
        fd = os.open(LOCK_PATH, os.O_RDONLY)
    except OSError:
        return None
    try:
        try:
            _try_lock(fd)
        except OSError:
            pass  # someone holds it: a match is running
        else:
            unlock(fd)  # it was free, so no match is running
            return None
        try:
            data = json.loads(LOCK_PATH.read_text())
        except (OSError, ValueError):
            return {"match_id": None, "pid": None}
        return data if isinstance(data, dict) else {"match_id": None, "pid": None}
    finally:
        os.close(fd)
