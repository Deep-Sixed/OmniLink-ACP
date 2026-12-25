"""The single-instance rule, enforced: one serving OmniLink process per database.

Reconciliation treats task fences left by another ledger instance as belonging to
a dead process (3a-2). That is only sound if no other process can be serving the
same database, so a serving process holds an exclusive, non-blocking operating
system lock on ``<database>.lock`` for its whole life. A second process that tries
to serve the same database is refused at start-up instead of running beside it.

The lock is advisory and per open file: it belongs to this process while the
returned object is open, and the operating system releases it if the process
dies, so a crash never leaves the database locked. The lock file itself is never
deleted (deleting it would let two processes lock two different files).
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

from .store import StoreError


class InstanceLock:
    """An exclusive lock on ``<database>.lock``; use as a context manager."""

    def __init__(self, database: str | os.PathLike):
        # The real path: two spellings of one database (a symlink, "..", a relative
        # path) must contend for the same lock file.
        self.path = Path(f"{os.path.realpath(os.fspath(database))}.lock")
        self._fd: int | None = None

    def acquire(self) -> "InstanceLock":
        if self._fd is not None:
            raise StoreError("this lock is already held")
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.path, flags, 0o600)
        except OSError as exc:
            raise StoreError(f"cannot open the instance lock {self.path}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise StoreError("the instance lock is not a regular file")
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                raise StoreError("the instance lock is not owned by the current user")
            if st.st_mode & 0o077:
                raise StoreError("the instance lock is accessible to other users; set mode 0600")
        except BaseException:
            os.close(fd)
            raise
        try:
            if os.name == "nt":  # pragma: no cover - exercised on Windows only
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            raise StoreError("another OmniLink instance is serving this database") from exc
        self._fd = fd
        return self

    def release(self) -> None:
        if self._fd is not None:
            os.close(self._fd)       # closing the descriptor releases the lock
            self._fd = None

    @property
    def held(self) -> bool:
        return self._fd is not None

    def __enter__(self) -> "InstanceLock":
        return self.acquire()

    def __exit__(self, *exc) -> None:
        self.release()
