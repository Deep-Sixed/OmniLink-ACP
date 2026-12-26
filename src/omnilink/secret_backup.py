"""The secret files beside the database, in backups and restores.

Two kinds of secret live outside the database, one ``0600`` file per entry in a
``0700`` directory beside it, found by the entry's ID:

- ``<database>.delegations/<id>.json``: a ContextBridge delegation's OAuth tokens (4e);
- ``<database>.credentials/<id>``: a principal's own upstream credential, when it is kept in
  a file. A vault credential has only a reference, in the database, and no file.

``omnilink-admin backup`` takes the database snapshot first and then copies, beside
the backup file, the secret of every entry that is **active in that snapshot**:
``<backup>.delegations/`` and ``<backup>.credentials/``, with the same modes. Revoked
entries have no secret and none is copied, so a restore never brings one back. Each
copy is re-read and compared with what was read; any failure removes the whole
backup. A secret that is gone by the time it is copied (revoked meanwhile) is
counted as missing, not copied, and the restored entry is refused until set again.

Two things in ``<database>.credentials/`` are never copied: the vault approval key (see
``vault_approvals``) and the principals' vault logins (``vault_identities``). Backup and
restore say how many logins there are, because they must be set again wherever that
directory is not kept.

``omnilink-admin restore`` copies them into the restored database's own directories,
for the entries active in it. Those directories must not exist yet when the backup
carries secrets: move them aside with the database. A backup without secrets (an
older one, or with none active) leaves whatever directory is there in use.

The copies are plain files protected by their modes and ownership, like the live
ones: keep a backup where only the service user can read it, and never in Git, logs
or an unencrypted archive. Pre-migration and registry-mode backups are same-host
rollback copies of the database only; migrations never touch the secret files.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import sqlite3
import stat
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path

from .core.store import StoreError


@dataclass(frozen=True)
class Kind:
    table: str
    suffix: str
    extension: str
    label: str
    held: str = ""                      # further condition for an entry that has a file

    def name(self, entry_id: str) -> str:
        return entry_id + self.extension


KINDS = (Kind("principal_credentials", ".credentials", "", "credentials", "secret_file IS NOT NULL"),
         Kind("delegations", ".delegations", ".json", "delegations"))
MAX_FILE = 1 << 20


@dataclass
class Report:
    copied: dict[str, int] = field(default_factory=dict)
    missing: dict[str, int] = field(default_factory=dict)
    absent: list[str] = field(default_factory=list)      # restore: kinds the backup carries no secrets for
    vault_logins: int = 0                                # never copied

    def summary(self) -> str:
        parts = [f"{n} {k}" for k, n in self.copied.items() if n]
        text = "secrets: " + (", ".join(parts) if parts else "none")
        missing = [f"{n} {k}" for k, n in self.missing.items() if n]
        if missing:
            text += f"; missing, refused until set or linked again: {', '.join(missing)}"
        if self.absent:
            text += f"; none in the backup for: {', '.join(self.absent)} (any existing directory stays in use)"
        if self.vault_logins:
            text += (f"; {self.vault_logins} vault logins are not in backups: set them again if the "
                     "credentials directory is not kept")
        return text


def directory(database: str | os.PathLike, kind: Kind) -> Path:
    return Path(os.path.abspath(os.fspath(database)) + kind.suffix)


def _active_ids(conn: sqlite3.Connection, kind: Kind) -> list[str]:
    if conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (kind.table,)).fetchone() is None:
        return []
    # A backup of an older schema is read as it is; there every credential is a file.
    columns = {r[1] for r in conn.execute(f"PRAGMA table_info({kind.table})")}
    held = f" AND {kind.held}" if kind.held and "secret_ref" in columns else ""
    ids = [r[0] for r in conn.execute(f"SELECT id FROM {kind.table} WHERE state = 'active'{held} ORDER BY id")]
    for entry_id in ids:
        if not isinstance(entry_id, str) or len(entry_id) != 32 or any(c not in "0123456789abcdef" for c in entry_id):
            raise StoreError(f"{kind.table} holds an invalid ID")
    return ids


def _vault_logins(conn: sqlite3.Connection) -> int:
    if conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vault_identities'").fetchone() is None:
        return 0
    return conn.execute("SELECT count(*) FROM vault_identities").fetchone()[0]


def _read_only(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)


def _read(path: Path) -> bytes | None:
    """A secret file's bytes, or None if it is not there. Anything other than a
    regular ``0600`` file of this user is refused."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise StoreError(f"cannot read the secret file {path.name}") from exc
    with os.fdopen(fd, "rb") as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 \
                or (hasattr(os, "getuid") and st.st_uid != os.getuid()):
            raise StoreError(f"the secret file {path.name} must be a regular 0600 file of this user")
        data = handle.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise StoreError(f"the secret file {path.name} is too large")
    return data


def _make_directory(path: Path) -> None:
    """A new ``0700`` directory; never an existing one."""
    try:
        os.mkdir(path, 0o700)
    except FileExistsError as exc:
        raise StoreError(f"{path} already exists; move it aside with the database") from exc
    os.chmod(path, 0o700)                        # whatever the umask


def _write(path: Path, data: bytes) -> None:
    """A new ``0600`` file, re-read and compared with ``data``."""
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    if hashlib.sha256(_read(path) or b"").digest() != hashlib.sha256(data).digest():
        raise StoreError(f"the copy of {path.name} does not match")


def _remove_tree(path: Path) -> None:
    with suppress(OSError):
        shutil.rmtree(path)


def backup_secrets(database: str | os.PathLike, backup: str | os.PathLike) -> Report:
    """Copy the secrets of the entries active in ``backup`` (a database snapshot just
    taken) from beside ``database`` to beside ``backup``. On failure nothing of the
    copy is left, and the caller removes the backup itself."""
    backup = Path(backup)
    conn = _read_only(backup)
    try:
        wanted = {kind: _active_ids(conn, kind) for kind in KINDS}
        logins = _vault_logins(conn)
    finally:
        conn.close()
    report, made = Report(vault_logins=logins), []
    try:
        for kind, ids in wanted.items():
            copied = missing = 0
            target = directory(backup, kind)
            for entry_id in ids:
                data = _read(directory(database, kind) / kind.name(entry_id))
                if data is None:
                    missing += 1
                    continue
                if not copied:
                    _make_directory(target)
                    made.append(target)
                _write(target / kind.name(entry_id), data)
                copied += 1
            report.copied[kind.label], report.missing[kind.label] = copied, missing
    except BaseException:
        for path in made:
            _remove_tree(path)
        raise
    return report


def check_restore_targets(backup: str | os.PathLike, database: str | os.PathLike) -> None:
    """Before anything is restored: a directory the backup carries secrets for must
    not exist beside the new database."""
    for kind in KINDS:
        if directory(backup, kind).is_dir() and os.path.lexists(directory(database, kind)):
            raise StoreError(f"{directory(database, kind)} exists; move it aside with the database first")


def restore_secrets(backup: str | os.PathLike, database: str | os.PathLike) -> Report:
    """Copy the backup's secrets for the entries active in the restored ``database``.
    On failure every directory this made is removed, and the caller removes the
    restored database."""
    database = Path(database)
    conn = _read_only(database)
    try:
        wanted = {kind: _active_ids(conn, kind) for kind in KINDS}
        logins = _vault_logins(conn)
    finally:
        conn.close()
    report, made = Report(vault_logins=logins), []
    try:
        for kind, ids in wanted.items():
            source = directory(backup, kind)
            if not source.is_dir():
                if ids:
                    report.absent.append(kind.label)
                continue
            st = os.lstat(source)
            if not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o077 \
                    or (hasattr(os, "getuid") and st.st_uid != os.getuid()):
                raise StoreError(f"{source} must be a directory of this user with mode 0700")
            target = directory(database, kind)
            _make_directory(target)
            made.append(target)
            copied = missing = 0
            for entry_id in ids:
                data = _read(source / kind.name(entry_id))
                if data is None:
                    missing += 1
                    continue
                _write(target / kind.name(entry_id), data)
                copied += 1
            report.copied[kind.label], report.missing[kind.label] = copied, missing
    except BaseException:
        for path in made:
            _remove_tree(path)
        raise
    return report


def remove_backup_secrets(backup: str | os.PathLike) -> None:
    for kind in KINDS:
        _remove_tree(directory(backup, kind))
