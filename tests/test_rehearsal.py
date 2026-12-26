"""Phase 5c-4: the backup, restore and migration-rollback rehearsal.

- An online backup taken with ``omnilink-admin backup`` while a gateway serves and
  writes, restored with ``omnilink-admin restore`` and served again.
- Restore refusals: an existing destination, a gateway holding the destination's
  instance lock, a backup that is not an OmniLink database.
- An upgrade from every earlier schema: the verified pre-migration backup is the
  database exactly as it was, and rolling back is restoring it; a failed backup stops
  the migration.
"""
import asyncio
import os
import sqlite3
import subprocess
import sys

import pytest

from omnilink.core import store as store_module
from omnilink.core.lock import InstanceLock
from omnilink.core.store import LATEST, MIGRATIONS, Store, StoreError, _digest, _split_sql
from omnilink.front import build_front

from conftest import client, serve
from test_front import Setup


def admin(*args):
    return subprocess.run([sys.executable, '-m', 'omnilink.admin', *args], capture_output=True, text=True,
                          timeout=120)


def digest(path):
    conn = sqlite3.connect(f'{path.resolve().as_uri()}?mode=ro', uri=True)
    try:
        return _digest(conn)
    finally:
        conn.close()


async def test_an_online_backup_restores_to_a_working_gateway(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        async with serve(build_front(runtime)) as url:
            async with client(url, setup.alice) as mcp:
                stop = asyncio.Event()

                async def keep_calling():                   # the gateway keeps writing (audit) meanwhile
                    n = 0
                    while not stop.is_set():
                        await mcp.call_tool('mock__echo', {'value': f'call {n}'})
                        n += 1
                    return n
                calls = asyncio.create_task(keep_calling())
                await asyncio.sleep(0.5)
                done = await asyncio.to_thread(admin, '--database', str(setup.database), 'backup')
                stop.set()
                made = await calls
            assert done.returncode == 0, done.stderr
            assert made > 0
            backup = done.stdout.split('Verified backup: ', 1)[1].split(' (schema', 1)[0]
            assert f'(schema {LATEST})' in done.stdout
            assert os.stat(backup).st_mode & 0o077 == 0
            live_audit = runtime.store.query_one('SELECT COUNT(*) AS n FROM audit_events')['n']
    restored = tmp_path / 'restored.db'
    done = admin('--database', str(restored), 'restore', backup)
    assert done.returncode == 0, done.stderr
    assert os.stat(restored).st_mode & 0o077 == 0
    # The restored database is a consistent snapshot from during the calls ...
    copy = Store(restored)
    try:
        audit = copy.query_one('SELECT COUNT(*) AS n FROM audit_events')['n']
        assert 0 < audit <= live_audit
        assert copy.query_one("SELECT COUNT(*) AS n FROM principals")['n'] == 2
    finally:
        copy.close()
    # ... and a gateway serves from it.
    restored_setup = Setup(tmp_path)
    restored_setup.alice, restored_setup.bob = setup.alice, setup.bob
    restored_setup.database = restored
    async with restored_setup.runtime() as runtime:
        async with serve(build_front(runtime)) as url:
            async with client(url, setup.alice) as mcp:
                result = await mcp.call_tool('mock__echo', {'value': 'after the restore'})
                assert 'after the restore' in str(result.content)


def test_restore_refuses_what_it_must_not_do(tmp_path):
    database = tmp_path / 'live.db'
    Store(database).close()
    backup = tmp_path / 'b.db'
    s = Store(database)
    s.verified_backup(backup)
    s.close()
    # An existing destination is never overwritten.
    done = admin('--database', str(database), 'restore', str(backup))
    assert done.returncode != 0 and 'exists' in done.stderr
    # A gateway holding the destination's instance lock blocks it.
    target = tmp_path / 'target.db'
    with InstanceLock(target):
        done = admin('--database', str(target), 'restore', str(backup))
    assert done.returncode != 0 and not target.exists()
    # Something that is not an OmniLink database is refused, and nothing is left.
    junk = tmp_path / 'junk.db'
    junk.write_bytes(b'not a database' * 100)
    done = admin('--database', str(target), 'restore', str(junk))
    assert done.returncode != 0 and not target.exists()
    # A backup can never be written over an existing file either.
    done = admin('--database', str(database), 'backup', '--to', str(backup))
    assert done.returncode != 0


def old_database(path, version):
    """A database as a release at ``version`` left it, with one upstream in it."""
    conn = sqlite3.connect(path)
    try:
        conn.execute('PRAGMA journal_mode = WAL')
        for v, sql in MIGRATIONS:
            if v > version:
                break
            for statement in _split_sql(sql):
                conn.execute(statement)
            conn.execute(f'PRAGMA user_version = {v}')
        conn.execute("INSERT INTO upstreams (id, namespace, protocol, destination, created_at, updated_at) "
                     "VALUES ('u1', 'docs', 'mcp', '{\"transport\": \"http\", \"url\": \"https://docs.example\"}', "
                     "'2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
        conn.commit()
    finally:
        conn.close()
    os.chmod(path, 0o600)


@pytest.mark.parametrize('version', range(1, LATEST))
def test_an_upgrade_from_every_earlier_schema_can_be_rolled_back(tmp_path, version):
    database = tmp_path / 'old.db'
    old_database(database, version)
    before = digest(database)
    upgraded = Store(database)                                        # this release migrates it ...
    try:
        assert upgraded.schema_version == LATEST
        backup = upgraded.pre_migration_backup                        # ... after a verified backup
        assert backup is not None and backup.name.startswith(f'pre-schema-{version}-{LATEST}-')
        assert os.stat(backup).st_mode & 0o077 == 0 and os.stat(backup.parent).st_mode & 0o077 == 0
        assert upgraded.query_one("SELECT namespace FROM upstreams WHERE id = 'u1'")['namespace'] == 'docs'
    finally:
        upgraded.close()
    # The backup is the old database exactly: same schema version, same rows.
    assert digest(backup) == before
    conn = sqlite3.connect(f'{backup.resolve().as_uri()}?mode=ro', uri=True)
    try:
        assert conn.execute('PRAGMA user_version').fetchone()[0] == version
        assert conn.execute('PRAGMA quick_check').fetchone()[0] == 'ok'
    finally:
        conn.close()
    # Rolling back is restoring it for the previous release: a plain file copy of the
    # backup is what that release opens (migrations only move forward, so the
    # migrated database itself is refused by any older release).
    rolled_back = tmp_path / 'rolled-back.db'
    rolled_back.write_bytes(backup.read_bytes())
    assert digest(rolled_back) == before


def test_a_newer_schema_is_refused_so_rollback_needs_the_backup(tmp_path):
    database = tmp_path / 'newer.db'
    Store(database).close()
    conn = sqlite3.connect(database)
    conn.execute(f'PRAGMA user_version = {LATEST + 1}')
    conn.commit()
    conn.close()
    with pytest.raises(StoreError, match='supported schema|newer'):
        Store(database)


def test_a_failed_pre_migration_backup_stops_the_migration(tmp_path, monkeypatch):
    database = tmp_path / 'old.db'
    old_database(database, LATEST - 1)
    directory = tmp_path / 'old.db.backups'
    directory.mkdir(mode=0o700)
    directory.chmod(0o777)                                            # exposed: no backup is written there
    with pytest.raises(StoreError, match='pre-migration backup failed|accessible'):
        Store(database)
    conn = sqlite3.connect(f'{database.resolve().as_uri()}?mode=ro', uri=True)
    try:
        assert conn.execute('PRAGMA user_version').fetchone()[0] == LATEST - 1        # nothing migrated
    finally:
        conn.close()


def test_only_the_newest_pre_migration_backups_are_kept(tmp_path, monkeypatch):
    directory = tmp_path / 'old.db.backups'
    directory.mkdir(mode=0o700)
    for i in range(7):
        stale = directory / f'pre-schema-1-{LATEST}-2026010{i}T000000Z.db'
        stale.write_bytes(b'')
        os.utime(stale, (1_000_000 + i, 1_000_000 + i))
    database = tmp_path / 'old.db'
    old_database(database, LATEST - 1)
    Store(database).close()
    kept = sorted(p.name for p in directory.glob('pre-schema-*.db'))
    assert len(kept) == store_module.KEEP_PRE_MIGRATION
    assert any(name.startswith(f'pre-schema-{LATEST - 1}-') for name in kept)      # the new one is kept


@pytest.mark.parametrize('later', [False, True])
def test_a_database_with_another_branchs_schema_12_is_refused_untouched(tmp_path, monkeypatch, later):
    """Two development branches each made a schema 12. A database made by the other one
    says 12 but never had this one's migration (no ``secret_ref``); it must not open, nor
    be migrated further by a release with later schemas."""
    database = tmp_path / 'other.db'
    old_database(database, 11)
    conn = sqlite3.connect(database)
    conn.execute('CREATE TABLE mission_profiles (id TEXT PRIMARY KEY)')
    conn.execute('PRAGMA user_version = 12')
    conn.commit()
    conn.close()
    if later:
        following = LATEST + 1
        monkeypatch.setattr(store_module, 'MIGRATIONS', [*MIGRATIONS, (following, 'CREATE TABLE later (id TEXT);')])
        monkeypatch.setattr(store_module, 'LATEST', following)
    before = digest(database)
    with pytest.raises(StoreError, match='different build.*secret_ref.*pre-migration backup'):
        Store(database)
    assert digest(database) == before
    conn = sqlite3.connect(database)
    assert conn.execute('PRAGMA user_version').fetchone()[0] == 12
    conn.close()
    assert not (tmp_path / 'other.db.backups').exists()                   # refused before anything was written


@pytest.mark.parametrize('version', [12, 13, 14, 15])
def test_a_genuine_database_opens(tmp_path, version):
    database = tmp_path / 'genuine.db'
    old_database(database, version)
    store = Store(database)
    assert store.schema_version == LATEST
    store.close()


@pytest.mark.parametrize('later', [False, True])
def test_a_schema_15_without_the_vault_backend_name_is_refused_untouched(tmp_path, monkeypatch, later):
    """Schema 15 adds ``backend_name`` to an existing table, which the group membership
    sync reads; a database that says 15 without it was made by another build."""
    database = tmp_path / 'other.db'
    old_database(database, 14)
    conn = sqlite3.connect(database)
    for statement in store_module._split_sql(dict(MIGRATIONS)[15]):        # everything else 15 makes
        if 'ADD COLUMN backend_name' not in statement:
            conn.execute(statement)
    conn.execute('PRAGMA user_version = 15')
    conn.commit()
    conn.close()
    if later:
        following = LATEST + 1
        monkeypatch.setattr(store_module, 'MIGRATIONS', [*MIGRATIONS, (following, 'CREATE TABLE later (id TEXT);')])
        monkeypatch.setattr(store_module, 'LATEST', following)
    before = digest(database)
    with pytest.raises(StoreError, match='different build of schema 15.*backend_name.*pre-migration backup'):
        Store(database)
    assert digest(database) == before
    assert not (tmp_path / 'other.db.backups').exists()


@pytest.mark.parametrize('later', [False, True])
def test_a_database_with_an_earlier_vault_schema_13_is_refused_untouched(tmp_path, monkeypatch, later):
    """Vault development builds used 13 for their own tables before ``main`` used it for
    client display names. Such a database has 12 but not this 13."""
    database = tmp_path / 'other.db'
    old_database(database, 12)
    conn = sqlite3.connect(database)
    conn.execute('CREATE TABLE vault_identities (principal_id TEXT PRIMARY KEY)')
    conn.execute('PRAGMA user_version = 13')
    conn.commit()
    conn.close()
    if later:
        following = LATEST + 1
        monkeypatch.setattr(store_module, 'MIGRATIONS', [*MIGRATIONS, (following, 'CREATE TABLE later (id TEXT);')])
        monkeypatch.setattr(store_module, 'LATEST', following)
    before = digest(database)
    with pytest.raises(StoreError, match='different build of schema 13.*display_name.*pre-migration backup'):
        Store(database)
    assert digest(database) == before
    conn = sqlite3.connect(database)
    assert conn.execute('PRAGMA user_version').fetchone()[0] == 13
    conn.close()
    assert not (tmp_path / 'other.db.backups').exists()


def test_schema_numbers_are_unique_and_have_no_gap():
    """Each branch adds the next number. A number used twice, or one that skips another
    branch's, leaves databases that never run the migrations they missed."""
    assert [v for v, _ in MIGRATIONS] == list(range(1, LATEST + 1))
