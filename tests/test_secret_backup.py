"""The secret files beside the database in backups and restores.

``omnilink-admin backup`` copies, beside the backup, the secret of every per-principal
credential and ContextBridge delegation active in its snapshot; ``restore`` puts them
beside the restored database. Secrets are found by entry ID in the database's own
directories, so a restore elsewhere, with the original directories gone, still
serves with each principal's own credential. Revoked entries are never brought back."""
import os
import shutil
import sqlite3
import stat
from pathlib import Path

import pytest
from fastmcp.exceptions import ToolError

from omnilink.contextbridge import Delegations, TokenFiles
from omnilink.principal_credentials import SecretFiles
from omnilink.secret_backup import backup_secrets, directory, KINDS

from test_principal_credentials import qg, whoami, world, world_again
from test_rehearsal import admin

TOKENS = {'access_token': 'cb-access', 'refresh_token': 'cb-refresh', 'expires_at': 0}


def mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


async def populated(tmp_path):
    """A stopped gateway's database with: alice's credential (active), bob's (revoked)
    and alice's delegation (active). Returns (setup, upstream, ids)."""
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        alice = credentials.set('alice', qg(runtime), 'alice-agent-token')
        bob = credentials.set('bob', qg(runtime), 'bob-agent-token')
        credentials.revoke(bob, 'administrator')
        delegation = Delegations(runtime.store, runtime.registry.audit).create(
            'alice', qg(runtime), ['local'], 'client-1', TOKENS)
    return setup, upstream, {'alice': alice, 'bob': bob, 'delegation': delegation}


def backup_path(done):
    assert done.returncode == 0, done.stderr
    return done.stdout.split('Verified backup: ', 1)[1].split(' (schema', 1)[0]


async def test_a_restore_elsewhere_serves_with_the_restored_secrets(tmp_path):
    setup, upstream, ids = await populated(tmp_path)
    done = admin('--database', str(setup.database), 'backup')
    backup = backup_path(done)
    assert 'secrets: 1 credentials, 1 delegations' in done.stdout
    assert 'alice-agent-token' not in done.stdout + done.stderr
    # Beside the backup, private, and only what was active: bob's revoked one is not there.
    credentials_copy = directory(backup, KINDS[0])
    delegations_copy = directory(backup, KINDS[1])
    assert mode(credentials_copy) == mode(delegations_copy) == 0o700
    assert sorted(os.listdir(credentials_copy)) == [ids['alice']]
    assert sorted(os.listdir(delegations_copy)) == [ids['delegation'] + '.json']
    assert mode(credentials_copy / ids['alice']) == 0o600
    # Another place, and the original secrets gone: as on another host.
    for kind in KINDS:
        shutil.rmtree(directory(setup.database, kind))
    restored = tmp_path / 'elsewhere' / 'gateway.db'
    restored.parent.mkdir(mode=0o700)
    done = admin('--database', str(restored), 'restore', backup)
    assert done.returncode == 0, done.stderr
    assert 'secrets: 1 credentials, 1 delegations' in done.stdout
    assert mode(directory(restored, KINDS[0])) == 0o700
    assert SecretFiles(restored).read(SecretFiles(restored).path_for(ids['alice'])) == 'alice-agent-token'
    assert TokenFiles(restored).read(TokenFiles(restored).path_for(ids['delegation'])) == TOKENS
    # The gateway on the restored database calls with alice's own credential, and
    # bob's revoked one stays revoked.
    setup.database = restored
    async with world_again(setup, upstream) as url:
        assert await whoami(url, setup.alice) == 'Bearer alice-agent-token'
        with pytest.raises(ToolError):
            await whoami(url, setup.bob)


async def test_a_restore_never_mixes_with_an_existing_secret_directory(tmp_path):
    setup, _, _ = await populated(tmp_path)
    backup = backup_path(admin('--database', str(setup.database), 'backup'))
    # The usual mistake: only the database was moved aside, its secrets were not.
    os.rename(setup.database, tmp_path / 'old.db')
    done = admin('--database', str(setup.database), 'restore', backup)
    assert done.returncode != 0 and 'move it aside with the database' in done.stderr
    assert not setup.database.exists()


async def test_a_missing_secret_is_reported_and_an_unsafe_one_fails_the_backup(tmp_path):
    setup, _, ids = await populated(tmp_path)
    os.unlink(directory(setup.database, KINDS[1]) / (ids['delegation'] + '.json'))
    done = admin('--database', str(setup.database), 'backup')
    backup_path(done)
    assert 'missing, refused until set or linked again: 1 delegations' in done.stdout
    # A secret file others can read is never copied: the whole backup is refused.
    os.chmod(directory(setup.database, KINDS[0]) / ids['alice'], 0o644)
    target = tmp_path / 'refused.db'
    done = admin('--database', str(setup.database), 'backup', '--to', str(target))
    assert done.returncode != 0 and '0600' in done.stderr
    assert not target.exists()
    assert not any(directory(target, kind).exists() for kind in KINDS)


async def test_a_backup_without_secrets_leaves_the_existing_directory_in_use(tmp_path):
    setup, upstream, ids = await populated(tmp_path)
    backup = tmp_path / 'legacy.db'                    # an older backup: the database only
    conn = sqlite3.connect(setup.database)
    try:
        conn.execute(f"VACUUM INTO '{backup}'")
    finally:
        conn.close()
    os.chmod(backup, 0o600)
    os.rename(setup.database, tmp_path / 'old.db')     # the secret directories stay where they are
    done = admin('--database', str(setup.database), 'restore', str(backup))
    assert done.returncode == 0, done.stderr
    assert 'none in the backup for: credentials, delegations' in done.stdout
    async with world_again(setup, upstream) as url:
        assert await whoami(url, setup.alice) == 'Bearer alice-agent-token'


def test_the_secret_directories_are_absolute_and_never_resolve_links(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    here = os.getcwd()
    assert SecretFiles('gateway.db').directory == Path(here, 'gateway.db.credentials')
    assert TokenFiles('gateway.db').directory == Path(here, 'gateway.db.delegations')
    # A symbolic link to the database is kept as named, as before: never resolved.
    assert SecretFiles(tmp_path / 'link' / 'g.db').directory == tmp_path / 'link' / 'g.db.credentials'


def test_backing_up_secrets_of_nothing_makes_no_directories(tmp_path):
    from omnilink.core.store import Store
    database = tmp_path / 'g.db'
    store = Store(database)
    try:
        store.verified_backup(tmp_path / 'b.db')
    finally:
        store.close()
    report = backup_secrets(database, tmp_path / 'b.db')
    assert report.summary() == 'secrets: none'
    assert not any(directory(tmp_path / 'b.db', kind).exists() for kind in KINDS)


async def test_vault_credentials_and_logins_are_reported_as_what_they_are(tmp_path):
    """A vault credential has no file, so it is never "missing"; the vault approval key and
    the principals' vault logins share the directory, and neither is ever copied."""
    from omnilink.secrets_api import Access
    from omnilink.vault_approvals import KEY_NAME, Approvals
    async with world(tmp_path) as (setup, runtime, url, upstream, credentials, _):
        alice = credentials.set('alice', qg(runtime), 'alice-agent-token')
        bob = credentials.set('bob', qg(runtime), 'bob-agent-token')
        with runtime.store.transaction() as conn:           # as set_reference records it
            conn.execute("UPDATE principal_credentials SET secret_file = NULL, secret_ref = 'reference'"
                         " WHERE id = ?", (bob,))
        Access(runtime.store, runtime.registry).set_identity('alice', 'approle-agents', 'role-id', 'secret-id', set_by='owner')
        Approvals(runtime.store, runtime.registry.audit).mac('value')
    live = directory(setup.database, KINDS[0])
    assert (live / KEY_NAME).exists() and len(os.listdir(live)) == 5
    done = admin('--database', str(setup.database), 'backup')
    backup = backup_path(done)
    assert 'secrets: 1 credentials' in done.stdout and 'missing' not in done.stdout
    assert '1 vault logins are not in backups' in done.stdout
    assert os.listdir(directory(backup, KINDS[0])) == [alice]
    restored = tmp_path / 'elsewhere' / 'gateway.db'
    restored.parent.mkdir(mode=0o700)
    done = admin('--database', str(restored), 'restore', backup)
    assert done.returncode == 0, done.stderr
    assert '1 vault logins are not in backups' in done.stdout
    assert os.listdir(directory(restored, KINDS[0])) == [alice]
