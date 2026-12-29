"""OmniLink Vault, phase 5c.4: operations held for the owner's approval.

On OpenBao and HashiCorp Vault, provisioned as in 5c.1 (tests/test_vault_secrets_api.py):
``alice`` is the AppRole ``claude-code`` in ``g-qg-rwd``. A grant with ``approval``
holds operations; the owner approves exactly what is shown, and the same operation is
then released once. Every other check still applies at release. No value or MAC is ever
shown, returned or audited.
"""
import asyncio
import contextlib
import json
import os
import stat
import urllib.error

import httpx
import pytest
from test_vault_secrets_api import URL, VALUE, api, server  # noqa: F401  (fixtures)

from omnilink.auth import hash_token, new_token
from omnilink.core.registry import Registry
from omnilink.core.store import Store
from omnilink.vault import VaultClient, VaultError
from omnilink.vault_approvals import (MAX_PENDING_PER_PRINCIPAL, ApprovalError, Approvals, review_token,
                                      view)


def _held(a):
    return a.secrets.approvals.pending()


def _decide(a, entry, decision='approve', review=None):
    found = next(e for e in _held(a) if e['id'] == entry)
    return a.secrets.approvals.decide(entry, decision, review if review is not None else found['review'],
                                      admin_id='root')


def _leaks(a, *values):
    """Every audit record, every held row and the views: none holds a value or a MAC."""
    rows = [dict(r) for r in a.runtime.store.query('SELECT * FROM vault_held')]
    macs = [r['value_mac'] for r in rows if r['value_mac']]
    text = json.dumps([dict(e) for e in a.runtime.registry.audit.events()]) + json.dumps(_held(a))
    return [v for v in (*values, *macs) if v in text]


async def test_a_held_write_is_released_once_after_approval(server, tmp_path):
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read', 'write'], approval='writes', created_by='test')
        body = {'name': 'secret/qg/held#token', 'value': VALUE, 'cas': 0}
        first = await a.call('set', body)
        assert first.status_code == 403 and first.json() == {'error': 'approval_required'}
        # Repeated while pending: the same entry, held once.
        assert (await a.call('set', body)).json() == {'error': 'approval_required'}
        (entry,) = _held(a)
        assert entry['principal'] == 'alice' and entry['operation'] == 'write'
        assert entry['target'] == 'secret/qg/held#token' and entry['cas'] == 0 and entry['binds_value'] is True
        assert entry['interface'] == 'api' and entry['route'] == 'private' and entry['state'] == 'pending'
        assert set(entry) == {'id', 'kind', 'principal', 'operation', 'target', 'cas', 'binds_value', 'interface',
                              'route', 'state', 'created_at', 'expires_at', 'review'}
        # Nothing was written while held.
        with pytest.raises(urllib.error.HTTPError) as missing:
            server.api('GET', 'secret/data/qg/held')
        assert missing.value.code == 404

        # Another value, or another cas, is not what was approved.
        decided = _decide(a, entry['id'])
        assert decided['state'] == 'approved'
        other = await a.call('set', {**body, 'value': VALUE + '-other'})
        assert other.json() == {'error': 'approval_required'}
        assert (await a.call('set', {**body, 'cas': 1})).json() == {'error': 'approval_required'}

        released = await a.call('set', body)
        assert released.status_code == 200, released.text
        assert released.json() == {'name': 'secret/qg/held#token', 'version': 1}
        assert server.api('GET', 'secret/data/qg/held')['data']['data'] == {'token': VALUE}
        # Released once: the same operation again is held again.
        assert (await a.call('set', body)).json() == {'error': 'approval_required'}
        states = {r['id']: r['state'] for r in a.runtime.store.query('SELECT id, state FROM vault_held')}
        assert states[entry['id']] == 'released'

        written = [json.loads(e['detail']) for e in a.runtime.registry.audit.events('vault.secret_written')]
        assert any(d.get('vault_approval') == entry['id'] and d['vault_reason'] == 'ok' for d in written)
        decisions = [json.loads(e['detail']) for e in a.runtime.registry.audit.events('vault.approval_decided')]
        assert decisions[0]['vault_reason'] == 'approved' and decisions[0]['admin_id'] == 'root'
        assert a.runtime.registry.audit.events('vault.operation_held')
        assert _leaks(a, VALUE, VALUE + '-other') == []


async def test_deny_review_token_and_final_states(server, tmp_path):
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read', 'delete'], approval='writes', created_by='test')
        server.api('POST', 'secret/data/qg/gone', {'data': {'token': 'to-delete'}})
        assert (await a.call('delete', {'name': 'secret/qg/gone'})).json() == {'error': 'approval_required'}
        (entry,) = _held(a)
        assert entry['binds_value'] is False and entry['cas'] is None
        with pytest.raises(ApprovalError, match='review token'):
            _decide(a, entry['id'], review='0' * 64)
        with pytest.raises(ApprovalError, match='approve or deny'):
            a.secrets.approvals.decide(entry['id'], 'maybe', entry['review'], admin_id='root')
        assert _decide(a, entry['id'], 'deny')['state'] == 'denied'
        # Denied is final: it cannot be approved, and the delete stays held.
        with pytest.raises(ApprovalError, match='no pending'):
            a.secrets.approvals.decide(entry['id'], 'approve', entry['review'], admin_id='root')
        assert (await a.call('delete', {'name': 'secret/qg/gone'})).json() == {'error': 'approval_required'}
        assert server.api('GET', 'secret/data/qg/gone')['data']['data'] == {'token': 'to-delete'}
        # The database refuses changing a decided entry, whatever the code does.
        with pytest.raises(Exception, match='cannot be changed'):
            with a.runtime.store.transaction() as conn:
                conn.execute("UPDATE vault_held SET state = 'approved' WHERE id = ?", (entry['id'],))


async def test_reads_approval_and_strict_batches(server, tmp_path):
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read', 'list'], approval='reads', created_by='test')
        names = ['secret/qg/api#token', 'secret/qg/db/main#token']
        got = (await a.call('get', {'names': names, 'strict': True})).json()['names']
        assert got == {n: {'outcome': 'approval_required'} for n in names}
        assert (await a.call('list', {'prefix': 'secret/qg/'})).json() == {'error': 'approval_required'}
        assert (await a.call('meta', {'name': 'secret/qg/api'})).json() == {'error': 'approval_required'}
        held = {(e['operation'], e['target']): e for e in _held(a)}
        assert set(held) == {('read', names[0]), ('read', names[1]), ('list', 'secret/qg/'),
                             ('list', 'secret/qg/api#token')}
        # Only one of the batch approved: a strict batch reads nothing and releases nothing.
        _decide(a, held[('read', names[0])]['id'])
        got = (await a.call('get', {'names': names, 'strict': True})).json()['names']
        assert got == {names[0]: {'outcome': 'not_read'}, names[1]: {'outcome': 'approval_required'}}
        assert a.secrets.approvals.approved('alice', 'read', names[0], route='private') is not None
        # Both approved: the batch is read once, and both are released.
        _decide(a, held[('read', names[1])]['id'])
        got = (await a.call('get', {'names': names, 'strict': True})).json()['names']
        assert got == {names[0]: {'outcome': 'ok', 'value': 'qg-api-value'},
                       names[1]: {'outcome': 'ok', 'value': 'qg-db-value'}}
        again = (await a.call('get', {'names': names, 'strict': True})).json()['names']
        assert again == {n: {'outcome': 'approval_required'} for n in names}
        # list and meta, approved, run once.
        _decide(a, held[('list', 'secret/qg/')]['id'])
        _decide(a, held[('list', 'secret/qg/api#token')]['id'])
        listed = (await a.call('list', {'prefix': 'secret/qg/'})).json()
        assert sorted(listed['names']) == []        # the listing filter hides reads-approval children
        assert (await a.call('meta', {'name': 'secret/qg/api'})).json()['version'] == 1
        assert (await a.call('meta', {'name': 'secret/qg/api'})).json() == {'error': 'approval_required'}
        assert _leaks(a, 'qg-api-value', 'qg-db-value') == []


async def test_every_other_check_still_applies_after_approval(server, tmp_path):
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read'], approval='reads', created_by='test')
        name = {'names': ['secret/qg/api#token']}
        await a.call('get', name)
        (entry,) = _held(a)
        _decide(a, entry['id'])
        # The kill switch: refused, and the approval is kept for later.
        a.access.suspend(None, True)
        assert (await a.call('get', name)).json() == {'error': 'suspended'}
        a.access.suspend(None, False)
        # Suspension of the principal.
        a.access.suspend('alice', True)
        assert (await a.call('get', name)).json() == {'error': 'suspended'}
        a.access.suspend('alice', False)
        # A narrower grant without read: an approval grants nothing the grant does not.
        a.access.grant('alice', 'secret/qg/api/', ['list'], created_by='test')
        assert (await a.call('get', name)).json()['names']['secret/qg/api#token'] == {'outcome': 'not_allowed'}
        a.access.revoke('alice', 'secret/qg/api/')
        # The hourly limit: refused before release, so the approval is not spent.
        a.access.limits('alice', 0, 0)
        assert (await a.call('get', name)).json() == {'error': 'rate_limited'}
        a.access.limits('alice', 10, 10)
        got = (await a.call('get', name)).json()['names']['secret/qg/api#token']
        assert got == {'outcome': 'ok', 'value': 'qg-api-value'}


async def test_expiry_bounds_and_persistence(server, tmp_path):
    async with api(server, tmp_path) as a:
        clock = [1_800_000_000.0]
        approvals = Approvals(a.runtime.store, a.runtime.registry.audit, wall=lambda: clock[0])
        a.secrets.approvals = approvals
        a.access.grant('alice', 'secret/qg/', ['read', 'write'], approval='writes', created_by='test')
        await a.call('set', {'name': 'secret/qg/expiring#token', 'value': VALUE, 'cas': 0})
        (entry,) = approvals.pending()
        approvals.decide(entry['id'], 'approve', entry['review'], admin_id='root')
        clock[0] += 24 * 3600 + 1
        # Approved but expired: not released, and marked expired.
        assert (await a.call('set', {'name': 'secret/qg/expiring#token', 'value': VALUE, 'cas': 0})).json() == \
            {'error': 'approval_required'}
        assert a.runtime.store.query_one('SELECT state FROM vault_held WHERE id = ?', (entry['id'],))['state'] \
            == 'expired'
        # Bounds: at most MAX_PENDING_PER_PRINCIPAL pending for one principal; past it,
        # refused, not held, and audited as not_held.
        for i in range(MAX_PENDING_PER_PRINCIPAL + 3):
            assert (await a.call('set', {'name': f'secret/qg/n{i}#token', 'value': VALUE, 'cas': 0})).json() == \
                {'error': 'approval_required'}
        assert len(approvals.pending()) == MAX_PENDING_PER_PRINCIPAL
        reasons = [json.loads(e['detail'])['vault_reason'] for e in a.runtime.registry.audit.events(
            'vault.operation_held')]
        assert reasons.count('not_held') >= 3
        assert approvals.pending_counts() == {'alice': MAX_PENDING_PER_PRINCIPAL}
        path = tmp_path / 'gateway.db'
    # Persistence: a new store on the same database sees the same queue, and the same
    # key file binds the same value to the same MAC.
    store = Store(path)
    try:
        again = Approvals(store, None, wall=lambda: clock[0])
        assert len(again.pending()) == MAX_PENDING_PER_PRINCIPAL
        row = store.query_one('SELECT * FROM vault_held WHERE target = ?', ('secret/qg/n0#token',))
        assert row['value_mac'] == again.mac(VALUE) != again.mac(VALUE + 'x')
        assert review_token(row) == view(row)['review']
        key = tmp_path / 'gateway.db.credentials' / 'vault-approvals.key'
        assert stat.S_IMODE(os.stat(key).st_mode) == 0o600
    finally:
        store.close()


@pytest.mark.parametrize('waited, released', [(0, True), (2, False)])
def test_an_approval_that_expires_while_waiting_for_the_write_lock_is_not_released(tmp_path, monkeypatch, waited,
                                                                                   released):
    store = Store(tmp_path / 'gateway.db')
    try:
        clock = [1_800_000_000.0]
        registry = Registry(store)
        registry.add_principal('alice', hash_token(new_token()))
        approvals = Approvals(store, registry.audit, wall=lambda: clock[0])
        approvals.hold('alice', 'read', 'secret/qg/api#token', interface='cli', route='private')
        (entry,) = approvals.pending()
        approvals.decide(entry['id'], 'approve', entry['review'], admin_id='root')
        clock[0] += 24 * 3600 - 1                              # one second left when release is called
        transaction = store.transaction

        @contextlib.contextmanager
        def slow():
            with transaction() as conn:
                clock[0] += waited                             # the lock was held by another writer
                yield conn

        monkeypatch.setattr(store, 'transaction', slow)
        assert approvals.release([entry['id']]) is released
        state = store.query_one('SELECT state FROM vault_held WHERE id = ?', (entry['id'],))['state']
        assert state == ('released' if released else 'approved')
        assert approvals.release([entry['id']]) is False       # never a second time
    finally:
        store.close()


def test_the_key_file_must_be_private(tmp_path):
    store = Store(tmp_path / 'gateway.db')
    try:
        approvals = Approvals(store, None)
        approvals.mac('x')
        key = tmp_path / 'gateway.db.credentials' / 'vault-approvals.key'
        os.chmod(key, 0o644)
        with pytest.raises(ApprovalError, match='0600'):
            Approvals(store, None).mac('x')
    finally:
        store.close()


def test_url_is_loopback():
    assert URL.startswith('http://127.0.0.1')


def test_the_offline_commands_list_approve_and_deny(server, tmp_path, capsys):  # noqa: F811
    """omnilink-admin vault-approvals, vault-approve ID --review TOKEN and vault-deny ID."""
    from test_front import Setup

    from omnilink import admin
    from omnilink.core.registry import Registry
    async def start():
        setup = Setup(tmp_path)
        setup.write(setup.config())
        async with setup.runtime() as runtime:
            return runtime.store.path
    with capsys.disabled():                # the mock upstream speaks over the real stdio
        database = asyncio.run(start())
    store = Store(database)
    try:
        approvals = Approvals(store, Registry(store).audit)
        mac = approvals.mac(VALUE)          # this database's key; a write bound under another is expired
        first = approvals.hold('alice', 'write', 'secret/qg/a#token', cas=0, mac=mac, interface='cli',
                               route='private')
        second = approvals.hold('alice', 'delete', 'secret/qg/b#token', interface='mcp', route='public')
        review = next(e['review'] for e in approvals.pending() if e['id'] == first)
    finally:
        store.close()
    run = lambda *argv: admin.main(['--database', str(database), *argv])
    run('vault-approvals')
    out = capsys.readouterr().out
    assert first in out and second in out and review in out and mac not in out
    with pytest.raises(SystemExit) as refused:
        run('vault-approve', first, '--review', '0' * 64)
    assert 'review token' in str(refused.value)
    run('vault-approve', first, '--review', review)
    run('vault-deny', second)
    out = capsys.readouterr().out
    assert f'{first}: approved' in out and f'{second}: denied' in out
    with pytest.raises(SystemExit):
        run('vault-deny', second)                                   # decided is final
    store = Store(database)
    try:
        states = {r['id']: (r['state'], r['decided_by']) for r in store.query('SELECT * FROM vault_held')}
        assert states == {first: ('approved', 'offline'), second: ('denied', 'offline')}
        decided = [json.loads(e['detail']) for e in Registry(store).audit.events('vault.approval_decided')]
        assert [d['vault_reason'] for d in decided] == ['approved', 'denied']
    finally:
        store.close()


def test_a_restored_database_expires_writes_bound_under_the_lost_key(tmp_path, capsys):
    """The key is never in a backup. Restored to a new path, the database gets a new key,
    and every pending or approved write bound under the old one is expired and audited
    at once (never shown for approval, never held again unexplained). Reads and deletes,
    bound to no value, survive; the write can be submitted and approved again."""
    from omnilink.core.registry import Registry
    database = _database(tmp_path, capsys)
    store = Store(database)
    try:
        approvals = Approvals(store, Registry(store).audit)
        old = approvals.mac(VALUE)
        approved = approvals.hold('alice', 'write', 'secret/qg/a#token', cas=0, mac=old, interface='api',
                                  route='private')
        pending = approvals.hold('alice', 'write', 'secret/qg/b#token', cas=0, mac=old, interface='api',
                                 route='private')
        delete = approvals.hold('alice', 'delete', 'secret/qg/c#token', interface='api', route='private')
        review = next(e['review'] for e in approvals.pending() if e['id'] == approved)
        approvals.decide(approved, 'approve', review, admin_id='root')
        backup = store.verified_backup(tmp_path / 'backup.db')
    finally:
        store.close()
    assert not (tmp_path / 'backup.db.credentials').exists()             # the key is not in the backup

    (tmp_path / 'restored').mkdir()
    restored = Store.restore(backup, tmp_path / 'restored' / 'gateway.db')
    try:
        again = Approvals(restored, Registry(restored).audit)
        # Listing the queue settles the key: only the delete is still waiting.
        assert [e['id'] for e in again.pending()] == [delete]
        states = {r['id']: r['state'] for r in restored.query('SELECT id, state FROM vault_held')}
        assert states == {approved: 'expired', pending: 'expired', delete: 'pending'}
        reasons = {json.loads(e['detail'])['vault_approval']: json.loads(e['detail'])['vault_reason']
                   for e in Registry(restored).audit.events('vault.approval_decided')}
        assert reasons[approved] == reasons[pending] == 'key_replaced'
        with pytest.raises(ApprovalError, match='no pending'):
            again.decide(pending, 'approve', '0' * 64, admin_id='root')
        # The new key binds the value differently; the write is held anew and can be approved.
        new = again.mac(VALUE)
        assert new != old and again.approved('alice', 'write', 'secret/qg/a#token', route='private', cas=0, mac=new) is None
        entry = again.hold('alice', 'write', 'secret/qg/a#token', cas=0, mac=new, interface='api', route='private')
        review = next(e['review'] for e in again.pending() if e['id'] == entry)
        again.decide(entry, 'approve', review, admin_id='root')
        assert again.approved('alice', 'write', 'secret/qg/a#token', route='private', cas=0, mac=new) == entry
        # With the key present nothing more is expired.
        assert Approvals(restored, None).pending() == [e for e in again.pending()]
        assert restored.query_one('SELECT state FROM vault_held WHERE id = ?', (entry,))['state'] == 'approved'
    finally:
        restored.close()


def _database(tmp_path, capsys):
    """A gateway database with the principal ``alice`` (no vault server needed)."""
    import asyncio

    from test_front import Setup
    async def start():
        (tmp_path / 'live').mkdir()
        setup = Setup(tmp_path / 'live')
        setup.write(setup.config())
        async with setup.runtime() as runtime:
            return runtime.store.path
    with capsys.disabled():
        return asyncio.run(start())


def _bound_writes(store, *targets, mac='c' * 64):
    """Writes held under some earlier key (its file gone), one pending and one approved."""
    from omnilink.core.registry import Registry
    approvals = Approvals(store, Registry(store).audit)
    ids = [approvals.hold('alice', 'write', t, cas=0, mac=mac, interface='api', route='private') for t in targets]
    with store.transaction() as conn:                     # approve the last one directly (no key yet)
        conn.execute("UPDATE vault_held SET state = 'approved', decided_by = 'root' WHERE id = ?", (ids[-1],))
    return ids


def _key(store):
    return store.path.parent / (store.path.name + '.credentials') / 'vault-approvals.key'


def _replaced(store):
    from omnilink.core.registry import Registry
    return sorted(json.loads(e['detail'])['vault_approval'] for e in Registry(store).audit.events(
        'vault.approval_decided') if json.loads(e['detail'])['vault_reason'] == 'key_replaced')


def test_a_crash_before_the_expiry_commits_publishes_no_key_and_the_next_start_recovers(tmp_path, capsys,
                                                                                         monkeypatch):
    """Review 2, P2-01: the key is published only after the old entries are expired."""
    from omnilink.core.registry import Registry
    store = Store(_database(tmp_path, capsys))
    try:
        ids = _bound_writes(store, 'secret/qg/a#token', 'secret/qg/b#token')
        def crash(self, path):
            raise KeyboardInterrupt('stopped before the expiry committed')
        monkeypatch.setattr(Approvals, '_expire_unbound', crash)
        with pytest.raises(KeyboardInterrupt):
            Approvals(store, Registry(store).audit).mac(VALUE)
        monkeypatch.undo()
        assert not _key(store).exists()                                   # nothing published
        assert not list(_key(store).parent.glob('.vault-approvals.key.*'))  # and nothing left over
        states = {r['id']: r['state'] for r in store.query('SELECT id, state FROM vault_held')}
        assert set(states.values()) == {'pending', 'approved'}
        # The next start: the queue settles the key, expiring and auditing both, once.
        again = Approvals(store, Registry(store).audit)
        assert again.pending() == []
        assert {r['state'] for r in store.query('SELECT state FROM vault_held')} == {'expired'}
        assert _replaced(store) == sorted(ids) and _key(store).exists()
    finally:
        store.close()


def test_a_crash_after_the_expiry_before_the_key_is_published_is_repeated_idempotently(tmp_path, capsys,
                                                                                         monkeypatch):
    from omnilink.core.registry import Registry
    store = Store(_database(tmp_path, capsys))
    try:
        ids = _bound_writes(store, 'secret/qg/a#token', 'secret/qg/b#token')
        def crash(source, target):
            raise KeyboardInterrupt('stopped before the key was published')
        monkeypatch.setattr(os, 'link', crash)
        with pytest.raises(KeyboardInterrupt):
            Approvals(store, Registry(store).audit).mac(VALUE)
        monkeypatch.undo()
        assert not _key(store).exists()
        assert {r['state'] for r in store.query('SELECT state FROM vault_held')} == {'expired'}
        assert _replaced(store) == sorted(ids)
        # The next start repeats the step: a key is published and nothing is audited twice.
        again = Approvals(store, Registry(store).audit)
        new = again.mac(VALUE)
        assert _key(store).exists() and _replaced(store) == sorted(ids)
        entry = again.hold('alice', 'write', 'secret/qg/a#token', cas=0, mac=new, interface='api', route='private')
        assert [e['id'] for e in again.pending()] == [entry]
    finally:
        store.close()


def test_a_late_expiry_never_touches_writes_bound_to_a_published_key(tmp_path, capsys):
    """A process that found no key, but runs its expiry after another published one,
    expires nothing: entries may already be bound to the published key."""
    from omnilink.core.registry import Registry
    store = Store(_database(tmp_path, capsys))
    try:
        slow = Approvals(store, Registry(store).audit)
        fast = Approvals(store, Registry(store).audit)
        mac = fast.mac(VALUE)                                             # publishes the key
        entry = fast.hold('alice', 'write', 'secret/qg/a#token', cas=0, mac=mac, interface='api', route='private')
        slow._expire_unbound(_key(store))                                 # the slow process's expiry
        assert store.query_one('SELECT state FROM vault_held WHERE id = ?', (entry,))['state'] == 'pending'
        assert _replaced(store) == [] and slow.mac(VALUE) == mac
    finally:
        store.close()


def test_two_processes_making_the_key_at_once_agree_on_one(tmp_path, capsys):
    import threading

    from omnilink.core.registry import Registry
    database = _database(tmp_path, capsys)
    stores = [Store(database), Store(database)]
    try:
        _bound_writes(stores[0], 'secret/qg/a#token')
        results, ready = [None, None], threading.Barrier(2)
        def make(i):
            ready.wait()
            results[i] = Approvals(stores[i], Registry(stores[i]).audit).mac(VALUE)
        threads = [threading.Thread(target=make, args=(i,)) for i in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert results[0] == results[1] is not None
        assert len(_replaced(stores[0])) == 1
        assert not list(_key(stores[0]).parent.glob('.vault-approvals.key.*'))
    finally:
        for s in stores:
            s.close()


def test_only_old_temporary_key_files_are_removed(tmp_path, capsys):
    from omnilink.core.registry import Registry
    store = Store(_database(tmp_path, capsys))
    try:
        folder = _key(store).parent
        folder.mkdir(mode=0o700, exist_ok=True)
        old, recent = folder / '.vault-approvals.key.old', folder / '.vault-approvals.key.recent'
        for f in (old, recent):
            f.write_text('x')
        os.utime(old, (1, 1))
        Approvals(store, Registry(store).audit).mac(VALUE)
        assert not old.exists() and recent.exists()                       # another start's file is left alone
    finally:
        store.close()


@contextlib.contextmanager
def _on(route):
    """As a request that came by this route (the MCP front sets it from the credential)."""
    from omnilink.secrets_api import _INTERFACE, _ROUTE
    tokens = _ROUTE.set(route), _INTERFACE.set('mcp-public' if route == 'public' else 'mcp')
    try:
        yield
    finally:
        _ROUTE.reset(tokens[0])
        _INTERFACE.reset(tokens[1])


@pytest.mark.parametrize('asked, other', [('private', 'public'), ('public', 'private')])
async def test_an_approval_is_released_only_on_the_route_it_was_asked_on(server, tmp_path, asked, other):  # noqa: F811
    name = 'secret/qg/api#token'

    async def get(a, route):
        with _on(route):
            return (await a.secrets.read('alice', [name], values=True))[name]

    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read'], approval='reads', public_route=True, created_by='test')
        assert await get(a, asked) == {'outcome': 'approval_required'}
        (entry,) = _held(a)
        assert entry['route'] == asked
        _decide(a, entry['id'])
        # The same principal and operation by the other route: held as a request of its own.
        assert await get(a, other) == {'outcome': 'approval_required'}
        (second,) = _held(a)
        assert second['route'] == other and second['id'] != entry['id']
        # The approval is still there for the route it was given to, once.
        assert await get(a, asked) == {'outcome': 'ok', 'value': 'qg-api-value'}
        assert await get(a, asked) == {'outcome': 'approval_required'}
        # Pending on both routes: two entries, each approved for itself.
        assert {e['route'] for e in _held(a)} == {'private', 'public'}


async def test_the_review_token_covers_the_route(server, tmp_path):  # noqa: F811
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read'], approval='reads', created_by='test')
        await a.call('get', {'names': ['secret/qg/api#token']})
        row = dict(a.runtime.store.query_one('SELECT * FROM vault_held'))
        assert review_token(row) != review_token({**row, 'route': 'public'})


@pytest.mark.parametrize('strict', [False, True])
async def test_a_presence_check_does_not_use_up_an_approval(server, tmp_path, strict):  # noqa: F811
    name = 'secret/qg/api#token'
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read'], approval='reads', created_by='test')
        # Not approved yet: a presence check is held like the read.
        assert (await a.call('status', {'names': [name]})).json()['names'][name] == {'outcome': 'approval_required'}
        (entry,) = _held(a)
        _decide(a, entry['id'])
        for _ in range(3):
            assert (await a.call('status', {'names': [name]})).json()['names'][name] == {'outcome': 'ok'}
        assert (await a.secrets.read('alice', [name], values=False, strict=strict))[name] == {'outcome': 'ok'}
        read = {'names': [name], 'strict': strict}
        assert (await a.call('get', read)).json()['names'][name] == {'outcome': 'ok', 'value': 'qg-api-value'}
        # Used by the read: now both are held again.
        assert (await a.call('get', read)).json()['names'][name] == {'outcome': 'approval_required'}
        assert (await a.call('status', {'names': [name]})).json()['names'][name] == {'outcome': 'approval_required'}


def _states(a):
    return {r['id']: r['state'] for r in a.runtime.store.query('SELECT id, state FROM vault_held')}


@contextlib.contextmanager
def _outage(reason):
    """The backend answers nothing but ``reason``, as when it is sealed or unreachable."""
    async def refuse(self, method, path, **_):
        if reason == 'sealed':
            return httpx.Response(503, json={'errors': ['Vault is sealed']})
        raise VaultError(reason)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(VaultClient, '_request', refuse)
        yield


OPERATIONS = {'get': {'names': ['secret/qg/api#token']}, 'get strict': {'names': ['secret/qg/api#token'], 'strict': True},
              'list': {'prefix': 'secret/qg/'}, 'meta': {'name': 'secret/qg/api'},
              'set': {'name': 'secret/qg/outage/new#token', 'value': VALUE, 'cas': 0},
              'set again': {'name': 'secret/qg/outage/kept#token', 'value': VALUE, 'cas': 1},
              'delete': {'name': 'secret/qg/outage/gone'}}


@pytest.mark.parametrize('case', OPERATIONS)
@pytest.mark.parametrize('reason', ['sealed', 'unavailable'])
async def test_an_outage_does_not_use_up_an_approval(server, tmp_path, case, reason):  # noqa: F811
    operation, body = case.split()[0], OPERATIONS[case]
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read', 'list', 'write', 'delete'], approval='reads', created_by='test')
        with contextlib.suppress(urllib.error.HTTPError):                # there already, from another case
            server.api('POST', 'secret/data/qg/outage/kept', {'data': {'token': 'kept'}, 'options': {'cas': 0}})
        await a.call(operation, body)
        (entry,) = _held(a)
        _decide(a, entry['id'])
        # Signed in already, so it is the operation the outage meets, not the login.
        identity = a.runtime.store.query_one("SELECT * FROM vault_identities WHERE principal_id = 'alice'")
        await a.secrets._client(identity)._ensure_token()
        with _outage(reason):
            assert (await a.call(operation, body)).json() == {'error': reason}
        assert _states(a) == {entry['id']: 'approved'}
        # The backend is back: the same operation runs, on the same approval, once.
        done = await a.call(operation, body)
        assert 'approval_required' not in done.text and 'sealed' not in done.text and 'unavailable' not in done.text
        assert _states(a) == {entry['id']: 'released'}


async def test_a_sealed_backend_keeps_the_approval_until_it_is_unsealed(tmp_path_factory, tmp_path):
    """The same against each real backend, sealed and unsealed, with a token already held."""
    import re

    from test_vault_backends import BINARIES
    from test_vault_secrets_api import server as provisioned
    for backend in sorted(BINARIES):
        class Request:
            param = backend
        making = provisioned.__wrapped__ if hasattr(provisioned, '__wrapped__') else provisioned._get_wrapped_function()
        steps = making(Request, tmp_path_factory)
        own = next(steps)
        (tmp_path / backend).mkdir()
        try:
            async with api(own, tmp_path / backend) as a:
                a.access.grant('alice', 'secret/qg/', ['read'], approval='reads', created_by='test')
                body = {'names': ['secret/qg/api#token']}
                await a.call('get', body)
                (entry,) = _held(a)
                _decide(a, entry['id'])
                assert (await a.call('status', body)).status_code == 200       # logs in: a token is held
                own.api('PUT', 'sys/seal', {})
                assert (await a.call('get', body)).json() == {'error': 'sealed'}
                assert _states(a) == {entry['id']: 'approved'}
                key = re.search(r'Unseal Key: (\S+)', (own.directory / 'server.log').read_text()).group(1)
                own.api('PUT', 'sys/unseal', {'key': key}, token=None)
                for _ in range(50):
                    got = (await a.call('get', body)).json()
                    if 'names' in got:
                        break
                    assert _states(a) == {entry['id']: 'approved'}
                    await asyncio.sleep(0.1)
                assert got['names'] == {'secret/qg/api#token': {'outcome': 'ok', 'value': 'qg-api-value'}}
                assert _states(a) == {entry['id']: 'released'}
        finally:
            steps.close()
            own.stop()


async def test_a_write_refused_for_its_fields_does_not_use_up_an_approval(server, tmp_path):  # noqa: F811
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['write'], approval='writes', created_by='test')
        made = server.api('POST', 'secret/data/qg/two-fields', {'data': {'token': 'one', 'user': 'two'}})
        body = {'name': 'secret/qg/two-fields#token', 'value': VALUE, 'cas': made['data']['version']}
        await a.call('set', body)
        (entry,) = _held(a)
        _decide(a, entry['id'])
        assert (await a.call('set', body)).json() == {'error': 'invalid'}
        assert _states(a) == {entry['id']: 'approved'}


async def test_one_approval_still_releases_once_when_used_concurrently(server, tmp_path):  # noqa: F811
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read'], approval='reads', created_by='test')
        body = {'names': ['secret/qg/api#token']}
        await a.call('get', body)
        (entry,) = _held(a)
        _decide(a, entry['id'])
        results = await asyncio.gather(*(a.call('get', body) for _ in range(6)))
        outcomes = [r.json()['names']['secret/qg/api#token']['outcome'] for r in results]
        assert sorted(outcomes) == ['approval_required'] * 5 + ['ok']
