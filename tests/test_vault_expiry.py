"""OmniLink Vault: when the stored logins expire (vault_expiry).

Against OpenBao and HashiCorp Vault in development mode, provisioned with the real
administrator tool. ``alice`` signs in as the AppRole ``claude-code`` and ``bob`` as
``backup-job`` (tests/test_vault_secrets_api.py). Expiry times are the backend's own; only
OmniLink's clock is moved, to reach each warning.
"""
import asyncio
import contextlib
import json
import logging
import os
import re
import subprocess
import sys
import time
import urllib.error
from datetime import datetime

import pytest
from test_front import Setup
from test_vault_secrets_api import api, server, va  # noqa: F401  (the module-scoped fixture)

from omnilink import vault, vault_expiry
from omnilink.vault_expiry import DAY, KIND, STEPS, Logins, step

OLD_RUNTIME = 'path "omnilink/data/*" {\n  capabilities = ["read"]\n}\n'


@contextlib.contextmanager
def _swapped(server, name, text):
    """A policy as it was before this right existed, for the length of a test."""
    was = server.api('GET', f'sys/policies/acl/{name}')['data']['policy']
    server.api('PUT', f'sys/policies/acl/{name}', {'policy': text})
    try:
        yield
    finally:
        server.api('PUT', f'sys/policies/acl/{name}', {'policy': was})


def _real_expiry(server, mount, role, secret_id):
    found = server.api('POST', f'auth/{mount}/role/{role}/secret-id/lookup', {'secret_id': secret_id})['data']
    return datetime.fromisoformat(re.sub(r'\.\d+', '', found['expiration_time']).replace('Z', '+00:00')).timestamp()


def _by(logins):
    return {e['principal']: e for e in logins.view()}


def _warnings(caplog):
    return [r.getMessage() for r in caplog.records if 'vault login of' in r.getMessage()]


# -- the right to look up, and nothing more -------------------------------------------------------------------------

def test_each_login_can_look_up_only_its_own_role_and_change_nothing(server):  # noqa: F811
    """Role isolation on the real backend: agents, services and the gateway, including two
    principals of the same name on the two mounts."""
    c = va.Client(f'http://127.0.0.1:{server.dev_port}', '', None, 'root')
    for kind in ('agents', 'services'):
        va.add_principal(c, kind, 'same-name')
    roles = {('approle-agents', 'claude-code'), ('approle-services', 'backup-job'), ('approle-omnilink', 'omnilink'),
             ('approle-agents', 'same-name'), ('approle-services', 'same-name')}
    held = {}
    for mount, role in roles:
        role_id = server.api('GET', f'auth/{mount}/role/{role}/role-id')['data']['role_id']
        issued = server.api('POST', f'auth/{mount}/role/{role}/secret-id')['data']
        token = server.api('POST', f'auth/{mount}/login', {'role_id': role_id, 'secret_id': issued['secret_id']},
                           token=None)['auth']['client_token']
        held[mount, role] = token, issued['secret_id'], issued['secret_id_accessor']

    def status(method, path, body, token):
        try:
            server.api(method, path, body, token=token)
        except urllib.error.HTTPError as exc:
            return exc.code
        return 200

    for (mount, role), (token, _, _) in held.items():
        for (other_mount, other), (_, secret_id, accessor) in held.items():
            base = f'auth/{other_mount}/role/{other}'
            own = (mount, role) == (other_mount, other)
            assert status('POST', f'{base}/secret-id/lookup', {'secret_id': secret_id}, token) == (200 if own else 403), \
                (mount, role, other_mount, other)
            # Not even for its own role: issue, list, look up by accessor, revoke, read or change the role.
            for method, path, body in (
                    ('POST', 'secret-id', {}), ('LIST', 'secret-id', None),
                    ('POST', 'custom-secret-id', {'secret_id': 'chosen-by-the-caller'}),
                    ('POST', 'secret-id-accessor/lookup', {'secret_id_accessor': accessor}),
                    ('POST', 'secret-id-accessor/destroy', {'secret_id_accessor': accessor}),
                    ('POST', 'secret-id/destroy', {'secret_id': secret_id}),
                    ('GET', 'role-id', None), ('POST', 'role-id', {'role_id': 'x'}), ('GET', '', None),
                    ('POST', 'secret-id-ttl', {'secret_id_ttl': '9000h'}), ('POST', '', {'secret_id_ttl': '9000h'}),
                    ('DELETE', '', None)):
                assert status(method, f'{base}/{path}'.rstrip('/'), body, token) == 403, (mount, role, method, path)


def test_the_policies_hold_only_the_lookup_and_pass_the_lint():
    agent = va.login_policy('agents', 'demo')
    assert re.findall(r'path "([^"]+)" \{\s+capabilities = (\[.*?\])', agent) == [
        ('auth/approle-agents/role/demo/secret-id/lookup', '["update"]')]
    assert re.findall(r'path "([^"]+)" \{\s+capabilities = (\[.*?\])', va.RUNTIME_POLICY) == [
        ('omnilink/data/*', '["read"]'), ('auth/approle-omnilink/role/omnilink/secret-id/lookup', '["update"]')]
    assert va.lint('omnilink-runtime', va.RUNTIME_POLICY) == []
    for name in ('demo', 'omnilink', 'for-human'):                  # names of reserved mounts too
        assert va.lint(f'login-agents-{name}', va.login_policy('agents', name)) == []


@pytest.mark.parametrize('name, path', [(name, path) for name in ('login-agents-demo', 'omnilink-runtime', 'p-demo-ro')
                                        for path in (
    'auth/approle-agents/role/demo/secret-id', 'auth/approle-agents/role/demo/secret-id/destroy',
    'auth/approle-agents/role/demo/secret-id-accessor/destroy', 'auth/approle-agents/role/demo/custom-secret-id',
    'auth/approle-agents/role/demo/role-id', 'auth/approle-agents/role/demo', 'auth/approle-agents/role/*',
    'auth/approle-agents/role/+/secret-id/lookup', 'auth/approle-agents/role/other/secret-id/lookup',
    'auth/approle-services/role/demo/secret-id/lookup', 'auth/+/role/demo/secret-id', 'auth/*')])
def test_a_policy_in_place_that_reaches_more_of_the_logins_is_reported(name, path):
    """What the backend monitor runs on every policy it finds (monitor.py, full)."""
    assert va.lint(name, f'path "{path}" {{ capabilities = ["update"] }}')


def test_a_login_policy_that_reaches_anything_else_is_reported():
    extra = '\npath "secret/data/demo/*" { capabilities = ["read"] }\n'
    assert va.lint('login-agents-demo', va.login_policy('agents', 'demo') + extra)
    assert va.lint('omnilink-manager', va.manager_policy(['demo'])) == [] == va.lint('monitor', va.MONITOR_POLICY)


async def test_a_policy_already_too_broad_is_not_used_and_is_reported(server, tmp_path, monkeypatch):  # noqa: F811
    """OmniLink cannot narrow what the backend allows. With a policy that would let every
    login issue and destroy logins, a check still only signs in and looks its own up, and
    the text read back from the backend is reported."""
    broad = ('path "auth/approle-agents/role/claude-code/secret-id" { capabilities = ["update", "list"] }\n'
             'path "auth/approle-agents/role/claude-code/secret-id/destroy" { capabilities = ["update"] }\n')
    calls, real = [], vault.VaultClient._request

    async def request(self, method, path, **kwargs):
        calls.append((method, path))
        return await real(self, method, path, **kwargs)
    monkeypatch.setattr(vault.VaultClient, '_request', request)
    async with api(server, tmp_path, identities=('alice',)) as a:
        with _swapped(server, 'login-agents-claude-code', va.login_policy('agents', 'claude-code') + broad):
            stored = lambda: sorted(server.api('LIST', 'auth/approle-agents/role/claude-code/secret-id')['data']['keys'])
            before = stored()
            logins = Logins(a.runtime)
            await logins.check()
            assert _by(logins)['alice']['state'] == 'ok' and stored() == before
            text = server.api('GET', 'sys/policies/acl/login-agents-claude-code')['data']['policy']
            assert len(va.lint('login-agents-claude-code', text)) == 2
    assert calls == [(method, f'/v1/auth/{mount}/{path}') for mount, role in (
        ('approle-omnilink', 'omnilink'), ('approle-agents', 'claude-code'))
        for method, path in (('POST', 'login'), ('POST', f'role/{role}/secret-id/lookup'))]


# -- the expiry -----------------------------------------------------------------------------------------------------

def test_the_steps():
    assert [step(d) for d in (32, 14.01, 14, 7.5, 7, 3, 2, 1, 0.5, 0, -1)] == \
        [None, None, 14, 14, 7, 3, 3, 1, 1, 0, 0]


async def test_the_expiry_shown_is_the_backends_own(server, tmp_path):  # noqa: F811
    async with api(server, tmp_path) as a:
        logins = Logins(a.runtime)
        before = _by(logins)
        assert set(before) == {None, 'alice', 'bob'}
        assert {(e['state'], e['expires_at'], e['days_left']) for e in before.values()} == {('pending', None, None)}
        assert await logins.check() is True
        shown = _by(logins)
        for principal in ('alice', 'bob'):
            mount, _, secret_id = server.logins[principal]
            role = {'alice': 'claude-code', 'bob': 'backup-job'}[principal]
            real = _real_expiry(server, mount, role, secret_id)
            assert shown[principal]['expires_at'] == vault_expiry._iso(real)
            assert shown[principal]['state'] == 'ok' and shown[principal]['days_left'] == 31
        gateway = open(vault.current().secret_id_file).read().strip()
        assert shown[None]['expires_at'] == vault_expiry._iso(
            _real_expiry(server, 'approle-omnilink', 'omnilink', gateway))
        assert [shown[p]['kind'] for p in (None, 'alice', 'bob')] == ['gateway', 'agents', 'services']
        assert logins.summary() == {'soonest_days': 31, 'step': None, 'expired': 0, 'warnings': 0, 'refused': 0, 'unknown': 0}


async def test_each_warning_is_given_once_also_after_a_restart(server, tmp_path, caplog):  # noqa: F811
    async with api(server, tmp_path, identities=('alice',)) as a:
        clock = [0.0]
        logins = Logins(a.runtime, wall=lambda: clock[0])
        await logins.check()
        expires = logins._found['alice'].expires
        # The gateway's own login was issued at another moment: watch alice's alone.
        said = lambda: [m for m in _warnings(caplog) if "'alice'" in m]
        clock[0] = expires - 20 * DAY
        await logins.check()
        assert said() == []
        expected = 0
        for days in STEPS:
            clock[0] = expires - days * DAY + 60
            for _ in range(3):
                await logins.check()
            expected += 1
            assert len(said()) == expected and f'within {days} day' in said()[-1]
            # A restart: nothing in memory. The audit log remembers.
            logins = Logins(a.runtime, wall=lambda: clock[0])
            await logins.check()
            assert len(said()) == expected
            assert _by(logins)['alice']['warning'] == days and _by(logins)['alice']['days_left'] == days - 1
        clock[0] = expires + 60
        await logins.check()
        await logins.check()
        assert len(said()) == expected + 1 and 'expired on' in said()[-1]
        events = [d for p, d in a.audit(KIND) if p == 'alice']
        assert [d['vault_reason'] for d in events] == ['days_14', 'days_7', 'days_3', 'days_1', 'days_0']
        assert {d['vault_expires'] for d in events} == {vault_expiry._iso(expires)}
        assert all(set(d) == {'vault_reason', 'vault_expires'} for d in events)


async def test_after_a_long_stop_only_the_step_reached_is_said_and_a_new_login_starts_again(server, tmp_path, caplog):  # noqa: F811
    async with api(server, tmp_path, identities=('alice',)) as a:
        clock = [0.0]
        logins = Logins(a.runtime, wall=lambda: clock[0])
        await logins.check()
        first = logins._found['alice'].expires
        clock[0] = first - 2 * DAY
        await logins.check()
        said = [m for m in _warnings(caplog) if "'alice'" in m]
        assert len(said) == 1 and 'within 3 days' in said[0]
        # Replaced: the new login's own expiry counts, not the old one's.
        await asyncio.sleep(1.1)                                    # the backend's times are shown in seconds
        mount, role_id, _ = server.logins['alice']
        issued = server.api('POST', f'auth/{mount}/role/claude-code/secret-id')['data']['secret_id']
        a.access.set_identity('alice', mount, role_id, issued, set_by='test')
        clock[0] = first - 20 * DAY
        await logins.check()
        second = logins._found['alice'].expires
        assert second > first and _by(logins)['alice']['warning'] is None
        clock[0] = second - 13 * DAY
        await logins.check()
        said = [m for m in _warnings(caplog) if "'alice'" in m]
        assert len(said) == 2 and 'within 14 days' in said[1]


async def test_of_several_logins_the_strip_goes_by_the_most_urgent(server, tmp_path):  # noqa: F811
    async with api(server, tmp_path) as a:
        for who, role, hours in (('alice', 'claude-code', 240), ('bob', 'backup-job', 12)):
            mount, role_id, _ = server.logins[who]
            issued = server.api('POST', f'auth/{mount}/role/{role}/secret-id', {'ttl': f'{hours}h'})['data']['secret_id']
            a.access.set_identity(who, mount, role_id, issued, set_by='test')
        logins = Logins(a.runtime)
        assert await logins.check() is True
        assert {who: e['warning'] for who, e in _by(logins).items()} == {None: None, 'alice': 14, 'bob': 1}
        assert logins.summary() == {'soonest_days': 0, 'step': 1, 'expired': 0, 'warnings': 2, 'refused': 0, 'unknown': 0}


@contextlib.contextmanager
def _audit_down(runtime):
    """The database refuses the audit record; what the log holds can still be read."""
    with runtime.store.transaction() as conn:
        conn.execute(f"CREATE TRIGGER audit_down BEFORE INSERT ON audit_events WHEN NEW.kind = '{KIND}'"
                     " BEGIN SELECT RAISE(ABORT, 'refused for a test'); END")
    try:
        yield
    finally:
        with runtime.store.transaction() as conn:
            conn.execute('DROP TRIGGER audit_down')


async def test_a_warning_the_audit_log_missed_is_recorded_once_it_recovers(server, tmp_path, caplog):  # noqa: F811
    async with api(server, tmp_path, identities=('alice',)) as a:
        clock = [0.0]
        start = lambda: Logins(a.runtime, wall=lambda: clock[0])
        said = lambda: [m for m in _warnings(caplog) if "'alice'" in m]
        recorded = lambda: [d['vault_reason'] for p, d in a.audit(KIND) if p == 'alice']
        logins = start()
        await logins.check()
        expires = logins._found['alice'].expires
        clock[0] = expires - 6 * DAY
        with _audit_down(a.runtime):
            for _ in range(3):
                assert await logins.check() is False                # tried again sooner
            assert len(said()) == 1 and recorded() == []
            # That it could not be recorded is said once too, not at every check.
            assert len([r for r in caplog.records if 'could not be audited' in r.getMessage()]) == 1
        # Recovered: recorded, without being said again.
        assert await logins.check() is True
        assert len(said()) == 1 and recorded() == ['days_7']
        await logins.check()
        assert recorded() == ['days_7']
        for _ in range(2):                                          # and so a restart does not repeat it
            logins = start()
            await logins.check()
            assert len(said()) == 1 and recorded() == ['days_7']


@pytest.mark.parametrize('recovered', [True, False])
async def test_a_restart_before_the_record_is_tried_again_repeats_nothing(server, tmp_path, caplog, recovered):  # noqa: F811
    """The gateway stops with a record owed: after the audit log recovered but before the
    next check, or while it still refuses. Every login, the gateway's own too."""
    async with api(server, tmp_path) as a:
        clock = [0.0]
        start = lambda: Logins(a.runtime, wall=lambda: clock[0])
        logins = start()
        await logins.check()
        clock[0] = max(f.expires for f in logins._found.values()) - 2 * DAY
        recorded = lambda: sorted((str(p), d['vault_reason']) for p, d in a.audit(KIND))
        everyone = [('None', 'days_3'), ('alice', 'days_3'), ('bob', 'days_3')]
        with _audit_down(a.runtime):
            await logins.check()
            assert len(_warnings(caplog)) == 3 and recorded() == []
            if not recovered:
                for _ in range(2):
                    assert await start().check() is False
                assert len(_warnings(caplog)) == 3 and recorded() == []
        for _ in range(3):
            assert await start().check() is True
            assert len(_warnings(caplog)) == 3 and recorded() == everyone


async def test_what_is_owed_is_kept_in_a_private_file_only_while_owed(server, tmp_path, caplog):  # noqa: F811
    async with api(server, tmp_path, identities=('alice',)) as a:
        clock = [0.0]
        start = lambda: Logins(a.runtime, wall=lambda: clock[0])
        path = tmp_path / 'gateway.db.credentials' / 'vault-login-warnings.json'
        said = lambda: len([m for m in _warnings(caplog) if "'alice'" in m])
        logins = start()
        await logins.check()
        expires = logins._found['alice'].expires
        clock[0] = expires - 10 * DAY
        await logins.check()
        assert said() == 1 and not path.exists()                    # recorded at once: no file
        with _audit_down(a.runtime):
            clock[0] = expires - 2 * DAY
            await start().check()
            assert said() == 2 and path.stat().st_mode & 0o777 == 0o600
            held = json.loads(path.read_text())['warnings']
            assert held['principal:alice'] == [vault_expiry._iso(expires), 3] and set(held) == {'gateway', 'principal:alice'}
            clock[0] = expires - DAY / 2                            # a further step, after a restart
            await start().check()
            await start().check()
            assert said() == 3 and json.loads(path.read_text())['warnings']['principal:alice'][1] == 1
            # Damaged, a link, or readable by others: not trusted, and nothing fails.
            text = path.read_text()
            for damage in ('{', '[]', '{"principal:alice": 1}', '{"principal:alice": ["x", "y"]}', '[' * 100_000,
                           '{"warnings": 1, "sha256": 1}', _sealed([]), _sealed({'principal:alice': 3}),
                           _sealed({'principal:alice': ['soon', 3]}), _sealed({'principal:alice': [3, 3]}),
                           _sealed({'principal:alice': [vault_expiry._iso(expires), 1, 1]})):
                path.write_text(damage)
                assert start()._owed.get('alice') is None
            path.write_text(text)
            path.chmod(0o644)
            assert start()._owed.get('alice') is None
            path.chmod(0o600)
            real = path.rename(path.with_name('elsewhere'))
            path.symlink_to(real)
            assert start()._owed.get('alice') is None
            path.unlink()
            real.rename(path)
        await start().check()
        assert said() == 3 and not path.exists()
        assert [d['vault_reason'] for p, d in a.audit(KIND) if p == 'alice'] == ['days_14', 'days_1']


def _sealed(warnings):
    """A pending-warning file as OmniLink writes one, its checksum right for what it holds."""
    import hashlib
    text = json.dumps(warnings, sort_keys=True)
    return json.dumps({'warnings': warnings, 'sha256': hashlib.sha256(text.encode()).hexdigest()})


@pytest.mark.parametrize('damaged, checksum', [
    *((value, 'kept') for value in (True, False, 1, 3, 0, 3.0)),        # a number OmniLink might have written too
    *((value, 'made right') for value in (True, False, 3.0, 1.0, '3', None, [3], -1, 2))])
async def test_a_damaged_step_never_hides_a_warning(server, tmp_path, caplog, damaged, checksum):  # noqa: F811
    """A record owed for the 7-day step is damaged, and the 3-day step is reached. The
    warning must be given, and the audit log must not say so without it."""
    async with api(server, tmp_path, identities=('alice',)) as a:
        clock = [0.0]
        start = lambda: Logins(a.runtime, wall=lambda: clock[0])
        path = tmp_path / 'gateway.db.credentials' / 'vault-login-warnings.json'
        said = lambda: [m for m in _warnings(caplog) if "'alice'" in m]
        logins = start()
        await logins.check()
        expires = logins._found['alice'].expires
        clock[0] = expires - 6 * DAY
        with _audit_down(a.runtime):
            await logins.check()
        held = json.loads(path.read_text())
        assert len(said()) == 1 and held['warnings']['principal:alice'][1] == 7
        held['warnings']['principal:alice'][1] = damaged
        path.write_text(json.dumps(held) if checksum == 'kept' else _sealed(held['warnings']))
        clock[0] = expires - 2 * DAY
        await start().check()
        assert len(said()) == 2 and 'within 3 days' in said()[-1]
        await start().check()
        assert len(said()) == 2 and not path.exists()
        assert [d['vault_reason'] for p, d in a.audit(KIND) if p == 'alice'] == ['days_3']


@pytest.mark.parametrize('change', ['no expiry', 'removed'])
async def test_what_is_owed_for_a_login_that_is_gone_is_dropped(server, tmp_path, caplog, change):  # noqa: F811
    async with api(server, tmp_path, identities=('alice',)) as a:
        clock = [0.0]
        start = lambda: Logins(a.runtime, wall=lambda: clock[0])
        path = tmp_path / 'gateway.db.credentials' / 'vault-login-warnings.json'
        held = lambda: json.loads(path.read_text())['warnings'] if path.exists() else {}
        logins = start()
        await logins.check()
        clock[0] = logins._found['alice'].expires - 2 * DAY
        mount, role_id, _ = server.logins['alice']
        ttl = f'auth/{mount}/role/claude-code/secret-id-ttl'
        with _audit_down(a.runtime):
            await logins.check()
            assert 'principal:alice' in held()
            if change == 'removed':
                a.access.remove_identity('alice')
            else:
                # The mount's limit would apply to a role without one: a login of its own, for good.
                server.api('DELETE', ttl)
                server.api('POST', f'sys/auth/{mount}/tune', {'max_lease_ttl': '768h'})
                try:
                    issued = server.api('POST', f'auth/{mount}/role/claude-code/secret-id')['data']['secret_id']
                finally:
                    server.api('POST', ttl, {'secret_id_ttl': '768h'})
                a.access.set_identity('alice', mount, role_id, issued, set_by='test')
                # Not known yet, because the backend does not answer: kept, whoever asks.
                with pytest.MonkeyPatch.context() as patch:
                    async def refuse(self, method, path, **_):
                        raise vault.VaultError('unavailable')
                    patch.setattr(vault.VaultClient, '_request', refuse)
                    await logins.check()
                    await start().check()
                assert 'principal:alice' in held()
            await logins.check()
            assert 'principal:alice' not in held()                  # also while the audit log refuses
            if change == 'no expiry':
                assert _by(logins)['alice']['state'] == 'no_expiry'
        for _ in range(2):
            await start().check()
        assert not path.exists()                                    # the gateway's own was recorded
        assert [p for p, _ in a.audit(KIND)] == [None]
        assert len([m for m in _warnings(caplog) if "'alice'" in m]) == 1


async def test_a_file_that_cannot_be_written_is_said_and_only_a_restart_repeats(server, tmp_path, monkeypatch, caplog):  # noqa: F811
    from omnilink.principal_credentials import SecretFiles

    def full(self, path, secret):
        raise OSError(28, 'No space left on device')
    async with api(server, tmp_path, identities=('alice',)) as a:
        clock = [0.0]
        logins = Logins(a.runtime, wall=lambda: clock[0])
        said = lambda: len([m for m in _warnings(caplog) if "'alice'" in m])
        await logins.check()
        clock[0] = logins._found['alice'].expires - 2 * DAY
        with _audit_down(a.runtime):
            with monkeypatch.context() as patch:
                patch.setattr(SecretFiles, 'write', full)
                for _ in range(3):
                    await logins.check()
                assert said() == 1
                assert len([r for r in caplog.records if 'could not be kept in a file' in r.getMessage()]) == 1
            await logins.check()                                    # the disk has room again
            await Logins(a.runtime, wall=lambda: clock[0]).check()
            assert said() == 1


async def test_the_next_step_and_a_new_login_are_warned_of_after_a_missed_record(server, tmp_path, caplog):  # noqa: F811
    async with api(server, tmp_path, identities=('alice',)) as a:
        clock = [0.0]
        logins = Logins(a.runtime, wall=lambda: clock[0])
        said = lambda: [m for m in _warnings(caplog) if "'alice'" in m]
        recorded = lambda: [d['vault_reason'] for p, d in a.audit(KIND) if p == 'alice']
        await logins.check()
        expires = logins._found['alice'].expires
        with _audit_down(a.runtime):
            clock[0] = expires - 13 * DAY
            await logins.check()
            clock[0] = expires - 6 * DAY                            # a further step, still unrecorded
            await logins.check()
            assert len(said()) == 2 and recorded() == []
        await logins.check()
        assert len(said()) == 2 and recorded() == ['days_7']        # the step reached: it covers the earlier one
        # Replaced while a record is owed: nothing is recorded for the old login.
        with _audit_down(a.runtime):
            clock[0] = expires - 2 * DAY
            await logins.check()
            assert len(said()) == 3
        await asyncio.sleep(1.1)
        mount, role_id, _ = server.logins['alice']
        issued = server.api('POST', f'auth/{mount}/role/claude-code/secret-id')['data']['secret_id']
        a.access.set_identity('alice', mount, role_id, issued, set_by='test')
        clock[0] = expires - 20 * DAY
        assert await logins.check() is True
        assert len(said()) == 3 and recorded() == ['days_7']


async def test_a_memory_that_cannot_be_read_holds_back_no_other_login(server, tmp_path, monkeypatch, caplog):  # noqa: F811
    async with api(server, tmp_path) as a:
        clock = [0.0]
        logins = Logins(a.runtime, wall=lambda: clock[0])
        await logins.check()
        clock[0] = max(f.expires for f in logins._found.values()) - 2 * DAY
        real = Logins._recorded_step

        def recorded_step(self, principal, stamp):
            if principal is None:
                raise RuntimeError('database detail')
            return real(self, principal, stamp)
        with monkeypatch.context() as patch:
            patch.setattr(Logins, '_recorded_step', recorded_step)
            assert await logins.check() is False
            assert await logins.check() is False
        assert len(_warnings(caplog)) == 2                          # alice and bob, once each
        assert 'database detail' not in caplog.text
        assert await logins.check() is True
        assert len(_warnings(caplog)) == 3


@pytest.mark.parametrize('restart', [True, False])
@pytest.mark.parametrize('down', [True, False])
@pytest.mark.parametrize('back_to', [10, 20])
async def test_a_clock_set_back_changes_nothing_that_was_said(server, tmp_path, caplog, back_to, down, restart):  # noqa: F811
    """The 7-day warning is said and owed; the clock is then set back to where the 14-day
    step, or none, is due, while the audit log still refuses or once it has recovered."""
    async with api(server, tmp_path, identities=('alice',)) as a:
        clock = [0.0]
        logins = Logins(a.runtime, wall=lambda: clock[0])
        path = tmp_path / 'gateway.db.credentials' / 'vault-login-warnings.json'
        said = lambda: [m for m in _warnings(caplog) if "'alice'" in m]
        recorded = lambda: [d['vault_reason'] for p, d in a.audit(KIND) if p == 'alice']

        async def at(days):
            nonlocal logins
            clock[0] = expires - days * DAY
            if restart:
                logins = Logins(a.runtime, wall=lambda: clock[0])
            return await logins.check()
        await logins.check()
        expires = logins._found['alice'].expires
        with _audit_down(a.runtime):
            assert await at(6) is False
            if down:
                for _ in range(2):
                    assert await at(back_to) is False               # still owed, and still tried
                assert json.loads(path.read_text())['warnings']['principal:alice'][1] == 7
        for days in (back_to, back_to, 6, 6, back_to, 5):
            assert await at(days) is True
            assert len(said()) == 1 and recorded() == ['days_7'] and not path.exists()
        await at(2)                                                 # a further step is said as ever
        await at(back_to)
        await at(2)
        assert len(said()) == 2 and 'within 3 days' in said()[1] and recorded() == ['days_7', 'days_3']


@pytest.mark.parametrize('seed', range(8))
def test_any_order_of_events_gives_each_warning_once_and_records_what_was_given(tmp_path, caplog, seed):
    """Random sequences of clock changes in both directions, audit failures and recoveries,
    restarts and replaced logins, against a model: per login, only a step further than any
    said is said, once, and the audit log ends up with the furthest one that was, and
    nothing that was not. No backend: what it answers is given."""
    import random
    from types import SimpleNamespace
    from omnilink.core.registry import Registry
    from omnilink.core.store import Store
    store = Store(tmp_path / 'gateway.db')
    try:
        runtime = SimpleNamespace(store=store, registry=Registry(store))
        path = tmp_path / 'gateway.db.credentials' / 'vault-login-warnings.json'
        rng, clock, base = random.Random(seed), [0.0], 1_800_000_000
        login = vault_expiry.Login(None, 'gateway', None)
        for sequence in range(25):
            start = lambda: Logins(runtime, wall=lambda: clock[0])
            # Two logins that take turns; each sequence has its own.
            expiries = [base + (sequence * 2 + n) * 100 * DAY for n in range(2)]
            current, logins, down, story = expiries[0], start(), False, []
            said = {e: [] for e in expiries}                        # the model: the steps said, by login
            given = {e: set() for e in expiries}                    # the same, never forgotten
            recorded = lambda e: [int(json.loads(r['detail'])['vault_reason'][5:]) for r in store.query(
                'SELECT detail FROM audit_events WHERE kind = ? ORDER BY id', (KIND,))
                if json.loads(r['detail'])['vault_expires'] == vault_expiry._iso(e)]
            events = rng.choices(('clock', 'clock', 'clock', 'audit', 'restart', 'replace', 'same'), k=14)
            for event in (*events, 'up', 'same', 'restart'):
                if event == 'clock':
                    clock[0] = current - rng.choice((20, 14, 13.9, 10, 7, 6, 3.1, 3, 2, 1, 0.5, 0, -2)) * DAY
                elif event == 'restart':
                    logins = start()
                elif event == 'replace':
                    left = current
                    current = expiries[current == expiries[0]]
                    clock[0] += rng.choice((0, 100, -100)) * DAY
                    said[left] = said[left] and [min(recorded(left))] if recorded(left) else []     # else forgotten
                elif event in ('audit', 'up') and (event == 'audit' or down):
                    down = not down
                    with store.transaction() as conn:
                        conn.execute('CREATE TRIGGER audit_down BEFORE INSERT ON audit_events BEGIN'
                                     " SELECT RAISE(ABORT, 'refused for a test'); END" if down else 'DROP TRIGGER audit_down')
                story.append((event, round((current - clock[0]) / DAY, 1), down))
                before = len(_warnings(caplog))
                # Now and then the backend's time is not known: nothing new is said, what is owed is recorded.
                known = event in ('up', 'same', 'restart') or rng.random() > 0.2
                settled = logins._warn(login, current, clock[0] if known else None)
                reached = step((current - clock[0]) / DAY) if known else None
                new = reached is not None and all(reached < s for s in said[current])
                if new:
                    said[current].append(reached)
                    given[current].add(reached)
                assert len(_warnings(caplog)) - before == new, story
                assert settled is not path.exists(), story
                assert all(set(recorded(e)) <= given[e] for e in expiries), story      # only what was given
            assert not down and settled, story
            for expires in expiries:
                assert len(set(recorded(expires))) == len(recorded(expires)), story        # none twice
                assert recorded(expires) == sorted(recorded(expires), reverse=True), story
            assert min(recorded(current), default=None) == min(said[current], default=None), story
    finally:
        store.close()


async def test_a_login_put_back_is_not_warned_of_again(server, tmp_path, caplog):  # noqa: F811
    async with api(server, tmp_path, identities=('alice',)) as a:
        clock = [0.0]
        start = lambda: Logins(a.runtime, wall=lambda: clock[0])
        said = lambda: len([m for m in _warnings(caplog) if "'alice'" in m])
        mount, role_id, first = server.logins['alice']
        logins = start()
        await logins.check()
        clock[0] = logins._found['alice'].expires - 2 * DAY
        await logins.check()
        assert said() == 1
        await asyncio.sleep(1.1)
        other = server.api('POST', f'auth/{mount}/role/claude-code/secret-id')['data']['secret_id']
        for secret_id, expected in ((other, 2), (first, 2), (other, 2)):
            a.access.set_identity('alice', mount, role_id, secret_id, set_by='test')
            await start().check()
            await logins.check()
            assert said() == expected


# -- what a check must not disturb --------------------------------------------------------------------------------

async def test_without_the_right_the_expiry_is_unknown_and_everything_works(server, tmp_path, caplog):  # noqa: F811
    async with api(server, tmp_path) as a:
        a.access.grant('alice', 'secret/qg/', ['read'], created_by='test')
        with _swapped(server, 'omnilink-runtime', OLD_RUNTIME), \
                _swapped(server, 'login-agents-claude-code', 'path "sys/nothing" { capabilities = ["deny"] }'):
            logins = Logins(a.runtime)
            assert await logins.check() is True                     # answered: asked again in an hour, not at once
            shown = _by(logins)
            for principal in (None, 'alice'):
                assert shown[principal]['state'] == 'no_permission'
                assert shown[principal]['expires_at'] is shown[principal]['days_left'] is None
            assert shown['bob']['state'] == 'ok'
            assert logins.summary()['unknown'] == 2
            assert (await a.call('get', {'names': ['secret/qg/api#token']})).json()['names'][
                'secret/qg/api#token']['value'] == 'qg-api-value'
            assert await vault.client().check(vault.Reference.parse('omnilink/upstreams/qg/shared#token')) == 'ok'
        assert _warnings(caplog) == [] and a.audit(KIND) == []


@pytest.mark.parametrize('reason', ['sealed', 'unavailable'])
async def test_a_failed_check_keeps_what_is_known_and_does_not_hold_back_real_calls(server, tmp_path, monkeypatch,  # noqa: F811
                                                                                     caplog, reason):
    import httpx
    async with api(server, tmp_path, identities=('alice',)) as a:
        a.access.grant('alice', 'secret/qg/', ['read'], created_by='test')
        name = {'names': ['secret/qg/api#token']}
        assert (await a.call('get', name)).status_code == 200
        real = a.secrets._clients.copy()
        tokens = {k: c._token for k, c in real.items()}
        logins = Logins(a.runtime)
        await logins.check()
        known = _by(logins)['alice']['expires_at']

        async def refuse(self, method, path, **_):
            if reason == 'sealed':
                return httpx.Response(503)
            raise vault.VaultError('unavailable')
        with monkeypatch.context() as patch:
            patch.setattr(vault.VaultClient, '_request', refuse)
            assert await logins.check() is False                    # tried again sooner
        assert _by(logins)['alice']['state'] == reason and _by(logins)['alice']['expires_at'] == known
        # The clients real calls use were not touched: same token, no back-off, nothing logged.
        assert {k: c._token for k, c in real.items()} == tokens
        assert all(c._backoff_until == 0 for c in real.values())
        assert (await a.call('get', name)).status_code == 200
        assert not [r for r in caplog.records if r.name == 'omnilink.vault']


async def test_a_revoked_or_unreadable_login_is_said_as_such(server, tmp_path):  # noqa: F811
    async with api(server, tmp_path, identities=('alice',)) as a:
        mount, role_id, _ = server.logins['alice']
        issued = server.api('POST', f'auth/{mount}/role/claude-code/secret-id')['data']['secret_id']
        a.access.set_identity('alice', mount, role_id, issued, set_by='test')
        logins = Logins(a.runtime)
        await logins.check()
        known = _by(logins)['alice']['expires_at']
        server.api('POST', f'auth/{mount}/role/claude-code/secret-id/destroy', {'secret_id': issued})
        await logins.check()
        assert _by(logins)['alice']['state'] == 'refused' and _by(logins)['alice']['expires_at'] == known
        assert logins.summary()['refused'] == 1
        os.unlink(a.runtime.store.query_one('SELECT secret_id_file AS f FROM vault_identities')['f'])
        await logins.check()
        assert _by(logins)['alice']['state'] == 'unreadable'


async def test_a_suspended_login_is_not_used(server, tmp_path, monkeypatch):  # noqa: F811
    async with api(server, tmp_path) as a:
        used, real = [], vault_expiry.look_up

        async def look_up(config):
            used.append(config.approle_mount)
            return await real(config)
        monkeypatch.setattr(vault_expiry, 'look_up', look_up)
        a.access.suspend('alice', True)
        logins = Logins(a.runtime)
        await logins.check()
        assert used == ['approle-omnilink', 'approle-services'] and _by(logins)['alice']['state'] == 'suspended'
        a.access.suspend('alice', False)
        a.access.suspend(None, True)                                # the kill switch: no principal
        used.clear()
        await logins.check()
        assert used == ['approle-omnilink']


async def test_nothing_of_a_login_is_logged_audited_or_shown(server, tmp_path, monkeypatch, caplog):  # noqa: F811
    caplog.set_level(logging.DEBUG)
    seen, real = [], vault.VaultClient._request

    async def request(self, method, path, **kwargs):
        response = await real(self, method, path, **kwargs)
        with contextlib.suppress(ValueError):
            body = response.json()
            seen.extend(str(v) for part in ('auth', 'data') for v in (body.get(part) or {}).values()
                        if isinstance(v, str) and len(v) > 15 and not re.match(r'\d{4}-', v))
        return response
    monkeypatch.setattr(vault.VaultClient, '_request', request)
    async with api(server, tmp_path) as a:
        clock = [0.0]
        logins = Logins(a.runtime, wall=lambda: clock[0])
        await logins.check()
        clock[0] = logins._found['alice'].expires + DAY             # every login warns
        await logins.check()
        assert len(_warnings(caplog)) == 3
        config = vault.current()
        secrets = [open(f).read().strip() for f in (config.role_id_file, config.secret_id_file)]
        secrets += [s for _, role_id, secret_id in server.logins.values() for s in (role_id, secret_id)]
        assert len(seen) >= 6                                       # tokens and accessors the backend returned
        text = '\n'.join(r.getMessage() for r in caplog.records) + json.dumps(
            [dict(e) for e in a.runtime.registry.audit.events()]) + json.dumps([logins.view(), logins.summary()]) \
            + repr(logins._found)
        assert [s for s in secrets + seen if s in text] == []


async def test_the_watcher_survives_any_failure(server, tmp_path, monkeypatch, caplog):  # noqa: F811
    async with api(server, tmp_path) as a:
        logins, calls = Logins(a.runtime), []

        async def check():
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError('secret detail')
            return True
        monkeypatch.setattr(logins, 'check', check)
        monkeypatch.setattr(vault_expiry, 'RETRY', 0.01)
        task = asyncio.create_task(logins.watch())
        for _ in range(100):
            if len(calls) >= 2:
                break
            await asyncio.sleep(0.02)
        assert len(calls) == 2 and not task.done()                  # then it waits the full interval
        assert 'RuntimeError' in caplog.text and 'secret detail' not in caplog.text
        task.cancel()


# -- the gateway and the management API ----------------------------------------------------------------------------

@pytest.mark.parametrize('up', [True, False])
def test_a_real_gateway_checks_at_start_and_serves_with_the_backend_down(server, tmp_path, up):  # noqa: F811
    import httpx
    from conftest import free_port
    config = server.config()
    if up:                                                          # a login with five days left
        server.api('POST', 'auth/approle-omnilink/role/omnilink/secret-id-ttl', {'secret_id_ttl': '120h'})
    try:
        role_id, secret_id = server.approle_files(stem=f'process-{up}')
    finally:
        server.api('POST', 'auth/approle-omnilink/role/omnilink/secret-id-ttl', {'secret_id_ttl': '768h'})
    file = tmp_path / 'vault.json'
    file.write_text(json.dumps({'vault': {
        'address': config.address if up else f'https://127.0.0.1:{free_port()}', 'ca_file': config.ca_file,
        'server_name': config.server_name, 'approle': {'role_id_file': str(role_id), 'secret_id_file': str(secret_id)}}}))
    setup = Setup(tmp_path)
    setup.write(setup.config())
    port, log = free_port(), tmp_path / 'gateway.log'
    with log.open('w') as out:
        process = subprocess.Popen([sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), '--port', str(port),
                                    '--admin-port', str(free_port()), '--vault', str(file)], stdout=out, stderr=out)
    try:
        deadline, status = time.monotonic() + 40, None
        while time.monotonic() < deadline and process.poll() is None:
            with contextlib.suppress(httpx.HTTPError):
                status = httpx.post(f'http://127.0.0.1:{port}/mcp', json={}).status_code
            if status is not None and (not up or 'within 7 days' in log.read_text()):
                break
            time.sleep(0.2)
        text = log.read_text()
        assert process.poll() is None and status == 401, text[-2000:]
        assert text.count('the vault login of the gateway expires within 7 days') == (1 if up else 0), text[-2000:]
    finally:
        process.terminate()
        assert process.wait(20) is not None


def test_a_real_gateway_killed_while_a_record_is_owed_does_not_warn_again(server, tmp_path):  # noqa: F811
    """SIGKILL, so nothing is put in order at the stop: first while the audit log refuses,
    then once it has recovered."""
    import sqlite3
    from conftest import free_port
    config = server.config()
    server.api('POST', 'auth/approle-omnilink/role/omnilink/secret-id-ttl', {'secret_id_ttl': '120h'})
    try:
        role_id, secret_id = server.approle_files(stem='killed')
    finally:
        server.api('POST', 'auth/approle-omnilink/role/omnilink/secret-id-ttl', {'secret_id_ttl': '768h'})
    file = tmp_path / 'vault.json'
    file.write_text(json.dumps({'vault': {
        'address': config.address, 'ca_file': config.ca_file, 'server_name': config.server_name,
        'approle': {'role_id_file': str(role_id), 'secret_id_file': str(secret_id)}}}))
    setup = Setup(tmp_path)
    setup.write(setup.config())
    owed = tmp_path / 'gateway.db.credentials' / 'vault-login-warnings.json'

    def database(sql):
        with contextlib.closing(sqlite3.connect(setup.database, timeout=20)) as conn, conn:
            return conn.execute(sql).fetchall()

    def run(until, *, vault=True):
        """Start it, wait for ``until``, kill it; its log."""
        log = tmp_path / 'run.log'
        with log.open('w') as out:
            process = subprocess.Popen([
                sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), '--port', str(free_port()),
                '--admin-port', str(free_port()), *(['--vault', str(file)] if vault else [])], stdout=out, stderr=out)
        try:
            deadline = time.monotonic() + 40
            while not until(log.read_text()):
                assert process.poll() is None and time.monotonic() < deadline, log.read_text()[-2000:]
                time.sleep(0.1)
            return log.read_text()
        finally:
            process.kill()
            process.wait(20)

    recorded = lambda: database(f"SELECT count(*) FROM audit_events WHERE kind = '{KIND}'")[0][0]
    warning, refused = 'the vault login of the gateway expires', 'could not be audited'
    run(lambda log: setup.database.exists() and database(
        "SELECT count(*) FROM sqlite_master WHERE name = 'audit_events'")[0][0], vault=False)
    database(f"CREATE TRIGGER audit_down BEFORE INSERT ON audit_events WHEN NEW.kind = '{KIND}'"
             " BEGIN SELECT RAISE(ABORT, 'refused for a test'); END")
    first = run(lambda log: refused in log)
    assert first.count(warning) == 1 and owed.exists() and recorded() == 0
    assert run(lambda log: refused in log).count(warning) == 0
    database('DROP TRIGGER audit_down')
    assert run(lambda log: recorded() == 1 and not owed.exists()).count(warning) == 0
    # Nothing is left to do, so nothing shows that the check ran: the ones above took under a second.
    ended = time.monotonic() + 8
    assert run(lambda log: time.monotonic() > ended).count(warning) == 0 and recorded() == 1


async def test_the_management_api_shows_logins_to_administrators_only(server, tmp_path):  # noqa: F811
    from omnilink.management import AUDIT_EXPORT, Management
    import httpx
    async with api(server, tmp_path) as a:
        plane = Management(a.runtime)
        viewer = a.runtime.admins.create('watcher', 'viewer')
        logins = vault_expiry.shared(a.runtime)
        logins._wall = lambda: clock[0]
        clock = [0.0]
        await logins.check()
        clock[0] = min(f.expires for f in logins._found.values()) - 2.5 * DAY
        await logins.check()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=plane.app()), base_url='http://127.0.0.1') as http:
            get = lambda path, token: http.get(f'/api/v1{path}', headers={'Authorization': f'Bearer {token}'})
            shown = (await get('/vault/logins', a.tokens['admin'])).json()
            assert shown['configured'] is True and [e['principal'] for e in shown['logins']] == [None, 'alice', 'bob']
            assert all(set(e) == {'principal', 'kind', 'state', 'expires_at', 'days_left', 'warning', 'checked_at'}
                       for e in shown['logins'])
            assert {e['warning'] for e in shown['logins']} == {3}
            assert (await get('/vault/logins', viewer)).status_code == 403
            # Every role sees that something needs attention, not whose login it is.
            status = (await get('/vault/status', viewer)).json()['logins']
            assert status == {'soonest_days': 2, 'step': 3, 'expired': 0, 'warnings': 3, 'refused': 0, 'unknown': 0}
        for detail in (d for _, d in a.audit(KIND)):
            assert all(AUDIT_EXPORT[k](v) for k, v in detail.items())       # shown on the audit page
