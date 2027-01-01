"""OmniLink Vault: the expiry warnings when the clock they go by is set back (vault_expiry).

A warning that was said and is still owed to the audit log belongs to one login and one
expiry. It must outlive a clock that is set back before the record is written: said once,
and recorded once as the step that was said, whatever the clock shows meanwhile. Against
OpenBao and HashiCorp Vault in development mode (tests/test_vault_secrets_api.py). Expiry
times are the backend's own; only the clock put into ``Logins`` is moved.

That clock stands for the one the warnings go by. It was OmniLink's wall clock when these
tests were written, and is the backend's since: OmniLink's own takes no part any more, and
tests/test_vault_expiry_time.py shows that with no clock put in.
"""
import asyncio
import json

import pytest
from test_vault_expiry import _audit_down, _warnings
from test_vault_secrets_api import api, server  # noqa: F401  (the module-scoped fixture)

from omnilink import vault, vault_expiry
from omnilink.vault_expiry import DAY, KIND, Logins, step


class _Watch:
    """One runtime whose clock the test moves, by the days a login has left."""

    def __init__(self, a, tmp_path, caplog):
        self.a, self.caplog, self.clock, self.expires = a, caplog, [0.0], None
        self.path = tmp_path / 'gateway.db.credentials' / 'vault-login-warnings.json'
        self.logins = self.start()

    def start(self):
        """A restart: nothing in memory."""
        self.logins = Logins(self.a.runtime, wall=lambda: self.clock[0])
        return self.logins

    async def begin(self):
        await self.logins.check()
        self.expires = self.logins._found['alice'].expires
        return self

    async def at(self, days, *, restart=True):
        """A check with this many days left by OmniLink's clock, after a restart unless told not to."""
        self.clock[0] = self.expires - days * DAY
        return await (self.start() if restart else self.logins).check()

    def said(self, who="'alice'"):
        return [m for m in _warnings(self.caplog) if who in m]

    def recorded(self, who='alice'):
        return [(d['vault_expires'], d['vault_reason']) for p, d in self.a.audit(KIND) if p == who]

    def reasons(self, who='alice'):
        return [reason for _, reason in self.recorded(who)]

    def held(self):
        return json.loads(self.path.read_text())['warnings'] if self.path.exists() else {}


@pytest.mark.parametrize('left, back', [(13, 20), (6, 10), (6, 20), (2, 5), (2, 10), (2, 30), (0.5, 2), (0.5, 20),
                                        (-1, 0.5), (-1, 10), (-1, 20)])
async def test_a_warning_owed_is_recorded_as_it_was_said_when_the_clock_is_set_back(server, tmp_path, caplog,  # noqa: F811
                                                                                   left, back):
    """Every step, the expiry itself too, set back to an earlier step and to before any."""
    async with api(server, tmp_path, identities=('alice',)) as a:
        w = await _Watch(a, tmp_path, caplog).begin()
        with _audit_down(a.runtime):
            assert await w.at(left) is False
        assert len(w.said()) == 1 and w.held()['principal:alice'] == [vault_expiry._iso(w.expires), step(left)]
        # The audit log has recovered, and the clock was set back before the next check.
        assert await w.at(back) is True
        assert w.reasons() == [f'days_{step(left)}'] and not w.path.exists()
        for _ in range(2):
            assert await w.at(left) is True
        assert len(w.said()) == 1 and w.reasons() == [f'days_{step(left)}']


async def test_every_login_keeps_what_it_is_owed_through_a_clock_set_back(server, tmp_path, caplog):  # noqa: F811
    """The gateway's own login too."""
    async with api(server, tmp_path) as a:
        w = await _Watch(a, tmp_path, caplog).begin()
        w.expires = max(f.expires for f in w.logins._found.values())
        everyone = [('None', 'days_3'), ('alice', 'days_3'), ('bob', 'days_3')]
        recorded = lambda: sorted((str(p), d['vault_reason']) for p, d in a.audit(KIND))
        with _audit_down(a.runtime):
            await w.at(2)
            assert len(_warnings(caplog)) == 3
            for back in (5, 20, 10):
                assert await w.at(back) is False
            assert set(w.held()) == {'gateway', 'principal:alice', 'principal:bob'} and recorded() == []
        assert await w.at(20) is True
        assert recorded() == everyone and not w.path.exists()
        await w.at(2)
        assert len(_warnings(caplog)) == 3 and recorded() == everyone


@pytest.mark.parametrize('restart', [True, False])
async def test_a_clock_set_back_while_the_audit_log_refuses_loses_and_repeats_nothing(server, tmp_path, caplog,  # noqa: F811
                                                                                     restart):
    async with api(server, tmp_path, identities=('alice',)) as a:
        w = await _Watch(a, tmp_path, caplog).begin()
        with _audit_down(a.runtime):
            await w.at(6)
            owed = w.held()['principal:alice']
            for back in (20, 10, 8, 20):
                assert await w.at(back, restart=restart) is False   # still owed: tried again sooner
                assert w.held()['principal:alice'] == owed == [vault_expiry._iso(w.expires), 7]
            assert await w.at(6, restart=restart) is False
            assert len(w.said()) == 1 and w.reasons() == []
        assert await w.at(6, restart=restart) is True
        assert len(w.said()) == 1 and w.reasons() == ['days_7'] and not w.path.exists()


async def test_a_clock_set_back_again_and_again_repeats_nothing(server, tmp_path, caplog):  # noqa: F811
    async with api(server, tmp_path, identities=('alice',)) as a:
        w = await _Watch(a, tmp_path, caplog).begin()
        with _audit_down(a.runtime):
            await w.at(6)
            for _ in range(3):
                for days in (20, 6, 10, 6):
                    await w.at(days)
            assert len(w.said()) == 1 and w.reasons() == []
        for _ in range(3):
            for days in (20, 6, 10, 6):
                await w.at(days)
        assert len(w.said()) == 1 and w.reasons() == ['days_7'] and not w.path.exists()


async def test_the_later_steps_are_still_said_after_a_clock_set_back(server, tmp_path, caplog):  # noqa: F811
    async with api(server, tmp_path, identities=('alice',)) as a:
        w = await _Watch(a, tmp_path, caplog).begin()
        with _audit_down(a.runtime):
            await w.at(6)
        await w.at(20)
        expected = ['days_7']
        for days, text in ((2, 'within 3 days'), (0.5, 'within 1 day'), (-1, 'expired on')):
            for _ in range(2):
                await w.at(days)
            expected.append(f'days_{step(days)}')
            assert text in w.said()[-1] and w.reasons() == expected
        assert len(w.said()) == 4


async def test_a_step_owed_is_not_dropped_for_an_earlier_one_already_recorded(server, tmp_path, caplog):  # noqa: F811
    """Set back to a step the audit log has: the later one, said since, is still owed."""
    async with api(server, tmp_path, identities=('alice',)) as a:
        w = await _Watch(a, tmp_path, caplog).begin()
        await w.at(6)
        assert w.reasons() == ['days_7']
        with _audit_down(a.runtime):
            await w.at(2)
            assert len(w.said()) == 2 and w.held()['principal:alice'][1] == 3
        assert await w.at(6) is True
        assert w.reasons() == ['days_7', 'days_3'] and not w.path.exists()
        for _ in range(2):
            await w.at(2)
        assert len(w.said()) == 2 and w.reasons() == ['days_7', 'days_3']


async def test_what_is_owed_for_a_replaced_login_is_never_recorded_for_the_new_one(server, tmp_path, caplog):  # noqa: F811
    """Each record is for one expiry: the old login's step is not the new login's, and the
    new login's own survives the clock like any other."""
    async with api(server, tmp_path, identities=('alice',)) as a:
        w = await _Watch(a, tmp_path, caplog).begin()
        old = w.expires
        with _audit_down(a.runtime):
            await w.at(6)
            assert w.held()['principal:alice'] == [vault_expiry._iso(old), 7]
            await asyncio.sleep(1.1)                                # the backend's times are shown in seconds
            mount, role_id, _ = server.logins['alice']
            issued = server.api('POST', f'auth/{mount}/role/claude-code/secret-id')['data']['secret_id']
            a.access.set_identity('alice', mount, role_id, issued, set_by='test')
            await w.at(13)                                          # replaced, and the clock set back as well
            new = w.logins._found['alice'].expires
            assert new > old and len(w.said()) == 2
            assert 'within 14 days' in w.said()[-1] and vault_expiry._iso(new) in w.said()[-1]
            assert w.held()['principal:alice'] == [vault_expiry._iso(new), 14]
            w.expires = new
            assert await w.at(20) is False                          # further back: the new one is still owed
            assert w.held()['principal:alice'] == [vault_expiry._iso(new), 14]
        assert await w.at(20) is True
        assert w.recorded() == [(vault_expiry._iso(new), 'days_14')] and not w.path.exists()
        await w.at(13)
        assert len(w.said()) == 2 and w.recorded() == [(vault_expiry._iso(new), 'days_14')]


@pytest.mark.parametrize('damaged', [True, 3, 1.0])
async def test_a_damaged_record_and_a_clock_set_back_hide_nothing(server, tmp_path, caplog, damaged):  # noqa: F811
    async with api(server, tmp_path, identities=('alice',)) as a:
        w = await _Watch(a, tmp_path, caplog).begin()
        with _audit_down(a.runtime):
            await w.at(6)
        held = json.loads(w.path.read_text())
        held['warnings']['principal:alice'][1] = damaged
        w.path.write_text(json.dumps(held))                         # the checksum as it was
        await w.at(20)
        for _ in range(2):
            await w.at(2)
        assert len(w.said()) == 2 and 'within 3 days' in w.said()[-1]
        assert w.reasons() == ['days_3'] and not w.path.exists()


@pytest.mark.parametrize('change', ['no expiry', 'removed'])
async def test_a_login_that_is_gone_is_owed_nothing_whatever_the_clock_shows(server, tmp_path, caplog, change):  # noqa: F811
    async with api(server, tmp_path, identities=('alice',)) as a:
        w = await _Watch(a, tmp_path, caplog).begin()
        mount, role_id, _ = server.logins['alice']
        ttl = f'auth/{mount}/role/claude-code/secret-id-ttl'
        with _audit_down(a.runtime):
            await w.at(6)
            assert 'principal:alice' in w.held()
            if change == 'removed':
                a.access.remove_identity('alice')
            else:
                server.api('DELETE', ttl)
                server.api('POST', f'sys/auth/{mount}/tune', {'max_lease_ttl': '768h'})
                try:
                    issued = server.api('POST', f'auth/{mount}/role/claude-code/secret-id')['data']['secret_id']
                finally:
                    server.api('POST', ttl, {'secret_id_ttl': '768h'})
                a.access.set_identity('alice', mount, role_id, issued, set_by='test')
                # Not known yet, because the backend does not answer: kept, also with the clock set back.
                with pytest.MonkeyPatch.context() as patch:
                    async def refuse(self, method, path, **_):
                        raise vault.VaultError('unavailable')
                    patch.setattr(vault.VaultClient, '_request', refuse)
                    await w.at(20)
                assert 'principal:alice' in w.held()
            await w.at(20)
            assert 'principal:alice' not in w.held()
        for days in (20, 6, 6):
            await w.at(days)
        assert not w.path.exists() and w.reasons() == [] and len(w.said()) == 1


async def test_with_no_file_either_a_clock_set_back_repeats_nothing_while_the_gateway_runs(server, tmp_path,  # noqa: F811
                                                                                          monkeypatch, caplog):
    """Neither the audit log nor the file can be written: the gateway's memory is all there
    is, and it keeps what is owed through the clock too."""
    from omnilink.principal_credentials import SecretFiles

    def full(self, path, secret):
        raise OSError(28, 'No space left on device')
    async with api(server, tmp_path, identities=('alice',)) as a:
        w = await _Watch(a, tmp_path, caplog).begin()
        with _audit_down(a.runtime):
            with monkeypatch.context() as patch:
                patch.setattr(SecretFiles, 'write', full)
                await w.at(6, restart=False)
                for days in (20, 10, 6):
                    assert await w.at(days, restart=False) is False
                assert len(w.said()) == 1 and not w.path.exists()
            assert await w.at(20, restart=False) is False           # the disk has room again: kept in the file now
            assert w.held()['principal:alice'] == [vault_expiry._iso(w.expires), 7]
        assert await w.at(10) is True
        assert len(w.said()) == 1 and w.reasons() == ['days_7'] and not w.path.exists()
