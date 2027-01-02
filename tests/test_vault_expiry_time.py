"""OmniLink Vault: the time a login's expiry is measured against (vault_expiry).

The time left is the backend's ``expiration_time`` minus the backend's own time, read from
the same answers that carry the expiry. OmniLink's wall clock takes no part: wrong, set
forward or set back, it changes no warning. Between checks, and while the backend does not
answer, the last reading runs on by a steady clock, for a day at most. Without a time that
can be trusted the time left is Unknown, and nothing is said.

Against OpenBao and HashiCorp Vault in development mode (tests/test_vault_secrets_api.py).
No clock is put in here: ``Logins(runtime)`` is what the gateway runs. Logins get real
lifetimes from the backend (``ttl``), and real time passes where a test needs it to.
"""
import asyncio
import contextlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import time
from email.utils import formatdate, parsedate_to_datetime

import httpx
import pytest
from conftest import free_port
from test_front import Setup
from test_vault_expiry import _audit_down, _real_expiry, _warnings
from test_vault_secrets_api import api, server  # noqa: F401  (the module-scoped fixture)

from omnilink import vault, vault_expiry
from omnilink.vault_expiry import DAY, KIND, Logins

HOUR = 3600
FILE = 'gateway.db.credentials/vault-login-warnings.json'


def _issue(server, a, ttl):  # noqa: F811
    """A login of alice's own that lasts ``ttl`` from now, by the backend."""
    mount, role_id, _ = server.logins['alice']
    secret_id = server.api('POST', f'auth/{mount}/role/claude-code/secret-id', {'ttl': ttl})['data']['secret_id']
    a.access.set_identity('alice', mount, role_id, secret_id, set_by='test')
    return _real_expiry(server, mount, 'claude-code', secret_id), secret_id


def _said(caplog):
    return [m for m in _warnings(caplog) if "'alice'" in m]


def _recorded(a):
    return [(d['vault_expires'], d['vault_reason']) for p, d in a.audit(KIND) if p == 'alice']


def _reasons(a):
    return [reason for _, reason in _recorded(a)]


def _row(logins, principal='alice'):
    return next(e for e in logins.view() if e['principal'] == principal)


def _untimed(caplog):
    return [r.getMessage() for r in caplog.records if 'time could not be read' in r.getMessage()]


@contextlib.contextmanager
def _answers(change):
    """The backend's real answers, changed on their way as a fault or an intermediary might."""
    real = vault.VaultClient._request

    async def changed(self, method, path, **kwargs):
        response = await real(self, method, path, **kwargs)
        change(response, path)
        return response
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(vault.VaultClient, '_request', changed)
        yield


@contextlib.contextmanager
def _unreachable():
    async def refuse(self, method, path, **_):
        raise vault.VaultError('unavailable')
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(vault.VaultClient, '_request', refuse)
        yield


@contextlib.contextmanager
def _steady_clock():
    """OmniLink's steady clock, moved on by the test: ``later[0]`` seconds."""
    later = [0.0]
    began = time.monotonic()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(vault_expiry, '_steady', lambda: time.monotonic() - began + 1000.0 + later[0], raising=False)
        yield later


def _drop(response, path):
    del response.headers['date']


def _put(value):
    return lambda response, path: response.headers.__setitem__('date', value)


def _swap(old, new):
    return lambda response, path: response.headers.__setitem__('date', response.headers['date'].replace(old, new))


def _other_weekday(response, path):
    date = response.headers['date']
    response.headers['date'] = ('Mon' if date[:3] != 'Mon' else 'Tue') + date[3:]


def _twice(other=None):
    def change(response, path):
        date = response.headers['date']
        kept = [(k, v) for k, v in response.headers.multi_items() if k.lower() != 'date']
        response.headers = httpx.Headers([*kept, ('date', date), ('date', other or date)])
    return change


def _add(name, value):
    return lambda response, path: response.headers.__setitem__(name, value)


def _shift(seconds, only=''):
    """The time in the answers moved, as a clock that is wrong would give it."""
    def change(response, path):
        if only in path:
            when = parsedate_to_datetime(response.headers['date']).timestamp()
            response.headers['date'] = formatdate(when + seconds, usegmt=True)
    return change


def _only(part, change):
    return lambda response, path: change(response, path) if part in path else None


# -- the backend's clock, not OmniLink's ---------------------------------------------------------------------------

@pytest.mark.parametrize('ttl, days, warning', [('480h', 19, None), ('320h', 13, 14), ('120h', 4, 7), ('48h', 1, 3),
                                                ('12h', 0, 1)])
async def test_the_time_left_is_the_backends_own_and_each_step_is_said_once(server, tmp_path, caplog,  # noqa: F811
                                                                           ttl, days, warning):
    """Logins that really last so long, and a gateway that puts no clock in."""
    async with api(server, tmp_path, identities=('alice',)) as a:
        expires, _ = _issue(server, a, ttl)
        logins = Logins(a.runtime)
        for _ in range(3):
            assert await logins.check() is True
        for _ in range(2):                                          # a restart: nothing in memory
            logins = Logins(a.runtime)
            assert await logins.check() is True
        row = _row(logins)
        assert (row['state'], row['expires_at'], row['days_left'], row['warning']) == \
            ('ok', vault_expiry._iso(expires), days, warning)
        if warning is None:
            assert _said(caplog) == [] and _recorded(a) == []
        else:
            assert len(_said(caplog)) == 1 and f'within {warning} day' in _said(caplog)[0]
            assert _recorded(a) == [(vault_expiry._iso(expires), f'days_{warning}')]
        assert not (tmp_path / FILE).exists()


async def test_omnilinks_own_clock_set_forward_or_back_changes_nothing(server, tmp_path, caplog, monkeypatch):  # noqa: F811
    """A login with five days left, and a wall clock that is days out, again and again."""
    async with api(server, tmp_path, identities=('alice',)) as a:
        expires, _ = _issue(server, a, '120h')
        out, real = [0.0], time.time
        monkeypatch.setattr(time, 'time', lambda: real() + out[0])
        logins = Logins(a.runtime)
        for days in (0, 4.6, -30, 12, -3, 0, 400, -400, 0):
            out[0] = days * DAY
            assert await logins.check() is True
            assert await Logins(a.runtime).check() is True
            row = _row(logins)
            assert (row['state'], row['days_left'], row['warning']) == ('ok', 4, 7)
            for moved in (2, -2, 400):                              # and between checks: the page reads no wall clock
                out[0] = (days + moved) * DAY
                row = _row(logins)
                assert (row['days_left'], row['warning'], logins.summary()['step']) == (4, 7, 7)
        out[0] = 0.0
        assert len(_said(caplog)) == 1 and 'within 7 days' in _said(caplog)[0]
        assert _recorded(a) == [(vault_expiry._iso(expires), 'days_7')]


@pytest.mark.parametrize('days, text', [(14, 'within 14 days'), (1, 'within 1 day')])
async def test_a_step_is_said_when_real_time_reaches_it(server, tmp_path, caplog, days, text):  # noqa: F811
    """A login made a few seconds short of a step: nothing before, the warning after."""
    async with api(server, tmp_path, identities=('alice',)) as a:
        made = time.monotonic()
        expires, _ = _issue(server, a, f'{days * DAY + 10}s')
        logins = Logins(a.runtime)
        assert await logins.check() is True
        early = time.monotonic() - made
        before = len(_said(caplog)), _row(logins)['warning']
        while time.monotonic() - made < 13:
            await asyncio.sleep(0.5)
        assert _row(logins)['warning'] == days                      # the page, between checks
        assert await logins.check() is True
        assert len(_said(caplog)) == before[0] + 1 and text in _said(caplog)[-1]
        assert _recorded(a)[-1] == (vault_expiry._iso(expires), f'days_{days}')
        # The first check came before the step, unless this machine took eight seconds over it.
        assert early > 8 or before == ((1, 3) if days == 1 else (0, None))


async def test_a_login_that_runs_out_is_said_to_have_expired(server, tmp_path, caplog):  # noqa: F811
    """Real time again. Once the backend's time is past the expiry the login is said to have
    expired, whether the backend refuses the sign-in at once (OpenBao, within a second) or
    still accepts it for a while (HashiCorp Vault 2.2.2, for most of a minute). Once it is
    refused, the last reading of the backend's time, run on, still shows why."""
    async with api(server, tmp_path, identities=('alice',)) as a:
        made = time.monotonic()
        expires, _ = _issue(server, a, '12s')
        logins = Logins(a.runtime)
        await logins.check()
        assert len(_said(caplog)) == 1 and 'within 1 day' in _said(caplog)[0]
        while time.monotonic() - made < 14.5:
            await asyncio.sleep(0.5)

        def shown():
            row = _row(logins)
            assert (row['expires_at'], row['days_left'], row['warning']) == (vault_expiry._iso(expires), 0, 0)
            assert len(_said(caplog)) == 2 and 'expired on' in _said(caplog)[1]
            assert _reasons(a) == ['days_1', 'days_0']
            return row['state']
        for _ in range(2):
            await logins.check()
        assert shown() in ('ok', 'refused')
        while shown() != 'refused':                                 # the backend comes to refuse it
            assert time.monotonic() - made < 150
            await asyncio.sleep(2)
            await logins.check()
        summary = logins.summary()
        assert (summary['expired'], summary['refused'], summary['step']) == (1, 1, 0)


# -- a time that cannot be trusted ---------------------------------------------------------------------------------

UNTRUSTED = {
    'no header': (_drop, 'missing'),
    'no header on the sign-in': (_only('/login', _drop), 'missing'),
    'no header on the lookup': (_only('/lookup', _drop), 'missing'),
    'empty': (_put(''), 'malformed'),
    'the old RFC 850 form': (_put('Thursday, 31-Dec-26 15:00:00 GMT'), 'malformed'),
    'the asctime form': (_put('Thu Dec 31 15:00:00 2026'), 'malformed'),
    'a numeric zone': (_swap('GMT', '+0000'), 'malformed'),
    'another zone': (_swap('GMT', 'UTC'), 'malformed'),
    'the wrong weekday': (_other_weekday, 'malformed'),
    'seconds since 1970': (_put('1798729200'), 'malformed'),
    'an ISO time': (_put('2026-12-31T15:00:00Z'), 'malformed'),
    'a day that does not exist': (_put('Tue, 30 Feb 2027 10:00:00 GMT'), 'malformed'),
    'more after it': (_swap('GMT', 'GMT, Thu, 01 Jan 2026 00:00:00 GMT'), 'malformed'),
    'two the same': (_twice(), 'repeated'),
    'two that differ': (_twice('Thu, 01 Jan 2026 00:00:00 GMT'), 'repeated'),
    'through an intermediary': (_add('via', '1.1 edge'), 'intermediary'),
    'from a cache': (_add('age', '3600'), 'intermediary'),
    'the lookup later than the time that passed': (_shift(+30, '/lookup'), 'inconsistent'),
    'the lookup earlier than the sign-in': (_shift(-30, '/lookup'), 'inconsistent'),
    'before the login was made': (_shift(-40 * DAY), 'incompatible'),
    'after the login expired': (_shift(+40 * DAY), 'incompatible'),
}


@pytest.mark.parametrize('case', sorted(UNTRUSTED))
async def test_without_a_time_to_trust_the_time_left_is_unknown_and_nothing_is_said(server, tmp_path, caplog,  # noqa: F811
                                                                                   case):
    """Five days left, so a warning is due. OmniLink's own clock is right, and is not used."""
    change, why = UNTRUSTED[case]
    async with api(server, tmp_path, identities=('alice',)) as a:
        expires, secret_id = _issue(server, a, '120h')
        logins = Logins(a.runtime)
        with _answers(change):
            for _ in range(2):
                assert await logins.check() is False                # tried again sooner
            assert await Logins(a.runtime).check() is False         # and after a restart
            row = _row(logins)
            assert (row['state'], row['expires_at'], row['days_left'], row['warning']) == \
                ('no_time', vault_expiry._iso(expires), None, None)
            assert logins.summary() == {'soonest_days': None, 'step': None, 'expired': 0, 'warnings': 0, 'refused': 0,
                                        'unknown': 2}
            assert _warnings(caplog) == [] and a.audit(KIND) == [] and not (tmp_path / FILE).exists()
        # Said once for each login and each gateway run, with the reason as one word and nothing of the answer.
        told = _untimed(caplog)
        assert len(told) == 4 and len(set(told)) == 2 and all(f'({why})' in m for m in told)
        assert secret_id not in caplog.text and '1.1 edge' not in caplog.text and '31-Dec-26' not in caplog.text
        # The backend's own answers again: the warning that was due.
        assert await logins.check() is True
        row = _row(logins)
        assert (row['state'], row['days_left'], row['warning']) == ('ok', 4, 7)
        assert len(_said(caplog)) == 1 and _recorded(a) == [(vault_expiry._iso(expires), 'days_7')]


@pytest.mark.parametrize('text, good', [
    ('Thu, 31 Dec 2026 15:00:00 GMT', True), ('Sun, 06 Nov 1994 08:49:37 GMT', True),
    ('Tue, 29 Feb 2028 23:59:59 GMT', True), ('thu, 31 Dec 2026 15:00:00 GMT', False),
    ('Thu, 31 Dec 2026 15:00:00 gmt', False), ('Thu, 31 Dec 2026 15:00:00', False),
    ('Thu, 31 Dec 2026 15:00:00 GMT ', False), (' Thu, 31 Dec 2026 15:00:00 GMT', False),
    ('Thu, 31 Dec 2026 15:00:60 GMT', False), ('Thu, 31 Dec 2026 24:00:00 GMT', False),
    ('Thu, 1 Dec 2026 15:00:00 GMT', False), ('Thu,  31 Dec 2026 15:00:00 GMT', False),
    ('Thu, 31 Dec 26 15:00:00 GMT', False), ('Thu, 31 December 2026 15:00:00 GMT', False),
    ('Thu, 31 Dec 2026 15:00 GMT', False), ('Thu, 31 Dec 2026 15:00:00.5 GMT', False),
    ('Thu, 31 Dec 2026 15:00:00 GMT\n', False), ('Thu, ٣١ Dec 2026 15:00:00 GMT', False), ('', False)])
def test_only_the_one_form_http_gives_is_read_as_a_time(text, good):
    """RFC 9110, 5.6.7: the fixed-length form, in GMT, with the weekday that the day has."""
    read = vault_expiry._http_date
    if good:
        assert read(text) == parsedate_to_datetime(text).timestamp()
    else:
        with pytest.raises(Exception) as caught:
            read(text)
        assert type(caught.value).__name__ == '_NoTime' and caught.value.why == 'malformed'


async def test_a_check_is_still_one_sign_in_and_one_lookup(server, tmp_path, monkeypatch):  # noqa: F811
    """The time is read from the answers a check already gets: no other call is made."""
    calls, real = [], vault.VaultClient._request

    async def noted(self, method, path, **kwargs):
        calls.append((method, path))
        return await real(self, method, path, **kwargs)
    monkeypatch.setattr(vault.VaultClient, '_request', noted)
    async with api(server, tmp_path, identities=('alice',)) as a:
        assert await Logins(a.runtime).check() is True
    assert calls == [('POST', '/v1/auth/approle-omnilink/login'),
                     ('POST', '/v1/auth/approle-omnilink/role/omnilink/secret-id/lookup'),
                     ('POST', '/v1/auth/approle-agents/login'),
                     ('POST', '/v1/auth/approle-agents/role/claude-code/secret-id/lookup')]


# -- the last reading, run on by a steady clock --------------------------------------------------------------------

@pytest.mark.parametrize('fault', ['the backend does not answer', 'its time cannot be read'])
async def test_the_last_reading_runs_on_for_a_day_and_then_the_time_left_is_unknown(server, tmp_path, caplog,  # noqa: F811
                                                                                   fault):
    """Three days and an hour left. Two hours on, the 3-day step is reached, by the reading
    run on. A day on, the reading is too old to use."""
    state = 'unavailable' if fault == 'the backend does not answer' else 'no_time'
    async with api(server, tmp_path, identities=('alice',)) as a:
        expires, _ = _issue(server, a, '73h')
        with _steady_clock() as later:
            logins = Logins(a.runtime)
            assert await logins.check() is True
            assert len(_said(caplog)) == 1 and 'within 7 days' in _said(caplog)[0]
            with (_unreachable() if state == 'unavailable' else _answers(_drop)):
                later[0] = 2 * HOUR
                assert _row(logins)['warning'] == 3                 # the page, before the next check
                for _ in range(2):
                    assert await logins.check() is False
                row = _row(logins)
                assert (row['state'], row['expires_at'], row['days_left'], row['warning']) == \
                    (state, vault_expiry._iso(expires), 2, 3)
                assert len(_said(caplog)) == 2 and 'within 3 days' in _said(caplog)[1]
                assert _reasons(a) == ['days_7', 'days_3']
                # The log does not call unknown what the page still shows, and says it once.
                mine = lambda: [m for m in _untimed(caplog) if "'alice'" in m]
                assert [('its last reading is used' in m, 'is unknown' in m) for m in mine()] == \
                    ([(True, False)] if state == 'no_time' else [])
                later[0] = DAY - 60                                 # just inside a day
                await logins.check()
                assert _row(logins)['days_left'] == 2 and len(_said(caplog)) == 2
                later[0] = DAY + 60                                 # past it
                for _ in range(2):
                    assert await logins.check() is False
                row = _row(logins)
                assert (row['state'], row['expires_at'], row['days_left'], row['warning']) == \
                    (state, vault_expiry._iso(expires), None, None)
                assert logins.summary()['unknown'] == 2 and logins.summary()['warnings'] == 0
                assert ['is unknown' in m for m in mine()] == ([False, True] if state == 'no_time' else [])
                later[0] = 60 * DAY                                 # however long: nothing is made up
                await logins.check()
                assert _row(logins)['days_left'] is None and len(_said(caplog)) == 2
                later[0] = -HOUR                                    # a steady clock that went back is not one
                await logins.check()
                assert _row(logins)['days_left'] is None and len(_said(caplog)) == 2
            # The backend answers again, with its own time: three days and an hour, as it was.
            assert await logins.check() is True
            row = _row(logins)
            assert (row['state'], row['days_left'], row['warning']) == ('ok', 3, 7)
            assert len(_said(caplog)) == 2 and _reasons(a) == ['days_7', 'days_3']


async def test_a_real_backend_that_stops_answering_and_answers_again(server, tmp_path, caplog):  # noqa: F811
    """The backend process itself is stopped (SIGSTOP) and continued."""
    async with api(server, tmp_path, identities=('alice',)) as a:
        expires, _ = _issue(server, a, '120h')
        logins = Logins(a.runtime)
        assert await logins.check() is True
        server.process.send_signal(signal.SIGSTOP)
        try:
            assert await asyncio.wait_for(logins.check(), 30) is False
            row = _row(logins)
            assert (row['state'], row['expires_at'], row['days_left'], row['warning']) == \
                ('unavailable', vault_expiry._iso(expires), 4, 7)
            # A restart meanwhile: nothing is known, and nothing is said.
            again = Logins(a.runtime)
            assert await asyncio.wait_for(again.check(), 30) is False
            row = _row(again)
            assert (row['state'], row['expires_at'], row['days_left'], row['warning']) == ('unavailable', None, None, None)
        finally:
            server.process.send_signal(signal.SIGCONT)
        assert await again.check() is True and _row(again)['days_left'] == 4
        assert len(_said(caplog)) == 1 and _reasons(a) == ['days_7']


# -- what is owed, without a time ----------------------------------------------------------------------------------

async def test_what_is_owed_is_kept_and_recorded_without_a_time_to_trust(server, tmp_path, caplog):  # noqa: F811
    """The record is of what was said: it needs no clock. Restarts throughout."""
    async with api(server, tmp_path, identities=('alice',)) as a:
        expires, _ = _issue(server, a, '120h')
        path, start = tmp_path / FILE, lambda: Logins(a.runtime)
        owed = [vault_expiry._iso(expires), 7]
        with _audit_down(a.runtime):
            assert await start().check() is False
            assert len(_said(caplog)) == 1 and json.loads(path.read_text())['warnings']['principal:alice'] == owed
            for _ in range(2):
                assert await start().check() is False
            with _answers(_drop):                                   # no time either
                for _ in range(2):
                    assert await start().check() is False
                assert json.loads(path.read_text())['warnings']['principal:alice'] == owed
            with _unreachable():                                    # no answer at all
                assert await start().check() is False
                assert json.loads(path.read_text())['warnings']['principal:alice'] == owed
            assert len(_said(caplog)) == 1 and _recorded(a) == []
        # The audit log recovers while the time still cannot be read.
        with _answers(_drop):
            logins = start()
            assert await logins.check() is False
            assert _recorded(a) == [(vault_expiry._iso(expires), 'days_7')] and not path.exists()
            assert (_row(logins)['state'], _row(logins)['days_left']) == ('no_time', None)
            assert await start().check() is False
        for _ in range(2):
            assert await start().check() is True
        assert len(_said(caplog)) == 1 and _recorded(a) == [(vault_expiry._iso(expires), 'days_7')]


async def test_a_damaged_record_may_repeat_a_warning_and_hides_none(server, tmp_path, caplog):  # noqa: F811
    async with api(server, tmp_path, identities=('alice',)) as a:
        expires, _ = _issue(server, a, '120h')
        path = tmp_path / FILE
        with _audit_down(a.runtime):
            await Logins(a.runtime).check()
        held = json.loads(path.read_text())
        assert len(_said(caplog)) == 1 and held['warnings']['principal:alice'][1] == 7
        held['warnings']['principal:alice'][1] = 1                  # a later step, the checksum as it was
        path.write_text(json.dumps(held))
        for _ in range(2):
            assert await Logins(a.runtime).check() is True
        assert len(_said(caplog)) == 2 and 'within 7 days' in _said(caplog)[1]
        assert _recorded(a) == [(vault_expiry._iso(expires), 'days_7')] and not path.exists()


# -- logins that change --------------------------------------------------------------------------------------------

async def test_a_login_replaced_revoked_or_removed(server, tmp_path, caplog):  # noqa: F811
    async with api(server, tmp_path, identities=('alice',)) as a:
        path = tmp_path / FILE
        first, _ = _issue(server, a, '120h')
        logins = Logins(a.runtime)
        await logins.check()
        assert len(_said(caplog)) == 1 and 'within 7 days' in _said(caplog)[0]
        # Replaced by one that lasts longer: its own expiry counts, from the start.
        second, secret_id = _issue(server, a, '320h')
        for _ in range(2):
            assert await logins.check() is True
        assert second > first and (_row(logins)['days_left'], _row(logins)['warning']) == (13, 14)
        assert len(_said(caplog)) == 2 and 'within 14 days' in _said(caplog)[1]
        assert _recorded(a) == [(vault_expiry._iso(first), 'days_7'), (vault_expiry._iso(second), 'days_14')]
        # Revoked at the backend: refused, and what was learned still holds while the reading is fresh.
        mount, _, _ = server.logins['alice']
        server.api('POST', f'auth/{mount}/role/claude-code/secret-id/destroy', {'secret_id': secret_id})
        fresh = Logins(a.runtime)
        await fresh.check()
        assert (_row(fresh)['state'], _row(fresh)['expires_at']) == ('refused', None)       # after a restart: not known
        for _ in range(2):
            await logins.check()
        row = _row(logins)
        assert (row['state'], row['expires_at'], row['days_left'], row['warning']) == \
            ('refused', vault_expiry._iso(second), 13, 14)
        assert len(_said(caplog)) == 2
        # Replaced again while a record is owed, then removed.
        third, _ = _issue(server, a, '48h')
        with _audit_down(a.runtime):
            await logins.check()
            assert len(_said(caplog)) == 3 and 'within 3 days' in _said(caplog)[2]
            assert json.loads(path.read_text())['warnings']['principal:alice'] == [vault_expiry._iso(third), 3]
            a.access.remove_identity('alice')
            await logins.check()
            assert 'principal:alice' not in (json.loads(path.read_text())['warnings'] if path.exists() else {})
        await logins.check()
        assert [e['principal'] for e in logins.view()] == [None]
        assert len(_said(caplog)) == 3 and len(_recorded(a)) == 2


# -- the backend's own clock: what OmniLink cannot know ------------------------------------------------------------

async def test_limit_a_backend_clock_that_is_ahead_is_followed(server, tmp_path, caplog):  # noqa: F811
    """A stated limit, not a fault of OmniLink's: the backend's clock is the one that ends a
    login, so it is the one believed. Ahead by 4.6 days with five days left, the backend
    itself would refuse the login in under a day, and the 1-day warning is said. If that
    clock is then corrected, the steps before it are covered, as when it was right."""
    async with api(server, tmp_path, identities=('alice',)) as a:
        expires, _ = _issue(server, a, '120h')
        logins = Logins(a.runtime)
        with _answers(_shift(4.6 * DAY)):
            assert await logins.check() is True
            assert (_row(logins)['state'], _row(logins)['days_left'], _row(logins)['warning']) == ('ok', 0, 1)
        assert len(_said(caplog)) == 1 and 'within 1 day' in _said(caplog)[0]
        for _ in range(2):
            assert await Logins(a.runtime).check() is True          # corrected
        assert len(_said(caplog)) == 1 and _reasons(a) == ['days_1']
        assert (_row(logins)['days_left'], _row(logins)['warning']) == (0, 1)       # until its next check
        await logins.check()
        assert (_row(logins)['days_left'], _row(logins)['warning']) == (4, 7)       # the page is right again


async def test_a_backend_clock_set_back_keeps_what_is_owed(server, tmp_path, caplog):  # noqa: F811
    """F-3 by the backend's clock: said at one day, owed, and the clock then shows five."""
    async with api(server, tmp_path, identities=('alice',)) as a:
        expires, _ = _issue(server, a, '120h')
        path = tmp_path / FILE
        with _audit_down(a.runtime):
            with _answers(_shift(4.6 * DAY)):
                assert await Logins(a.runtime).check() is False
            assert len(_said(caplog)) == 1 and 'within 1 day' in _said(caplog)[0]
            for _ in range(2):
                assert await Logins(a.runtime).check() is False     # set back: the 7-day step by its clock
            assert json.loads(path.read_text())['warnings']['principal:alice'] == [vault_expiry._iso(expires), 1]
        for _ in range(2):
            assert await Logins(a.runtime).check() is True
        assert len(_said(caplog)) == 1 and _recorded(a) == [(vault_expiry._iso(expires), 'days_1')] and not path.exists()


async def test_a_backend_clock_far_behind_is_not_believed(server, tmp_path, caplog):  # noqa: F811
    """A time before the login was made cannot be the clock that made it."""
    async with api(server, tmp_path, identities=('alice',)) as a:
        _issue(server, a, '120h')
        logins = Logins(a.runtime)
        with _answers(_shift(-3 * DAY)):
            assert await logins.check() is False
            assert (_row(logins)['state'], _row(logins)['days_left']) == ('no_time', None)
        assert _warnings(caplog) == [] and '(incompatible)' in _untimed(caplog)[0]


# -- real gateways, whose own clock is wrong -----------------------------------------------------------------------

HOOK = '''import os, time
_out = float(os.environ.get("OMNILINK_TEST_CLOCK_OUT") or 0)
if _out:
    _real = time.time
    time.time = lambda: _real() + _out
'''


class _Gateway:
    """Gateway processes on one database, each killed (SIGKILL) when the test has seen enough.
    ``days_out`` moves the process's wall clock: a test device, in ``sitecustomize``."""

    def __init__(self, server, tmp_path, ttl='120h'):  # noqa: F811
        config = server.config()
        server.api('POST', 'auth/approle-omnilink/role/omnilink/secret-id-ttl', {'secret_id_ttl': ttl})
        try:
            role_id, secret_id = server.approle_files(stem=f'clock-{tmp_path.name}')
        finally:
            server.api('POST', 'auth/approle-omnilink/role/omnilink/secret-id-ttl', {'secret_id_ttl': '768h'})
        self.file = tmp_path / 'vault.json'
        self.file.write_text(json.dumps({'vault': {
            'address': config.address, 'ca_file': config.ca_file, 'server_name': config.server_name,
            'approle': {'role_id_file': str(role_id), 'secret_id_file': str(secret_id)}}}))
        self.setup = Setup(tmp_path)
        self.setup.write(self.setup.config())
        self.owed, self.log = tmp_path / FILE, tmp_path / 'run.log'
        self.hook = tmp_path / 'hook'
        self.hook.mkdir()
        (self.hook / 'sitecustomize.py').write_text(HOOK)

    def database(self, sql):
        with contextlib.closing(sqlite3.connect(self.setup.database, timeout=20)) as conn, conn:
            return conn.execute(sql).fetchall()

    def recorded(self):
        return [json.loads(detail)['vault_reason'] for detail, in self.database(
            f"SELECT detail FROM audit_events WHERE kind = '{KIND}' ORDER BY id")]

    def run(self, until, *, days_out=0, vault=True):  # noqa: F811
        """Start it, wait for ``until`` (or so many seconds), kill it; its log."""
        if isinstance(until, (int, float)):
            ended = time.monotonic() + until
            until = lambda log: time.monotonic() > ended
        env = dict(os.environ, OMNILINK_TEST_CLOCK_OUT=str(days_out * DAY),
                   PYTHONPATH=os.pathsep.join(filter(None, [str(self.hook), os.environ.get('PYTHONPATH')])))
        with self.log.open('w') as out:
            process = subprocess.Popen([
                sys.executable, '-m', 'omnilink.cli', '--config', str(self.setup.path), '--port', str(free_port()),
                '--admin-port', str(free_port()), *(['--vault', str(self.file)] if vault else [])],
                stdout=out, stderr=out, env=env)
        try:
            deadline = time.monotonic() + 40
            while not until(self.log.read_text()):
                assert process.poll() is None and time.monotonic() < deadline, self.log.read_text()[-2000:]
                time.sleep(0.1)
            return self.log.read_text()
        finally:
            process.kill()
            process.wait(20)


WARNING = 'the vault login of the gateway expires'


@pytest.mark.parametrize('first', [4.6, -30])
def test_a_real_gateway_whose_clock_is_wrong_warns_by_the_backends_time(server, tmp_path, first):  # noqa: F811
    """Five days left. A clock 4.6 days ahead would make it under a day, and one thirty days
    behind would make it more than a month. Either way the 7-day warning is said, once."""
    gateway = _Gateway(server, tmp_path)
    log = gateway.run(lambda log: WARNING in log and gateway.recorded(), days_out=first)
    assert log.count(WARNING) == 1 and 'within 7 days' in log and gateway.recorded() == ['days_7']
    for days_out in (-first, 0, first, 400):                        # restarts, the clock elsewhere each time
        assert gateway.run(8, days_out=days_out).count(WARNING) == 0
    assert gateway.recorded() == ['days_7'] and not gateway.owed.exists()


def test_a_real_gateway_killed_with_a_record_owed_and_its_clock_wrong(server, tmp_path):  # noqa: F811
    gateway = _Gateway(server, tmp_path)
    refused = 'could not be audited'
    gateway.run(lambda log: gateway.setup.database.exists() and gateway.database(
        "SELECT count(*) FROM sqlite_master WHERE name = 'audit_events'")[0][0], vault=False)
    gateway.database(f"CREATE TRIGGER audit_down BEFORE INSERT ON audit_events WHEN NEW.kind = '{KIND}'"
                     " BEGIN SELECT RAISE(ABORT, 'refused for a test'); END")
    first = gateway.run(lambda log: refused in log, days_out=4.6)
    assert first.count(WARNING) == 1 and 'within 7 days' in first and gateway.recorded() == []
    assert json.loads(gateway.owed.read_text())['warnings']['gateway'][1] == 7
    for days_out in (-30, 0):
        assert gateway.run(lambda log: refused in log, days_out=days_out).count(WARNING) == 0
        assert json.loads(gateway.owed.read_text())['warnings']['gateway'][1] == 7
    gateway.database('DROP TRIGGER audit_down')
    recovered = gateway.run(lambda log: not gateway.owed.exists() and gateway.recorded(), days_out=-3)
    assert recovered.count(WARNING) == 0 and gateway.recorded() == ['days_7']
    assert gateway.run(8, days_out=4.6).count(WARNING) == 0 and gateway.recorded() == ['days_7']
