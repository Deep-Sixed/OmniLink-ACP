"""How long the AppRole logins that vault_admin.py sets up really last.

Against OpenBao and HashiCorp Vault in development mode. The lifetime is read from what the
backend records for a login, not from the role: a limit of the mount or the system that is
lower wins without an error.
"""
from datetime import datetime

import pytest
from test_vault_backends import BINARIES, SERVER_NAME, Server, _production_module

va = _production_module()
DAY = 86400
ROLES = (('approle-omnilink', 'omnilink'), ('approle-snapshot', 'snapshot'), ('approle-monitor', 'monitor'),
         ('approle-agents', 'demo'), ('approle-services', 'job'))


@pytest.fixture(scope='module', params=sorted(BINARIES))
def configured(request, tmp_path_factory):
    server = Server(request.param, tmp_path_factory.mktemp(f'{request.param}-admin'))
    c = va.Client(f'https://{SERVER_NAME}:{server.tls_port}', str(server.ca.file), '127.0.0.1', 'root')
    server.api('POST', 'identity/mfa/method/totp', {'issuer': 'test', 'period': 30, 'algorithm': 'SHA1', 'digits': 6})
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(va.getpass, 'getpass', lambda prompt='': 'dashboard-test-password')
        va.configure_phase2(c)
    va.add_principal(c, 'agents', 'demo')
    va.add_principal(c, 'services', 'job')
    yield server, c
    server.stop()


def _lifetime(server, mount, role):
    """Of a login issued as the owner issues one."""
    base = f'auth/{mount}/role/{role}/secret-id'
    secret_id = server.api('POST', base)['data']['secret_id']
    found = server.api('POST', f'{base}/lookup', {'secret_id': secret_id})['data']
    created, expires = (datetime.fromisoformat(found[k][:19]) for k in ('creation_time', 'expiration_time'))
    return (expires - created).total_seconds()


@pytest.mark.parametrize('mount, role', ROLES)
def test_every_login_lasts_32_days_whatever_the_mount_allows(configured, mount, role):
    server, _ = configured
    assert _lifetime(server, mount, role) == pytest.approx(32 * DAY, abs=2)
    # A higher limit on the mount does not lengthen it: the role itself says 32 days.
    server.api('POST', f'sys/auth/{mount}/tune', {'max_lease_ttl': '2160h'})
    assert _lifetime(server, mount, role) == pytest.approx(32 * DAY, abs=2)


def test_a_lower_limit_is_reported_and_the_test_login_is_removed(configured, capsys):
    server, c = configured
    va.add_principal(c, 'agents', 'short')
    out = capsys.readouterr().out
    assert 'logins of short on approle-agents/ last 32 days (confirmed by the backend)' in out
    server.api('POST', 'sys/auth/approle-agents/tune', {'max_lease_ttl': '24h'})
    try:
        assert va.check_lifetime(c, 'approle-agents', 'short') == pytest.approx(DAY, abs=2)
        out = capsys.readouterr().out
        assert 'WARNING' in out and 'last 1.0 days, not 32' in out
    finally:
        server.api('POST', 'sys/auth/approle-agents/tune', {'max_lease_ttl': '768h'})
    # No login of this role is left behind.
    status, _ = c.call('LIST', 'auth/approle-agents/role/short/secret-id')
    assert status == 404
