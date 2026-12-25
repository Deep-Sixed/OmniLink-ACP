"""The vault adapter (phase 5): references, configuration, and the runtime client's
rules, against a fake backend. test_vault_backends.py runs the same client against
real OpenBao and HashiCorp Vault servers."""
import asyncio
import logging

import httpx
import pytest

from omnilink.upstream import UpstreamError
from omnilink.vault import (REASONS, Reference, VaultClient, VaultConfig, VaultConfigError, VaultError,
                            VaultReferenceError)

TOKEN = 'hvs.fake-client-token-never-logged'
ROLE_ID = 'role-id-never-logged'
SECRET_ID = 'secret-id-never-logged'
VALUE = 'upstream-secret-value-never-logged'


# -- references ---------------------------------------------------------------------------------------------

def test_a_reference_is_mount_path_and_field():
    ref = Reference.parse('omnilink/upstreams/qg/shared#token')
    assert (ref.mount, ref.path, ref.field) == ('omnilink', ('upstreams', 'qg', 'shared'), 'token')
    assert str(ref) == 'omnilink/upstreams/qg/shared#token'
    assert ref.text == 'vault:omnilink/upstreams/qg/shared#token'
    assert ref.api_path == '/v1/omnilink/data/upstreams/qg/shared'        # KV v2: data/ inserted


@pytest.mark.parametrize('value', [
    None, 7, '', 'omnilink/upstreams/qg/shared', 'omnilink#token', 'omnilink/#token', '/omnilink/x#token',
    'omnilink//x#token', 'omnilink/x/#token', 'omnilink/../x#token', 'omnilink/./x#token', 'omnilink/x#',
    'omnilink/x#to ken', 'omnilink/x#a#b', 'omnilink/x?y#token', 'omnilink/x%2f#token', 'omnilink/data/x#t\n',
    'vault:omnilink/x#token',          # the textual form is not the JSON value
])
def test_malformed_references_are_refused(value):
    with pytest.raises(VaultReferenceError):
        Reference.parse(value)


def test_a_reference_is_confined_to_its_own_path():
    Reference.parse('omnilink/upstreams/qg/shared#token').require_own('qg')
    Reference.parse('omnilink/upstreams/qg/principals/chatgpt#token').require_own('qg', 'chatgpt')
    for other, namespace, principal in [
        ('omnilink/upstreams/other/shared#token', 'qg', None),          # another upstream's secret
        ('omnilink/upstreams/qg/principals/chatgpt#token', 'qg', None),  # a principal's, as the shared one
        ('omnilink/upstreams/qg/shared#token', 'qg', 'chatgpt'),         # the shared one, as a principal's
        ('omnilink/upstreams/qg/principals/claude#token', 'qg', 'chatgpt'),
        ('secret/upstreams/qg/shared#token', 'qg', None),                # another mount
        ('omnilink/upstreams/qg/shared/extra#token', 'qg', None),
    ]:
        with pytest.raises(VaultReferenceError, match='own path'):
            Reference.parse(other).require_own(namespace, principal)


def test_reference_errors_are_upstream_errors():
    # The send boundary turns every UpstreamError into NotSent(credential_unavailable).
    assert issubclass(VaultReferenceError, UpstreamError) and issubclass(VaultError, UpstreamError)


# -- configuration ------------------------------------------------------------------------------------------

def _config(**overrides):
    base = {'address': 'https://vault.example.com:8200', 'ca_file': '/etc/omnilink/vault-ca.pem',
            'approle': {'role_id_file': '/etc/omnilink/vault-role-id',
                        'secret_id_file': '/etc/omnilink/vault-secret-id'}}
    base.update(overrides)
    return base


def test_the_configuration_block():
    config = VaultConfig.parse(_config(timeout_seconds=2))
    assert config.address == 'https://vault.example.com:8200'
    assert config.server_name == 'vault.example.com'                 # defaults to the address's host
    assert config.approle_mount == 'approle-omnilink' and config.timeout_seconds == 2.0
    tunnel = VaultConfig.parse(_config(address='https://127.0.0.1:18200', server_name='vault.example.com'))
    assert tunnel.server_name == 'vault.example.com'                 # through an SSH tunnel


@pytest.mark.parametrize('overrides', [
    {'address': 'http://vault.example.com:8200'},                    # TLS only
    {'address': 'https://vault.example.com:8200/v1'},
    {'address': 'https://user:pw@vault.example.com'},
    {'address': 'https://vault.example.com:99999'},
    {'ca_file': 'relative/ca.pem'},
    {'server_name': 'not a name'},
    {'approle': {'role_id_file': '/r'}},
    {'approle': {'role_id_file': '/r', 'secret_id_file': '/s', 'token': 'x'}},
    {'approle': {'role_id_file': '/r', 'secret_id_file': '/s', 'mount': '../x'}},
    {'timeout_seconds': 0}, {'timeout_seconds': 31}, {'timeout_seconds': True}, {'timeout_seconds': '3'},
    {'token': 'static tokens are not supported'},
])
def test_invalid_configuration_is_refused(overrides):
    with pytest.raises(VaultConfigError):
        VaultConfig.parse(_config(**overrides))


# -- a fake backend -----------------------------------------------------------------------------------------

class FakeVault:
    """Enough of the two endpoints to test the client's rules."""

    def __init__(self):
        self.secrets = {'/v1/omnilink/data/upstreams/qg/shared': {'token': VALUE}}
        self.sealed = False
        self.refuse_login = False
        self.ttl = 900
        self.logins = 0
        self.reads = 0
        self.valid = set()
        self.hang = 0.0                 # seconds a read waits before answering
        self.in_flight = 0
        self.max_in_flight = 0
        self.status = None              # force a status on reads
        self.requests = []

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.sealed:
            return httpx.Response(503, json={'errors': ['Vault is sealed']})
        if request.url.path == '/v1/auth/approle-omnilink/login':
            self.logins += 1
            body = __import__('json').loads(request.content)
            if self.refuse_login or body != {'role_id': ROLE_ID, 'secret_id': SECRET_ID}:
                return httpx.Response(400, json={'errors': ['invalid role or secret ID: ' + SECRET_ID]})
            token = f'{TOKEN}-{self.logins}'
            self.valid.add(token)
            return httpx.Response(200, json={'auth': {'client_token': token, 'lease_duration': self.ttl}})
        self.reads += 1
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            if self.hang:
                await asyncio.sleep(self.hang)
            if request.headers.get('X-Vault-Token') not in self.valid:
                return httpx.Response(403, json={'errors': ['permission denied']})
            if self.status is not None:
                return httpx.Response(self.status, headers={'Location': 'https://elsewhere.example/'})
            data = self.secrets.get(request.url.path)
            if data is None:
                return httpx.Response(404, json={'errors': []})
            return httpx.Response(200, json={'data': {'data': data, 'metadata': {'version': 1}}})
        finally:
            self.in_flight -= 1


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def setup(tmp_path):
    (tmp_path / 'role-id').write_text(ROLE_ID + '\n')
    (tmp_path / 'secret-id').write_text(SECRET_ID + '\n')
    config = VaultConfig.parse(_config(ca_file=str(tmp_path / 'ca.pem'), timeout_seconds=0.5,
                                       approle={'role_id_file': str(tmp_path / 'role-id'),
                                                'secret_id_file': str(tmp_path / 'secret-id')}))
    fake, clock = FakeVault(), Clock()

    def make():
        return VaultClient(config, transport=httpx.MockTransport(fake), clock=clock)
    return fake, clock, make, tmp_path


SHARED = Reference.parse('omnilink/upstreams/qg/shared#token')


# -- reads --------------------------------------------------------------------------------------------------

async def test_a_read_logs_in_lazily_and_returns_the_field(setup):
    fake, _clock, make, _ = setup
    client = make()
    assert fake.logins == 0                                  # nothing at construction
    assert await client.read(SHARED) == VALUE
    login, read = fake.requests
    assert login.url.path == '/v1/auth/approle-omnilink/login' and 'X-Vault-Token' not in login.headers
    assert read.method == 'GET' and read.url.path == '/v1/omnilink/data/upstreams/qg/shared'
    assert read.headers['X-Vault-Token'] == f'{TOKEN}-1' and 'Authorization' not in read.headers
    assert await client.read(SHARED) == VALUE and fake.logins == 1      # the token is reused
    await client.aclose()


async def test_a_rotation_takes_effect_on_the_next_read(setup):
    fake, _clock, make, _ = setup
    client = make()
    assert await client.read(SHARED) == VALUE
    fake.secrets['/v1/omnilink/data/upstreams/qg/shared'] = {'token': 'rotated-value'}
    assert await client.read(SHARED) == 'rotated-value'                 # no cache
    await client.aclose()


@pytest.mark.parametrize('data, reason', [
    (None, 'not_found'), ({'other': 'x'}, 'field_missing'), ({'token': ''}, 'empty'), ({'token': '   '}, 'empty'),
    ({'token': 7}, 'invalid'), ({'token': 'a\nb'}, 'invalid'), ({'token': 'a\rb'}, 'invalid'),
    ({'token': 'a\x00b'}, 'invalid'), ({'token': 'x' * 8193}, 'invalid'),
])
async def test_each_bad_secret_has_one_reason(setup, data, reason):
    fake, _clock, make, _ = setup
    client = make()
    if data is None:
        fake.secrets.clear()
    else:
        fake.secrets['/v1/omnilink/data/upstreams/qg/shared'] = data
    with pytest.raises(VaultError) as raised:
        await client.read(SHARED)
    assert raised.value.reason == reason and str(raised.value) == f'vault credential unavailable: {reason}'
    assert await client.check(SHARED) == reason
    await client.aclose()


async def test_the_largest_allowed_value_is_read(setup):
    fake, _clock, make, _ = setup
    fake.secrets['/v1/omnilink/data/upstreams/qg/shared'] = {'token': 'x' * 8192}
    client = make()
    assert await client.read(SHARED) == 'x' * 8192 and await client.check(SHARED) == 'ok'
    await client.aclose()


async def test_sealed_redirects_and_server_errors_fail_closed(setup):
    fake, _clock, make, _ = setup
    client = make()
    assert await client.read(SHARED) == VALUE
    for status, reason in ((302, 'unavailable'), (307, 'unavailable'), (500, 'unavailable')):
        fake.status = status
        assert await client.check(SHARED) == reason
    fake.status = None
    fake.sealed = True
    assert await client.check(SHARED) == 'sealed'
    assert all(r.url.host == 'vault.example.com' for r in fake.requests)      # no redirect followed
    await client.aclose()


# -- login --------------------------------------------------------------------------------------------------

async def test_concurrent_reads_without_a_token_cause_exactly_one_login(setup):
    fake, _clock, make, _ = setup
    client = make()
    results = await asyncio.gather(*(client.read(SHARED) for _ in range(40)))
    assert results == [VALUE] * 40 and fake.logins == 1
    await client.aclose()


async def test_an_expiring_token_triggers_one_new_login(setup):
    fake, clock, make, _ = setup
    client = make()
    await client.read(SHARED)
    clock.now += fake.ttl - 30                      # within a minute of expiry
    await asyncio.gather(*(client.read(SHARED) for _ in range(10)))
    assert fake.logins == 2
    await client.aclose()


async def test_a_refused_token_is_replaced_once(setup):
    fake, _clock, make, _ = setup
    client = make()
    await client.read(SHARED)
    fake.valid.clear()                              # revoked
    assert await client.read(SHARED) == VALUE and fake.logins == 2
    fake.valid.clear()
    fake.refuse_login = True
    assert await client.check(SHARED) == 'unavailable'
    assert fake.logins == 4                         # one login, retried once; no loop
    await client.aclose()


async def test_a_refused_login_backs_off_instead_of_retrying_per_call(setup, caplog):
    fake, clock, make, _ = setup
    fake.refuse_login = True
    client = make()
    with caplog.at_level(logging.WARNING, logger='omnilink.vault'):
        assert await client.check(SHARED) == 'unavailable'
        assert fake.logins == 2                     # retried at most once
        for _ in range(20):
            assert await client.check(SHARED) == 'unavailable'
        assert fake.logins == 2                     # backing off: the vault is not contacted
        clock.now += 31
        assert await client.check(SHARED) == 'unavailable'
        assert fake.logins == 4                     # one more attempt (and its retry) after 30 s
        clock.now += 31
        await client.check(SHARED)
        assert fake.logins == 4                     # doubled to 60 s
        clock.now += 30
        fake.refuse_login = False
        assert await client.read(SHARED) == VALUE   # recovers when the login works again
    assert [r.getMessage() for r in caplog.records] == [
        'vault login failed (HTTP 400); vault-backed calls fail closed for 30s',
        'vault login failed (HTTP 400); vault-backed calls fail closed for 60s']
    await client.aclose()


async def test_the_backoff_is_capped_at_five_minutes(setup):
    fake, clock, make, _ = setup
    fake.refuse_login = True
    client = make()
    for _ in range(8):
        await client.check(SHARED)
        clock.now += 301
    assert client._backoff == 300
    await client.aclose()


async def test_unreadable_approle_files_fail_closed(setup):
    fake, _clock, make, tmp_path = setup
    (tmp_path / 'secret-id').write_text('')
    client = make()
    assert await client.check(SHARED) == 'unavailable' and fake.logins == 0
    await client.aclose()


async def test_a_sealed_backend_at_login(setup):
    fake, _clock, make, _ = setup
    fake.sealed = True
    client = make()
    assert await client.check(SHARED) == 'sealed'
    await client.aclose()


# -- bounded ------------------------------------------------------------------------------------------------

async def test_a_hanging_backend_fails_at_the_deadline_and_the_limit_holds(setup):
    fake, _clock, make, _ = setup
    client = make()
    await client.read(SHARED)                       # logged in
    fake.hang = 5
    loop = asyncio.get_running_loop()
    start = loop.time()
    results = await asyncio.gather(*(client.check(SHARED) for _ in range(12)))
    elapsed = loop.time() - start
    assert results == ['unavailable'] * 12
    assert elapsed < 1.5                            # each fails at its 0.5 s deadline, not after 5 s
    assert fake.max_in_flight <= client.config.connections   # the concurrency limit held
    await client.aclose()


# -- nothing leaks ------------------------------------------------------------------------------------------

async def test_no_value_token_or_approle_secret_in_logs_or_errors(setup, caplog):
    fake, clock, make, _ = setup
    client = make()
    with caplog.at_level(logging.DEBUG):
        await client.read(SHARED)
        fake.secrets.clear()
        with pytest.raises(VaultError) as missing:
            await client.read(SHARED)
        fake.valid.clear()
        fake.refuse_login = True                    # the fake's error body names the secret ID
        with pytest.raises(VaultError) as refused:
            await client.read(SHARED)
    text = ' '.join(r.getMessage() for r in caplog.records) + str(missing.value) + str(refused.value)
    text += repr(missing.value) + repr(refused.value)
    for secret in (VALUE, TOKEN, ROLE_ID, SECRET_ID):
        assert secret not in text
    assert missing.value.__cause__ is None and refused.value.__cause__ is None
    await client.aclose()


def test_reasons_are_a_fixed_set():
    assert REASONS == ('not_found', 'field_missing', 'empty', 'invalid', 'sealed', 'unavailable')
    with pytest.raises(ValueError):
        VaultError('the value was 1234')


async def test_environment_variables_have_no_effect(setup, monkeypatch):
    fake, _clock, make, _ = setup
    for name, value in {'VAULT_ADDR': 'https://evil.example', 'VAULT_TOKEN': 'x', 'BAO_ADDR': 'https://evil.example',
                        'BAO_TOKEN': 'x', 'VAULT_NAMESPACE': 'x', 'HTTPS_PROXY': 'http://127.0.0.1:9',
                        'ALL_PROXY': 'http://127.0.0.1:9', 'SSL_CERT_FILE': '/nonexistent'}.items():
        monkeypatch.setenv(name, value)
    client = make()
    assert await client.read(SHARED) == VALUE
    assert {r.url.host for r in fake.requests} == {'vault.example.com'}
    assert client._http._trust_env is False
    await client.aclose()
