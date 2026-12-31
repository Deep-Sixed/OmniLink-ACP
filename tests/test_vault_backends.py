"""The vault adapter against real servers (phase 5): OpenBao and HashiCorp Vault, each
a pinned release in development mode, with the production runtime policy and AppRole
settings and a TLS listener whose certificate comes from a test CA.

The servers are the release binaries, used unchanged. Locally the tests are skipped
when a binary is missing; CI sets OMNILINK_REQUIRE_VAULT=1 and OMNILINK_VAULT_BINARIES,
so both backends must pass for a merge (the design's phase 5 gate).
"""
import asyncio
import importlib.util
import json
import os
import shutil
import socket
import ssl
import subprocess
import time
import urllib.request
from pathlib import Path

import httpx
import pytest

from conftest import free_port
from test_tls import CA
from omnilink.vault import Reference, VaultClient, VaultConfig

SERVER_NAME = 'vault.example.com'
BINARIES = {'openbao': 'bao', 'vault': 'vault'}
VALUE = 'qg-test-token-from-the-vault'
ROOT = Path(__file__).resolve().parent.parent


def _production_module():
    """deploy/openbao/scripts/vault_admin.py: the policies production uses."""
    spec = importlib.util.spec_from_file_location('vault_admin', ROOT / 'deploy/openbao/scripts/vault_admin.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _binary(backend):
    name = BINARIES[backend]
    directory = os.environ.get('OMNILINK_VAULT_BINARIES')
    path = shutil.which(name, path=directory) if directory else shutil.which(name)
    if path:
        return path
    if os.environ.get('OMNILINK_REQUIRE_VAULT') == '1':
        pytest.fail(f'{name} is required (OMNILINK_REQUIRE_VAULT=1): set OMNILINK_VAULT_BINARIES')
    pytest.skip(f'{name} is not installed (set OMNILINK_VAULT_BINARIES to run against {backend})')


_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))      # never this host's proxy


class Server:
    """One development-mode server: plain HTTP for provisioning with the root token on
    one port, and the TLS listener the adapter uses on another."""

    def __init__(self, backend, directory):
        self.backend, self.directory = backend, directory
        self.ca = CA(directory, 'Vault Test CA')
        cert, key = self.ca.issue('server', names=[SERVER_NAME])
        # A port that free_port() found can be taken before the server binds it, so a server
        # that says so is started again on other ports. Any other failure is final.
        for attempt in range(5):
            self.dev_port, self.tls_port = free_port(), free_port()
            if self._start(cert, key):
                return
            self.stop()
            log = (directory / 'server.log').read_text()
            if 'address already in use' not in log:
                break
        pytest.fail(f'{backend} did not start: {log[-2000:]}')

    def _start(self, cert, key):
        """Start the server; whether it is up within 30 seconds."""
        config = self.directory / 'listener.hcl'
        config.write_text(f'listener "tcp" {{\n  address = "127.0.0.1:{self.tls_port}"\n'
                          f'  tls_cert_file = "{cert}"\n  tls_key_file = "{key}"\n  tls_min_version = "tls12"\n}}\n')
        self.log = (self.directory / 'server.log').open('w')
        # A clean environment: nothing of this host's (proxies, VAULT_*, BAO_*) reaches the server.
        self.process = subprocess.Popen(
            [_binary(self.backend), 'server', '-dev', '-dev-root-token-id=root',
             f'-dev-listen-address=127.0.0.1:{self.dev_port}', f'-config={config}'],
            env={'PATH': '/usr/bin:/bin', 'HOME': str(self.directory)}, stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and self.process.poll() is None:
            try:
                if self.api('GET', 'sys/health', token=None).get('initialized'):
                    return True
            except (OSError, ValueError):
                pass
            time.sleep(0.2)
        return False

    def api(self, method, path, body=None, token='root'):
        request = urllib.request.Request(f'http://127.0.0.1:{self.dev_port}/v1/{path}', method=method,
                                         data=json.dumps(body).encode() if body is not None else None)
        if token:
            request.add_header('X-Vault-Token', token)
        with _DIRECT.open(request, timeout=10) as response:
            text = response.read()
        return json.loads(text) if text else {}

    def provision(self):
        """The production shape: the omnilink KV v2 mount, the omnilink-runtime policy
        from vault_admin.py, and the gateway's AppRole with its production settings."""
        admin = _production_module()
        self.api('POST', 'sys/mounts/omnilink', {'type': 'kv', 'options': {'version': '2'}})
        self.api('PUT', 'sys/policies/acl/omnilink-runtime', {'policy': admin.RUNTIME_POLICY})
        self.api('POST', 'sys/auth/approle-omnilink', {'type': 'approle'})
        self.api('POST', 'auth/approle-omnilink/role/omnilink', {
            'token_policies': ['omnilink-runtime'], 'token_ttl': '15m', 'token_max_ttl': '1h',
            'secret_id_ttl': admin.SECRET_ID_TTL, 'secret_id_num_uses': 0})        # as vault_admin.py sets it
        self.api('POST', 'auth/approle-omnilink/role/brief', {
            'token_policies': ['omnilink-runtime'], 'token_ttl': '62s', 'token_max_ttl': '62s'})
        self.write('upstreams/qg/shared', {'token': VALUE})

    def write(self, path, data):
        return self.api('POST', f'omnilink/data/{path}', {'data': data})

    def approle_files(self, role='omnilink', stem='omnilink'):
        role_id = self.api('GET', f'auth/approle-omnilink/role/{role}/role-id')['data']['role_id']
        secret_id = self.api('POST', f'auth/approle-omnilink/role/{role}/secret-id')['data']['secret_id']
        files = []
        for name, value in (('role-id', role_id), ('secret-id', secret_id)):
            path = self.directory / f'{stem}-{name}'
            # A new file each time: the last one is read-only (0400), and only root
            # could write over it (CI runs unprivileged).
            path.unlink(missing_ok=True)
            path.write_text(value + '\n')
            path.chmod(0o400)
            files.append(str(path))
        return files

    def config(self, role='omnilink', **overrides):
        role_id_file, secret_id_file = self.approle_files(role, stem=role)
        value = {'address': f'https://127.0.0.1:{self.tls_port}', 'ca_file': str(self.ca.file),
                 'server_name': SERVER_NAME,
                 'approle': {'role_id_file': role_id_file, 'secret_id_file': secret_id_file}}
        value.update(overrides)
        return VaultConfig.parse(value)

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.log.close()


@pytest.mark.parametrize('taken', ['dev', 'tls'])
@pytest.mark.parametrize('name', sorted(BINARIES))
def test_a_port_taken_before_the_server_binds_it_is_replaced(name, taken, tmp_path, monkeypatch):
    with socket.socket() as other:
        other.bind(('127.0.0.1', 0))
        other.listen()
        port = other.getsockname()[1]
        ports = [port, free_port()] if taken == 'dev' else [free_port(), port]
        original = free_port
        monkeypatch.setitem(globals(), 'free_port', lambda: ports.pop(0) if ports else original())
        instance = Server(name, tmp_path)
        try:
            assert port not in (instance.dev_port, instance.tls_port)
            assert instance.api('GET', 'sys/health', token=None)['initialized']
        finally:
            instance.stop()


@pytest.fixture(scope='module', params=sorted(BINARIES))
def server(request, tmp_path_factory):
    instance = Server(request.param, tmp_path_factory.mktemp(request.param))
    instance.provision()
    yield instance
    instance.stop()


SHARED = Reference.parse('omnilink/upstreams/qg/shared#token')


async def _with(config, *coroutines):
    client = VaultClient(config)
    try:
        return [await c(client) for c in coroutines]
    finally:
        await client.aclose()


# -- the contract, on both backends -------------------------------------------------------------------------

async def test_a_read_over_pinned_tls_returns_the_field(server):
    client = VaultClient(server.config())
    try:
        assert await client.read(SHARED) == VALUE
        assert 890 < client._token_expires - time.monotonic() <= 900         # the 15-minute token
        assert await client.check(SHARED) == 'ok'
    finally:
        await client.aclose()


async def test_a_rotation_takes_effect_on_the_next_read(server):
    client = VaultClient(server.config())
    try:
        server.write('upstreams/rotating/shared', {'token': 'version-1'})
        ref = Reference.parse('omnilink/upstreams/rotating/shared#token')
        assert await client.read(ref) == 'version-1'
        server.write('upstreams/rotating/shared', {'token': 'version-2'})       # a new KV version
        assert await client.read(ref) == 'version-2'
    finally:
        await client.aclose()


async def test_each_bad_secret_has_one_reason_code(server):
    server.write('upstreams/nofield/shared', {'other': 'x'})
    server.write('upstreams/empty/shared', {'token': ''})
    server.write('upstreams/linebreak/shared', {'token': 'a\nb'})
    server.write('upstreams/oversized/shared', {'token': 'x' * 8193})
    server.write('upstreams/deleted/shared', {'token': 'gone'})
    server.api('DELETE', 'omnilink/data/upstreams/deleted/shared')          # soft delete of the current version
    expected = {'missing': 'not_found', 'nofield': 'field_missing', 'empty': 'empty', 'linebreak': 'invalid',
                'oversized': 'invalid', 'deleted': 'not_found'}
    client = VaultClient(server.config())
    try:
        for namespace, reason in expected.items():
            ref = Reference.parse(f'omnilink/upstreams/{namespace}/shared#token')
            assert await client.check(ref) == reason, namespace
    finally:
        await client.aclose()


async def test_a_wrong_ca_or_server_name_fails_closed(server, tmp_path):
    other = CA(tmp_path, 'Another CA')
    for overrides in ({'ca_file': str(other.file)}, {'server_name': 'not-the-vault.example'}):
        client = VaultClient(server.config(**overrides))
        try:
            assert await client.check(SHARED) == 'unavailable'
        finally:
            await client.aclose()


async def test_a_refused_login_fails_closed_and_backs_off(server):
    config = server.config()
    Path(config.secret_id_file).chmod(0o600)
    Path(config.secret_id_file).write_text('00000000-0000-0000-0000-000000000000\n')
    client = VaultClient(config)
    try:
        assert await client.check(SHARED) == 'unavailable'
        start = time.monotonic()
        assert await client.check(SHARED) == 'unavailable'
        assert time.monotonic() - start < 0.05                      # backing off: no round trip
    finally:
        await client.aclose()


async def test_the_runtime_identity_can_read_and_nothing_else(server):
    """The backend refuses everything but reading omnilink/data/*, whatever OmniLink does."""
    config = server.config()
    body = {'role_id': Path(config.role_id_file).read_text().strip(),
            'secret_id': Path(config.secret_id_file).read_text().strip()}
    with httpx.Client(base_url=config.address, verify=ssl.create_default_context(cafile=config.ca_file),
                      trust_env=False) as http:
        def call(method, path, token=None, data=None):
            response = http.request(method, f'/v1/{path}', json=data,
                                    headers={'X-Vault-Token': token} if token else {},
                                    extensions={'sni_hostname': SERVER_NAME})
            return response.status_code, (response.json() if response.content else {})

        status, login = call('POST', 'auth/approle-omnilink/login', data=body)
        assert status == 200 and login['auth']['policies'] == ['default', 'omnilink-runtime']
        assert login['auth']['lease_duration'] == 900
        token = login['auth']['client_token']
        assert call('GET', 'omnilink/data/upstreams/qg/shared', token)[0] == 200
        refused = [('POST', 'omnilink/data/upstreams/qg/shared', {'data': {'token': 'x'}}),
                   ('LIST', 'omnilink/metadata/upstreams', None),
                   ('GET', 'omnilink/metadata/upstreams/qg/shared', None),
                   ('DELETE', 'omnilink/data/upstreams/qg/shared', None),
                   ('GET', 'sys/policies/acl/omnilink-runtime', None), ('GET', 'sys/mounts', None),
                   ('POST', 'sys/policies/acl/x', {'policy': ''})]
        for method, path, data in refused:
            assert call(method, path, token, data)[0] == 403, (method, path)


async def test_an_expiring_token_is_replaced_by_a_new_login(server):
    client = VaultClient(server.config('brief'))      # a 62-second token: due for renewal after 2 s
    try:
        assert await client.read(SHARED) == VALUE
        first = client._token
        await asyncio.sleep(2.5)
        assert await client.read(SHARED) == VALUE and client._token != first
    finally:
        await client.aclose()


async def test_environment_variables_have_no_effect(server, monkeypatch):
    for name, value in {'VAULT_ADDR': 'https://127.0.0.1:9', 'BAO_ADDR': 'https://127.0.0.1:9',
                        'VAULT_TOKEN': 'root', 'BAO_TOKEN': 'root', 'VAULT_CACERT': '/nonexistent',
                        'VAULT_TLS_SERVER_NAME': 'other', 'HTTPS_PROXY': 'http://127.0.0.1:9',
                        'https_proxy': 'http://127.0.0.1:9', 'ALL_PROXY': 'http://127.0.0.1:9',
                        'NO_PROXY': '', 'SSL_CERT_FILE': '/nonexistent', 'SSL_CERT_DIR': '/nonexistent',
                        'NETRC': '/nonexistent'}.items():
        monkeypatch.setenv(name, value)
    client = VaultClient(server.config())
    try:
        assert await client.read(SHARED) == VALUE
    finally:
        await client.aclose()


async def test_the_token_is_never_written_to_disk(server, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path))
    client = VaultClient(server.config())
    try:
        await client.read(SHARED)
        token = client._token
    finally:
        await client.aclose()
    for directory in (tmp_path, server.directory):
        for path in directory.rglob('*'):
            if path.is_file():
                assert token.encode() not in path.read_bytes(), path


async def test_a_sealed_backend_fails_closed(tmp_path_factory):
    for backend in sorted(BINARIES):
        server = Server(backend, tmp_path_factory.mktemp(f'{backend}-sealed'))
        try:
            server.provision()
            client = VaultClient(server.config())
            try:
                assert await client.read(SHARED) == VALUE
                server.api('PUT', 'sys/seal')
                assert await client.check(SHARED) == 'sealed'
            finally:
                await client.aclose()
        finally:
            server.stop()


# -- unreachable and hanging (no backend needed) -------------------------------------------------------------

def _offline_config(tmp_path, port, timeout=0.5):
    ca = CA(tmp_path, 'Unused CA')
    for name in ('role-id', 'secret-id'):
        (tmp_path / name).write_text('x\n')
    return VaultConfig.parse({'address': f'https://127.0.0.1:{port}', 'ca_file': str(ca.file),
                              'server_name': SERVER_NAME, 'timeout_seconds': timeout,
                              'approle': {'role_id_file': str(tmp_path / 'role-id'),
                                          'secret_id_file': str(tmp_path / 'secret-id')}})


async def test_an_unreachable_backend_fails_closed(tmp_path):
    client = VaultClient(_offline_config(tmp_path, free_port()))
    try:
        assert await client.check(SHARED) == 'unavailable'
    finally:
        await client.aclose()


async def test_a_hanging_backend_fails_at_the_deadline(tmp_path):
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(16)                            # accepts connections, never answers
        client = VaultClient(_offline_config(tmp_path, listener.getsockname()[1], timeout=0.5))
        try:
            loop = asyncio.get_running_loop()
            start = loop.time()
            results = await asyncio.gather(*(client.check(SHARED) for _ in range(8)))
            assert results == ['unavailable'] * 8 and loop.time() - start < 2
        finally:
            await client.aclose()
