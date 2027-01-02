"""Phase 5c-2: TLS on OmniLink's listeners (operator files, TLS 1.3 only) and the
upstream TLS policy (a CA file instead of the default trust, mutual TLS, TLS 1.2 or
later with ECDHE-AEAD ciphers, the registered name always verified)."""
import asyncio
import contextlib
import datetime
import ipaddress
import socket
import ssl
import subprocess
import sys
import types

import grpc
import httpx
import httpx2
import pytest
import uvicorn
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

from omnilink.front import build_front
from omnilink.tls import TLSConfigError, UpstreamTLS, check_private_key, listener_context, uvicorn_tls

from conftest import free_port
from test_front import Setup


# -- certificates ---------------------------------------------------------------------------------------------------

class CA:
    """A test CA that issues server and client certificates into ``directory``."""

    def __init__(self, directory, name='Test CA'):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        self.x509, self.hashes, self.serialization, self.ec, self.NameOID = x509, hashes, serialization, ec, NameOID
        self.directory = directory
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.datetime.now(datetime.timezone.utc)
        self.cert = (x509.CertificateBuilder().subject_name(self.name).issuer_name(self.name)
                     .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(now - datetime.timedelta(minutes=1))
                     .not_valid_after(now + datetime.timedelta(hours=1))
                     .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                     .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                                  content_commitment=False, key_encipherment=False,
                                                  data_encipherment=False, key_agreement=False,
                                                  encipher_only=False, decipher_only=False), critical=True)
                     .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), critical=False)
                     .sign(self.key, hashes.SHA256()))
        self.file = directory / f'{name.replace(" ", "-")}.pem'
        self.file.write_bytes(self.cert.public_bytes(serialization.Encoding.PEM))

    def issue(self, stem, names=(), ips=(), client=False, mode=0o600):
        x509 = self.x509
        key = self.ec.generate_private_key(self.ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        sans = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
        builder = (x509.CertificateBuilder()
                   .subject_name(x509.Name([x509.NameAttribute(self.NameOID.COMMON_NAME, stem)]))
                   .issuer_name(self.name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(minutes=1))
                   .not_valid_after(now + datetime.timedelta(hours=1))
                   .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH if client
                                                         else x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
                                  critical=False)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),
                                  critical=False))
        if sans:
            builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
        cert = builder.sign(self.key, self.hashes.SHA256())
        cert_file, key_file = self.directory / f'{stem}.pem', self.directory / f'{stem}.key'
        cert_file.write_bytes(cert.public_bytes(self.serialization.Encoding.PEM))
        key_file.write_bytes(key.private_bytes(self.serialization.Encoding.PEM, self.serialization.PrivateFormat.PKCS8,
                                               self.serialization.NoEncryption()))
        key_file.chmod(mode)
        return cert_file, key_file


def _client_context(ca, maximum=None):
    context = ssl.create_default_context(cafile=str(ca.file))
    if maximum is not None:
        context.maximum_version = maximum
    return context


# -- the listeners ------------------------------------------------------------------------------------------------

def test_the_listener_key_must_be_private(tmp_path):
    ca = CA(tmp_path)
    cert, key = ca.issue('listener', ips=('127.0.0.1',))
    assert listener_context(cert, key).minimum_version == ssl.TLSVersion.TLSv1_3
    key.chmod(0o640)
    with pytest.raises(TLSConfigError, match='readable by others'):
        listener_context(cert, key)
    with pytest.raises(TLSConfigError, match='cannot be read'):
        check_private_key(tmp_path / 'missing.key')
    key.chmod(0o600)
    (tmp_path / 'garbage.pem').write_text('not a certificate')
    with pytest.raises(TLSConfigError, match='cannot be loaded'):
        listener_context(tmp_path / 'garbage.pem', key)


def _start(setup, *extra):
    return subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), '--port',
                           str(free_port()), *extra], capture_output=True, text=True, timeout=60)


def test_the_cli_refuses_an_incomplete_or_exposed_pair_before_binding(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    ca = CA(tmp_path)
    cert, key = ca.issue('listener', ips=('127.0.0.1',), mode=0o644)
    done = _start(setup, '--tls-cert', str(cert))
    assert done.returncode != 0 and '--tls-cert and --tls-key go together' in done.stderr
    done = _start(setup, '--tls-cert', str(cert), '--tls-key', str(key))
    assert done.returncode != 0 and 'readable by others' in done.stderr
    assert not setup.database.exists()                     # refused before the registry was touched


@contextlib.asynccontextmanager
async def _listening(coroutine, port):
    task = asyncio.create_task(coroutine)
    try:
        for _ in range(200):
            if task.done():
                task.result()
            try:
                socket.create_connection(('127.0.0.1', port), timeout=1).close()
                break
            except OSError:
                await asyncio.sleep(0.05)
        else:
            pytest.fail('listener did not start')
        yield
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def _handshake(port, context, alpn=None):
    """A raw TLS handshake; returns the negotiated version or raises."""
    if alpn:
        context.set_alpn_protocols(alpn)
    with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname='127.0.0.1') as tls:
            return tls.version(), tls.selected_alpn_protocol()


async def test_every_http_listener_serves_tls_1_3_only(tmp_path):
    from omnilink.management import bind, serve as serve_management
    from omnilink.oauth import OAuthSettings, bind as bind_oauth, serve as serve_oauth
    setup = Setup(tmp_path)
    setup.write(setup.config())
    ca = CA(tmp_path)
    cert, key = ca.issue('listener', names=('localhost',), ips=('127.0.0.1',))
    context = listener_context(cert, key, alpn=('http/1.1',))
    data_port, admin_port, oauth_port = free_port(), free_port(), free_port()
    settings = OAuthSettings(oauth_port, admin_port=admin_port, tls=True)
    async with setup.runtime() as runtime:
        gateway = build_front(runtime)
        data = gateway.run_http_async(transport='http', host='127.0.0.1', port=data_port, path='/mcp',
                                      show_banner=False, uvicorn_config=uvicorn_tls(context))
        async with _listening(data, data_port), \
                _listening(serve_management(runtime, sock=bind(admin_port), tls=context), admin_port), \
                _listening(serve_oauth(runtime, settings, bind_oauth(oauth_port), context), oauth_port):
            verify = _client_context(ca)
            async with httpx.AsyncClient(verify=verify) as http:
                live = await http.get(f'https://127.0.0.1:{data_port}/healthz')
                assert (live.status_code, live.json()) == (200, {'status': 'alive'})
                assert (await http.get(f'https://127.0.0.1:{admin_port}/api/v1/health')).status_code == 401
                metadata = (await http.get(f'https://127.0.0.1:{oauth_port}'
                                           '/.well-known/oauth-authorization-server')).json()
                assert metadata['issuer'].rstrip('/') == f'https://127.0.0.1:{oauth_port}'
                assert metadata['token_endpoint'].startswith('https://')
            # MCP over TLS, with a client token, end to end.
            transport = StreamableHttpTransport(
                f'https://127.0.0.1:{data_port}/mcp', auth=setup.alice,
                httpx_client_factory=lambda **kw: httpx2.AsyncClient(**{**kw, 'verify': _client_context(ca)}))
            async with Client(transport) as mcp:
                assert await mcp.list_tools() is not None
            for port in (data_port, admin_port, oauth_port):
                assert (await asyncio.to_thread(_handshake, port, _client_context(ca)))[0] == 'TLSv1.3'
                with pytest.raises(ssl.SSLError):         # TLS 1.2 is refused
                    await asyncio.to_thread(_handshake, port, _client_context(ca, ssl.TLSVersion.TLSv1_2))
                async with httpx.AsyncClient() as http:   # plaintext is not served
                    with pytest.raises(httpx.HTTPError):
                        response = await http.get(f'http://127.0.0.1:{port}/healthz')
                        assert response.status_code >= 400
                        raise httpx.HTTPError('plaintext answered with an error')


def test_the_oauth_settings_issue_https_urls_and_must_match_the_listener(tmp_path):
    from omnilink.oauth import OAuthSettings, serve as serve_oauth
    settings = OAuthSettings(9001, admin_port=9002, tls=True)
    assert settings.issuer == 'https://127.0.0.1:9001' and settings.resource == 'https://127.0.0.1:9001/mcp'
    assert settings.admin_resource == 'https://127.0.0.1:9002/api/v1'
    assert settings.dashboard_redirect == 'https://127.0.0.1:9002/dashboard/callback'
    assert OAuthSettings(9001).issuer == 'http://127.0.0.1:9001'
    with pytest.raises(ValueError, match='disagree'):
        asyncio.run(serve_oauth(None, settings, socket.socket()))


async def test_the_grpc_listener_relays_tls_1_3_with_h2_only(tmp_path):
    from omnilink.grpc_front import serve as serve_grpc
    setup = Setup(tmp_path)
    setup.write(setup.config())
    ca = CA(tmp_path)
    cert, key = ca.issue('listener', names=('localhost',), ips=('127.0.0.1',))
    port = free_port()
    async with setup.runtime() as runtime:
        async with _listening(serve_grpc(runtime, port, listener_context(cert, key, alpn=('h2',))), port):
            credentials = grpc.ssl_channel_credentials(root_certificates=ca.file.read_bytes())
            async with grpc.aio.secure_channel(f'127.0.0.1:{port}', credentials) as channel:
                call = channel.unary_unary('/billing.v1.Items/Get', request_serializer=lambda b: b,
                                           response_deserializer=lambda b: b)
                with pytest.raises(grpc.aio.AioRpcError) as raised:
                    await call(b'', metadata=(('authorization', f'Bearer {setup.alice}'),), timeout=10)
                # Through the relay to the front end, which answers for an unknown method.
                assert raised.value.code() == grpc.StatusCode.UNIMPLEMENTED
            assert (await asyncio.to_thread(_handshake, port, _client_context(ca), ['h2']))[0] == 'TLSv1.3'
            with pytest.raises(ssl.SSLError):
                await asyncio.to_thread(_handshake, port, _client_context(ca, ssl.TLSVersion.TLSv1_2), ['h2'])

            def without_h2():          # a connection without ALPN h2 is closed unanswered
                with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
                    with _client_context(ca).wrap_socket(raw, server_hostname='127.0.0.1') as tls:
                        tls.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n')
                        return tls.recv(100)
            try:
                assert await asyncio.to_thread(without_h2) == b''
            except (ssl.SSLError, ConnectionError):
                pass


# -- the upstream policy --------------------------------------------------------------------------------------------

def test_the_policy_is_validated_and_stored_only_when_set(tmp_path):
    from omnilink.a2a_backend import AgentConfigError, parse_agent
    from omnilink.mcp_backend import ServerConfigError, parse_server
    from omnilink.rest_backend import APIConfigError, parse_api
    assert UpstreamTLS.parse({}).to_json() == {}
    assert UpstreamTLS.parse({'min_version': '1.2'}).to_json() == {}
    for bad, message in (('x', 'must be an object'), ({'verify': False}, 'unknown tls fields'),
                         ({'ca_file': 'relative.pem'}, 'absolute path'),
                         ({'client_cert': '/c.pem'}, 'go together'), ({'min_version': '1.1'}, 'min_version')):
        with pytest.raises(TLSConfigError, match=message):
            UpstreamTLS.parse(bad)
    tls = {'ca_file': '/etc/omnilink/ca.pem', 'min_version': '1.3'}
    _, _, _, flags = parse_api({'namespace': 'api', 'base_url': 'https://api.test', 'openapi_file': '/o.json',
                                'tls': tls})
    assert flags == {'tls': tls}
    _, _, _, flags = parse_agent({'namespace': 'agent', 'url': 'https://agent.test/rpc', 'tls': tls})
    assert flags == {'tls': tls}
    _, _, _, flags = parse_server({'namespace': 'mcp', 'transport': 'http', 'url': 'https://mcp.test/mcp',
                                   'tls': tls})
    assert flags == {'tls': tls}
    _, _, _, flags = parse_api({'namespace': 'api', 'base_url': 'https://api.test', 'openapi_file': '/o.json'})
    assert 'tls' not in flags                                   # nothing stored for the default
    with pytest.raises(ServerConfigError, match='http servers only'):
        parse_server({'namespace': 'local', 'transport': 'stdio', 'sandbox': False, 'command': sys.executable, 'tls': {}})
    with pytest.raises(APIConfigError, match='min_version'):
        parse_api({'namespace': 'x', 'base_url': 'https://x.test', 'openapi_file': '/o.json',
                   'tls': {'min_version': 'any'}})
    with pytest.raises(AgentConfigError, match='min_version'):
        parse_agent({'namespace': 'x', 'url': 'https://x.test/rpc', 'tls': {'min_version': 'any'}})


def test_the_default_policy_accepts_only_tls_1_2_or_later_with_aead_ciphers():
    context = UpstreamTLS().context()
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
    tls12 = [c for c in context.get_ciphers() if c['protocol'] == 'TLSv1.2']
    assert tls12 and all(c['kea'] == 'kx-ecdhe' and c['aead'] for c in tls12)


async def _https_upstream(context, port):
    async def app(scope, receive, send):
        if scope['type'] != 'http':
            return
        host = dict(scope['headers'])[b'host'].decode()
        await send({'type': 'http.response.start', 'status': 200, 'headers': [(b'content-type', b'text/plain')]})
        await send({'type': 'http.response.body', 'body': f'ok {host}'.encode()})

    config = uvicorn.Config(app, host='127.0.0.1', port=port, log_level='warning', lifespan='off',
                            ssl_context_factory=lambda c, d: context)
    return uvicorn.Server(config)


@contextlib.asynccontextmanager
async def upstream(context):
    port = free_port()
    server = await _https_upstream(context, port)
    async with _listening(server.serve(), port):
        yield port


def _server_context(cert, key, maximum=None, client_ca=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    if maximum is not None:
        context.maximum_version = maximum
    if client_ca is not None:
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=str(client_ca))
    return context


async def _get(port, policy, host='api.test'):
    """A request through the REST adapter's pinned client: DNS is never asked
    (the checked address is pinned) and the registered name is verified."""
    from omnilink import rest_backend
    flags = {'allow_private': ['127.0.0.1'], **({'tls': policy.to_json()} if policy.to_json() else {})}
    target = types.SimpleNamespace(flags=flags, credential_ref=None, namespace='tls')
    url = f'https://{host}:{port}/thing'
    async with await rest_backend.pinned_client(target, url, 1 << 16) as http:
        return (await http.get(url)).text


@pytest.fixture
def api_test(monkeypatch):
    import anyio

    async def resolve(host, port, **kw):
        assert host in ('api.test', 'other.test')
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', port))]
    monkeypatch.setattr(anyio, 'getaddrinfo', resolve)


async def test_a_ca_file_replaces_the_default_trust_and_the_name_is_verified(tmp_path, api_test):
    ca = CA(tmp_path)
    cert, key = ca.issue('api', names=('api.test',))
    async with upstream(_server_context(cert, key)) as port:
        with pytest.raises(httpx.ConnectError):              # the default trust does not know this CA
            await _get(port, UpstreamTLS())
        assert await _get(port, UpstreamTLS(ca_file=str(ca.file))) == f'ok api.test:{port}'
        with pytest.raises(httpx.ConnectError):              # another name is refused, whatever the CA
            await _get(port, UpstreamTLS(ca_file=str(ca.file)), host='other.test')
        other = CA(tmp_path, 'Other CA')
        with pytest.raises(httpx.ConnectError):              # instead of, never in addition to
            await _get(port, UpstreamTLS(ca_file=str(other.file)))


async def test_the_minimum_version_is_held(tmp_path, api_test):
    ca = CA(tmp_path)
    cert, key = ca.issue('api', names=('api.test',))
    async with upstream(_server_context(cert, key, maximum=ssl.TLSVersion.TLSv1_2)) as port:
        assert (await _get(port, UpstreamTLS(ca_file=str(ca.file)))).startswith('ok')      # 1.2 by default
        with pytest.raises(httpx.ConnectError):
            await _get(port, UpstreamTLS(ca_file=str(ca.file), min_version='1.3'))


async def test_mutual_tls_and_a_client_key_others_can_read(tmp_path, api_test):
    ca = CA(tmp_path)
    cert, key = ca.issue('api', names=('api.test',))
    client_cert, client_key = ca.issue('omnilink', client=True)
    async with upstream(_server_context(cert, key, client_ca=ca.file)) as port:
        with pytest.raises(httpx.HTTPError):                   # no client certificate: refused
            await _get(port, UpstreamTLS(ca_file=str(ca.file)))
        mutual = UpstreamTLS(ca_file=str(ca.file), client_cert=str(client_cert), client_key=str(client_key))
        assert (await _get(port, mutual)).startswith('ok')
        client_key.chmod(0o644)
        with pytest.raises(TLSConfigError, match='readable by others'):   # before any connection
            await _get(port, mutual)


async def test_mcp_over_https_uses_the_upstreams_policy(tmp_path):
    from omnilink.transports import HTTPAdapter, _checked_address
    ca = CA(tmp_path)
    client_cert, client_key = ca.issue('omnilink', client=True, mode=0o644)
    adapter = HTTPAdapter('https://mcp.test/mcp', tls=UpstreamTLS(ca_file=str(ca.file), client_cert=str(client_cert),
                                                                   client_key=str(client_key)))
    token = _checked_address.set(ipaddress.ip_address('127.0.0.1'))
    try:
        with pytest.raises(TLSConfigError, match='readable by others'):   # the session is never opened
            adapter.client()
        client_key.chmod(0o600)
        assert adapter.client() is not None
    finally:
        _checked_address.reset(token)
