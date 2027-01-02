"""Milestone 6a: how OmniLink may be served beyond loopback, once the owner authorizes
it. Only the OAuth listener can leave loopback (``--oauth-bind``), and only with TLS, a
public host name (``--public-host``) and a database in registry mode. Every other
listener stays on loopback. Nothing here binds anything but loopback addresses."""
import asyncio
import contextlib
import socket
import subprocess
import sys

import httpx
import pytest

from omnilink.cli import check_exposure
from omnilink.oauth import OAuthSettings, bind, serve as serve_oauth
from omnilink.tls import listener_context

from conftest import RawMCP, free_port
from test_front import Setup
from test_tls import CA


@pytest.mark.parametrize('bind_to, public_host, oauth, tls, mode, refused', [
    ('127.0.0.1', None, False, False, 'file', None),                                  # today's default
    ('::1', None, True, False, 'file', None),                                         # any loopback address
    ('localhost', None, True, True, 'registry', 'IP address'),
    ('192.0.2.10', 'omnilink.example', False, True, 'registry', 'needs --oauth-port'),
    ('192.0.2.10', 'omnilink.example', True, False, 'registry', 'tls-cert'),
    ('192.0.2.10', None, True, True, 'registry', '--public-host'),
    ('192.0.2.10', 'omnilink.example', True, True, 'file', 'registry mode'),
    ('192.0.2.10', 'omnilink.example', True, True, None, 'registry mode'),
    ('127.0.0.1', 'omnilink.example', True, False, 'registry', 'needs --tls-cert'),
    ('127.0.0.1', 'not a name', True, True, 'registry', 'DNS host name'),
    ('0.0.0.0', 'omnilink.example', True, True, 'registry', None),                   # explicit, and allowed
    ('192.0.2.10', 'omnilink.example', True, True, 'registry', None),
])
def test_only_the_oauth_listener_leaves_loopback_and_only_with_tls_a_name_and_the_registry(
        bind_to, public_host, oauth, tls, mode, refused):
    problem = check_exposure(bind_to, public_host, oauth=oauth, tls=tls, mode=mode)
    if refused is None:
        assert problem is None
    else:
        assert problem is not None and refused in problem


def test_the_cli_refuses_before_binding_anything(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    port = free_port()
    done = subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), '--port', str(port),
                           '--oauth-port', str(free_port()), '--oauth-bind', '192.0.2.10'],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode != 0 and 'only with TLS' in done.stderr
    assert not setup.database.exists()                       # refused before the registry was touched
    with socket.socket() as probe:                            # and nothing was bound
        probe.bind(('127.0.0.1', port))


def test_a_public_name_makes_every_oauth_url_https_on_that_name():
    settings = OAuthSettings(8443, admin_port=8701, tls=True, public_host='omnilink.example')
    assert settings.issuer == 'https://omnilink.example:8443'
    assert settings.resource == 'https://omnilink.example:8443/mcp'
    assert OAuthSettings(443, tls=True, public_host='omnilink.example').issuer == 'https://omnilink.example'
    assert settings.hosts == ['127.0.0.1', 'localhost', 'omnilink.example']
    assert 'https://omnilink.example:8443' in settings.origins
    # The management API and dashboard stay on loopback, whatever the OAuth listener does.
    assert settings.admin_resource == 'https://127.0.0.1:8701/api/v1'
    with pytest.raises(ValueError, match='needs TLS'):
        asyncio.run(serve_oauth(None, OAuthSettings(1, public_host='omnilink.example'), socket.socket()))


async def test_the_oauth_listener_on_another_address_answers_only_for_its_names(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    ca = CA(tmp_path)
    cert, key = ca.issue('listener', names=('omnilink.test',), ips=('127.0.0.2',))
    port = free_port()
    settings = OAuthSettings(port, tls=True, public_host='omnilink.test')
    async with setup.runtime() as runtime:
        sock = bind(port, '127.0.0.2')                       # another address (still loopback in a test)
        assert sock.getsockname()[0] == '127.0.0.2'
        context = listener_context(cert, key, alpn=('http/1.1',))
        async with _listening_on('127.0.0.2', serve_oauth(runtime, settings, sock, context), port):
            verify = __import__('ssl').create_default_context(cafile=str(ca.file))
            async with httpx.AsyncClient(verify=verify, trust_env=False) as http:
                url = f'https://127.0.0.2:{port}/.well-known/oauth-authorization-server'
                metadata = (await http.get(url, headers={'Host': f'omnilink.test:{port}'})).json()
                assert metadata['issuer'].rstrip('/') == f'https://omnilink.test:{port}'
                assert metadata['authorization_endpoint'].startswith(f'https://omnilink.test:{port}/')
                refused = await http.get(url, headers={'Host': 'other.example'})
                assert refused.status_code == 400                 # no other Host is served
                # MCP too, in both generations: 401 comes from the endpoint itself.
                for version, method in (('2025-11-25', 'initialize'), ('2026-07-28', 'tools/list')):
                    body, headers = RawMCP('', 'unknown', version).message(method, {}, 1)
                    for host, status in ((f'omnilink.test:{port}', 401), ('other.example', 400)):
                        answer = await http.post(f'https://127.0.0.2:{port}/mcp', json=body,
                                                 headers={**headers, 'Host': host})
                        assert answer.status_code == status


def test_a_public_port_names_the_port_clients_use_not_the_listeners():
    """Behind a tunnel or proxy on 443, the listener can bind a high port: the issuer
    and every URL built from it carry the public port (443 left out); the loopback
    origins keep the listener's own."""
    settings = OAuthSettings(8443, tls=True, public_host='omnilink.example', public_port=443)
    assert settings.issuer == 'https://omnilink.example'
    assert settings.resource == 'https://omnilink.example/mcp'
    assert settings.a2a_resource == 'https://omnilink.example/a2a'
    assert {'https://omnilink.example', 'https://127.0.0.1:8443', 'https://localhost:8443'} <= settings.origins
    assert OAuthSettings(8443, tls=True, public_host='omnilink.example', public_port=9443).issuer \
        == 'https://omnilink.example:9443'
    # Without a public name the port is the listener's, as before.
    assert OAuthSettings(8443, tls=True, public_port=443).issuer == 'https://127.0.0.1:8443'


async def test_a_listener_on_a_high_port_advertises_the_public_port(tmp_path):
    """As behind the Cloudflare tunnel: the tunnel connects to a high port with
    ``Host: <name>`` (no port); discovery, the resource metadata and the 401 challenge
    all name the public origin, on 443."""
    setup = Setup(tmp_path)
    setup.write(setup.config())
    ca = CA(tmp_path)
    cert, key = ca.issue('listener', names=('omnilink.test',), ips=('127.0.0.1',))
    port = free_port()
    settings = OAuthSettings(port, tls=True, public_host='omnilink.test', public_port=443)
    async with setup.runtime() as runtime:
        context = listener_context(cert, key, alpn=('http/1.1',))
        async with _listening_on('127.0.0.1', serve_oauth(runtime, settings, bind(port), context), port):
            verify = __import__('ssl').create_default_context(cafile=str(ca.file))
            async with httpx.AsyncClient(verify=verify, trust_env=False) as http:
                base = f'https://127.0.0.1:{port}'
                host = {'Host': 'omnilink.test'}
                metadata = (await http.get(base + '/.well-known/oauth-authorization-server', headers=host)).json()
                assert metadata['issuer'].rstrip('/') == 'https://omnilink.test'
                assert metadata['authorization_endpoint'] == 'https://omnilink.test/authorize'
                challenge = await http.post(base + '/mcp', json={}, headers=host)
                assert challenge.status_code == 401
                pointer = challenge.headers['www-authenticate'].split('resource_metadata="')[1].split('"')[0]
                assert pointer.startswith('https://omnilink.test/.well-known/oauth-protected-resource')
                resource = (await http.get(base + pointer.removeprefix('https://omnilink.test'),
                                           headers=host)).json()
                assert resource['resource'].rstrip('/') == 'https://omnilink.test/mcp'
                assert (await http.get(base + '/.well-known/oauth-authorization-server',
                                       headers={'Host': 'other.example'})).status_code == 400


@pytest.mark.parametrize('extra', [['--public-port', '443'],
                                   ['--public-port', '443', '--public-host', 'omnilink.example']])
def test_the_cli_refuses_a_public_port_without_a_public_name_and_the_oauth_listener(tmp_path, extra):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    done = subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), '--port',
                           str(free_port()), *extra], capture_output=True, text=True, timeout=60)
    assert done.returncode != 0 and '--public-port needs --public-host and --oauth-port' in done.stderr


@contextlib.asynccontextmanager
async def _listening_on(host, coroutine, port):
    task = asyncio.create_task(coroutine)
    try:
        for _ in range(200):
            if task.done():
                task.result()
            try:
                socket.create_connection((host, port), timeout=1).close()
                break
            except OSError:
                await asyncio.sleep(0.05)
        else:
            pytest.fail('listener did not start')
        yield
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)




# -- 6a.1: the certificate must name the public host ------------------------------------------------------

def test_the_certificate_must_name_the_public_host_and_be_valid(tmp_path):
    from omnilink.tls import TLSConfigError, check_certificate_name
    ca = CA(tmp_path)
    cert, _ = ca.issue('listener', names=('omnilink.example', '*.edge.example'), ips=('127.0.0.1',))
    check_certificate_name(cert, 'omnilink.example')
    check_certificate_name(cert, 'OmniLink.Example.')                       # case and a trailing dot
    check_certificate_name(cert, 'eu.edge.example')                         # one wildcard label
    for wrong in ('other.example', 'a.b.edge.example', 'edge.example', '127.0.0.1'):
        with pytest.raises(TLSConfigError, match='does not name'):
            check_certificate_name(cert, wrong)
    (tmp_path / 'junk.pem').write_text('not a certificate')
    with pytest.raises(TLSConfigError, match='cannot be read'):
        check_certificate_name(tmp_path / 'junk.pem', 'omnilink.example')


def test_an_expired_certificate_is_refused(tmp_path):
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from omnilink.tls import TLSConfigError, check_certificate_name
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'old')])
    then = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=30)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(then).not_valid_after(then + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('omnilink.example')]), critical=False)
            .sign(key, hashes.SHA256()))
    path = tmp_path / 'old.pem'
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    with pytest.raises(TLSConfigError, match='expired'):
        check_certificate_name(path, 'omnilink.example')


def test_the_cli_refuses_a_certificate_for_another_name(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    ca = CA(tmp_path)
    cert, key = ca.issue('listener', names=('other.example',), ips=('127.0.0.1',))
    done = subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), '--port', str(free_port()),
                           '--oauth-port', str(free_port()), '--public-host', 'omnilink.example',
                           '--tls-cert', str(cert), '--tls-key', str(key)],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode != 0 and 'does not name --public-host omnilink.example' in done.stderr
