"""A real ContextBridge (pinned, in an environment of its own) on loopback for the 4e tests.

Its own code, unchanged: the Computer Engine with a temporary device policy (one
readable root, no writable roots, commands disabled), its remote OAuth endpoint on
loopback with an owner passphrase and authenticator, and ``127.0.0.1`` as an allowed
redirect host. Nothing here touches a production ContextBridge.

It needs FastMCP 3 and OmniLink uses FastMCP 4, so it only ever runs as another process,
with the interpreter that ``peers.LEGACY_PYTHON`` names.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import secrets
import socket
import subprocess
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from peers import LEGACY_PYTHON, legacy_has

PASSPHRASE = 'correct horse battery staple'


needs_contextbridge = pytest.mark.skipif(
    not legacy_has('contextbridge') and os.environ.get('OMNILINK_REQUIRE_LEGACY') != '1',
    reason='ContextBridge is not installed (tests/contextbridge-requirements.txt; '
           'OMNILINK_REQUIRE_LEGACY=1 makes this a failure)')


def contextbridge(code: str, *args: str) -> str:
    """Run ``code`` with ContextBridge's own modules, and return what it prints."""
    return subprocess.run([LEGACY_PYTHON, '-c', code, *args], check=True, capture_output=True, text=True,
                          timeout=60).stdout.strip()


def program(name: str) -> str:
    return str(Path(LEGACY_PYTHON).with_name(name))


def _ports(count: int) -> list[int]:
    """Free loopback ports, all different: every socket stays bound until all are
    chosen, so the OS cannot hand the same ephemeral port out twice (a closed socket's
    port can be returned again by the next bind)."""
    with contextlib.ExitStack() as stack:
        ports = []
        for _ in range(count):
            sock = stack.enter_context(socket.socket())
            sock.bind(('127.0.0.1', 0))
            ports.append(sock.getsockname()[1])
        return ports


class Bridge:
    def __init__(self, root: Path, *, allow_scopes=('computer:read',), writable=False):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        self.files = root / 'files'
        self.files.mkdir(exist_ok=True)
        (self.files / 'hello.txt').write_text('hello from the device\n')
        self.secret_dir = root / 'state'
        self.secret_dir.mkdir(mode=0o700, exist_ok=True)
        self.local_port, self.remote_port = _ports(2)
        self.origin = f'http://127.0.0.1:{self.remote_port}'
        self.url = self.origin + '/mcp'
        self.resource = self.origin + '/mcp'
        self.token = secrets.token_urlsafe(32)
        self.config = root / 'computer.yaml'
        config = {
            'name': 'ContextBridge Test',
            'serve': {'host': '127.0.0.1', 'port': self.local_port, 'audit_log': str(root / 'audit.jsonl')},
            'auth': {'scopes': ['computer:read', 'computer:write', 'computer:execute', 'computer:process']},
            'remote': {'enabled': True, 'host': '127.0.0.1', 'port': self.remote_port, 'public_url': self.origin,
                       'state': str(self.secret_dir / 'oauth.json'), 'allow_scopes': list(allow_scopes),
                       'allow_devices': ['local'], 'allowed_redirect_hosts': ['127.0.0.1'],
                       'access_token_minutes': 60},
            'filesystem': {'roots': [str(self.files)], 'writable_roots': [str(self.files)] if writable else []},
            'commands': {'mode': 'disabled'},
        }
        self.config.write_text(json.dumps(config))     # JSON is YAML
        self.totp_secret = contextbridge(
            'import pathlib, sys\n'
            'from contextbridge.oauth import totp\n'
            'from contextbridge.oauth.store import OAuthStore\n'
            'secret = totp.new_secret()\n'
            'OAuthStore(pathlib.Path(sys.argv[1])).set_owner(sys.argv[2], secret)\n'
            'print(secret)', str(self.secret_dir / 'oauth.json'), PASSPHRASE)
        self.process = None

    def code(self) -> str:
        """A fresh authenticator code. ContextBridge refuses a code whose window was
        used already; the test resets that counter in its own state file."""
        state_path = self.secret_dir / 'oauth.json'
        state = json.loads(state_path.read_text())
        state['owner']['totp_last_counter'] = 0
        state_path.write_text(json.dumps(state))
        return contextbridge('import sys\nfrom contextbridge.oauth import totp\n'
                             'print(totp.code_at(sys.argv[1], totp.counter_at()))', self.totp_secret)

    async def start(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith('CONTEXTBRIDGE')}
        env['CONTEXTBRIDGE_COMPUTER_TOKEN'] = self.token
        self.process = subprocess.Popen([program('contextbridge-computer'), '--config', str(self.config)], env=env,
                                        stdout=subprocess.DEVNULL, stderr=open(self.root / 'stderr.log', 'w'))
        async with httpx.AsyncClient() as http:
            for _ in range(300):
                if self.process.poll() is not None:
                    raise RuntimeError('ContextBridge exited: ' + (self.root / 'stderr.log').read_text()[-2000:])
                try:
                    await http.get(self.origin + '/.well-known/oauth-authorization-server')
                    return self
                except httpx.TransportError:
                    await asyncio.sleep(0.05)
        raise RuntimeError('ContextBridge did not start')

    async def stop(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                await asyncio.to_thread(self.process.wait, 10)
            except subprocess.TimeoutExpired:
                self.process.kill()

    async def __aenter__(self):
        return await self.start()

    async def __aexit__(self, *exc):
        await self.stop()

    async def tools(self) -> list[dict]:
        """The tool list over the local listener: how an operator exports the pinned
        catalogue once (the tests only; OmniLink never holds this token)."""
        from fastmcp import Client
        from fastmcp.client.transports import StreamableHttpTransport
        async with Client(StreamableHttpTransport(f'http://127.0.0.1:{self.local_port}/mcp', auth=self.token)) as c:
            return [t.model_dump(mode='json', by_alias=True, exclude_none=True) for t in await c.list_tools()]

    async def approve(self, authorize_url: str, *, scopes=('computer:read',), devices=('local',), deny=False):
        """The owner's consent in ContextBridge: open the authorization URL, then
        approve (passphrase and authenticator code) with these scopes and devices.
        ContextBridge's redirect is followed to OmniLink's loopback callback."""
        async with httpx.AsyncClient(timeout=30) as http:
            answer = await http.get(authorize_url)
            assert answer.status_code == 302, answer.text
            request_id = parse_qs(urlsplit(answer.headers['location']).query)['request'][0]
            page = await http.get(self.origin + '/consent', params={'request': request_id})
            form_token = re.search(r'name="form_token" value="([^"]+)"', page.text).group(1)
            data = {'request': request_id, 'form_token': form_token, 'passphrase': PASSPHRASE,
                    'totp': self.code(), 'action': 'deny' if deny else 'approve',
                    'scope': list(scopes), 'device': list(devices)}
            consent = await http.post(self.origin + '/consent', data=data)
            assert consent.status_code == 302, consent.text
            return await http.get(consent.headers['location'])

    def grants(self) -> dict:
        return json.loads((self.secret_dir / 'oauth.json').read_text()).get('grants', {})

    def revoke_all(self):
        """The owner revokes every grant in ContextBridge (its own admin command)."""
        state = json.loads((self.secret_dir / 'oauth.json').read_text())
        for client_id in list(state.get('clients', {})):
            subprocess.run([program('contextbridge-admin'), '--config', str(self.config), 'oauth-revoke', client_id],
                           check=True, capture_output=True, timeout=60)


@contextlib.asynccontextmanager
async def running(root: Path, **kwargs):
    bridge = Bridge(root, **kwargs)
    await bridge.start()
    try:
        yield bridge
    finally:
        await bridge.stop()
