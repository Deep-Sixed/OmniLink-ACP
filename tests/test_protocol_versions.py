"""Clients and upstreams of two generations of MCP, in every combination.

OmniLink negotiates with its client and with each upstream separately, so a client that
only knows sessions (2025-11-25) reaches an upstream that has none (2026-07-28), and the
other way round. The 2025 peers are real ones on the earlier SDK (``peers.py``)."""
import asyncio
import contextlib
import dataclasses
import json
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from omnilink import transports
from omnilink.auth import new_token
from omnilink.front import build_front
from omnilink.mcp_backend import descriptor
from omnilink.transports import StdioAdapter

from conftest import RawMCP, free_port, serve
from peers import CLIENTS, LEGACY_PYTHON, PeerRefused, needs_legacy
from test_front import Setup, until

UPSTREAM = str(Path(__file__).with_name('era_upstream.py'))
RAW = str(Path(__file__).with_name('raw_upstream.py'))
OLD, NEW = '2025-11-25', '2026-07-28'
PYTHON = {OLD: LEGACY_PYTHON, NEW: sys.executable}
TOOLS = ('echo', 'add', 'fail', 'wait', 'seen')
every_combination = pytest.mark.parametrize('client_era, upstream_era', [
    pytest.param(c, u, id=f'client-{c[:4]}-upstream-{u[:4]}', marks=needs_legacy if OLD in (c, u) else ())
    for c in (OLD, NEW) for u in (OLD, NEW)])
both_transports = pytest.mark.parametrize('transport', ['stdio', 'http'])


@pytest.fixture(autouse=True)
def forget_upstreams():
    transports._handshake.clear()


async def listening(port):
    async with asyncio.timeout(30):
        while True:
            with contextlib.suppress(OSError):
                (await asyncio.open_connection('127.0.0.1', port))[1].close()
                return
            await asyncio.sleep(0.05)


class HTTPUpstream:
    def __init__(self, era):
        self.era, self.port = era, free_port()

    async def start(self):
        self.process = subprocess.Popen([PYTHON[self.era], UPSTREAM, str(self.port)], stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL)
        await listening(self.port)

    def stop(self):
        self.process.terminate()
        self.process.wait(15)


class World:
    """A gateway between the clients and one upstream."""

    def __init__(self, tmp_path, upstream_era, transport):
        self.setup, self.era, self.transport = Setup(tmp_path), upstream_era, transport
        self.upstream = HTTPUpstream(upstream_era) if transport == 'http' else None

    def config(self, allow=TOOLS, **extra):
        server = {'command': PYTHON[self.era], 'args': [UPSTREAM]}
        cfg = self.setup.config(allow_alice=[f'mcp:mock/{t}' for t in allow], allow_bob=('mcp:mock/echo',))
        if self.transport == 'http':
            server = {'namespace': 'mock', 'transport': 'http', 'url': f'http://127.0.0.1:{self.upstream.port}/mcp',
                      'allow_private': ['127.0.0.1']}
            cfg['servers'] = [server]
        else:
            cfg['servers'][0].update(server)
        cfg.update(extra)
        return cfg

    @contextlib.asynccontextmanager
    async def running(self):
        if self.upstream is not None:
            await self.upstream.start()
        try:
            self.setup.write(self.config())
            async with self.setup.runtime(cleanup_timeout=2.0) as self.runtime:
                async with serve(build_front(self.runtime)) as self.url:
                    yield self
        finally:
            if self.upstream is not None:
                self.upstream.stop()

    async def apply(self, allow):
        """Write a configuration with these grants and wait until it applies. Meanwhile
        every client gets 401 (``front.py``), which ends a FastMCP 3 client's session, so
        this looks with requests of its own."""
        self.setup.write(self.config(allow))
        raw = RawMCP(self.url, self.setup.alice, NEW)

        async def applied():
            answer = await raw.post(http, 'tools/list', {}, 1)
            return answer.status_code == 200 and {t['name'] for t in raw.answer(answer)['result']['tools']} \
                == {f'mock__{t}' for t in allow}
        async with httpx.AsyncClient() as http:
            await until(applied)

    def client(self, era, token=None):
        return CLIENTS[era](self.url, token or self.setup.alice)

    def outcomes(self):
        return [json.loads(e['detail']) for e in self.runtime.registry.audit.events('invoke.result')]


@every_combination
@both_transports
async def test_list_call_and_errors(tmp_path, client_era, upstream_era, transport):
    async with World(tmp_path, upstream_era, transport).running() as w, w.client(client_era) as c:
        assert c.info['version'] == client_era
        tools = {t['name']: t for t in await c.tools()}
        assert set(tools) == {f'mock__{t}' for t in TOOLS}
        assert tools['mock__echo']['annotations'] == {'readOnlyHint': True, 'title': 'Echo'}
        assert tools['mock__add']['inputSchema']['required'] == ['a', 'b']
        assert (await c.call('mock__echo', {'value': 'é ✓'}))['text'] == 'é ✓'
        assert (await c.call('mock__add', {'a': 2, 'b': 3}))['structured'] == {'sum': 5}
        failed = await c.call('mock__fail', {})
        assert failed['error'] and 'upstream failure' in failed['text']
        refused = await c.call('mock__add', {'a': 'not a number'})
        assert refused['error']
        seen = (await c.call('mock__seen', {}))['structured']
        if transport == 'http':
            # The upstream was spoken to in its own version, whatever the client's is,
            # and without the client's credential.
            assert seen['mcp-protocol-version'] == upstream_era and seen['authorization'] == ''
            assert bool(seen['mcp-session-id']) == (upstream_era == OLD)
        async with w.client(client_era, w.setup.bob) as bob:
            assert [t['name'] for t in await bob.tools()] == ['mock__echo']
            hidden = await bob.call('mock__add', {'a': 1, 'b': 1})
            assert hidden['error'] and 'not permitted' in hidden['text']
        assert [o['status'] for o in w.outcomes()].count('completed') == 3 and len(w.outcomes()) >= 4


@every_combination
@both_transports
async def test_concurrent_calls_get_their_own_answers(tmp_path, client_era, upstream_era, transport):
    calls = 16 if transport == 'http' else 6         # each stdio call starts a process
    async with World(tmp_path, upstream_era, transport).running() as w, w.client(client_era) as c:
        answers = await asyncio.gather(*(c.call('mock__echo', {'value': f'v{n}'}) for n in range(calls)))
        assert [a['text'] for a in answers] == [f'v{n}' for n in range(calls)]
        assert [o['status'] for o in w.outcomes()] == ['completed'] * calls


@every_combination
@both_transports
async def test_a_cancelled_call_is_cancelled_upstream_and_recorded(tmp_path, client_era, upstream_era, transport):
    async with World(tmp_path, upstream_era, transport).running() as w, w.client(client_era) as c:
        marker = tmp_path / 'call'
        call = asyncio.create_task(c.call('mock__wait', {'marker': str(marker)}))
        await until(marker.with_suffix('.started').exists)
        assert (await c.call('mock__echo', {'value': 'meanwhile'}))['text'] == 'meanwhile'
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call
        await until(marker.with_suffix('.cancelled').exists)
        await until(lambda: len(w.outcomes()) == 2)
        # Over HTTP without sessions nothing can acknowledge it; that is what is recorded.
        known = 'unconfirmed' if (upstream_era, transport) == (NEW, 'http') else 'sent'
        assert {o['reason'] for o in w.outcomes() if o['status'] == 'uncertain'} \
            == {f'caller cancelled; cancellation {known}'}
        assert not marker.with_suffix('.completed').exists()
        assert (await c.call('mock__echo', {'value': 'after'}))['text'] == 'after'


@every_combination
async def test_grants_and_credentials_apply_to_the_next_request(tmp_path, client_era, upstream_era):
    async with World(tmp_path, upstream_era, 'http').running() as w, w.client(client_era) as c:
        assert (await c.call('mock__echo', {'value': '1'}))['text'] == '1'
        await w.apply(allow=['add'])
        refused = await c.call('mock__echo', {'value': 'x'})
        assert refused['error'] and 'not permitted' in refused['text']
        assert [t['name'] for t in await c.tools()] == ['mock__add']
        await w.apply(allow=TOOLS)
        assert (await c.call('mock__echo', {'value': '2'}))['text'] == '2'
        # The token is replaced: the open client is refused, and the new token works.
        w.setup.alice = new_token()
        await w.apply(allow=TOOLS)
        with pytest.raises(PeerRefused):
            await c.call('mock__echo', {'value': 'x'})
        async with w.client(client_era) as again:
            assert (await again.call('mock__echo', {'value': 'new token'}))['text'] == 'new token'


async def _allowed(c):
    return not (await c.call('mock__echo', {'value': 'x'}))['error']


@every_combination
async def test_an_upstream_restart_is_recovered_from(tmp_path, client_era, upstream_era):
    async with World(tmp_path, upstream_era, 'http').running() as w, w.client(client_era) as c:
        assert (await c.call('mock__echo', {'value': '1'}))['text'] == '1'
        w.upstream.stop()
        assert (await c.call('mock__echo', {'value': '2'}))['error']
        await w.upstream.start()
        await until(lambda: _allowed(c))
        assert (await c.call('mock__echo', {'value': '3'}))['text'] == '3'


@pytest.mark.parametrize('before, after', [pytest.param(OLD, NEW, marks=needs_legacy),
                                           pytest.param(NEW, OLD, marks=needs_legacy)])
async def test_an_upstream_that_changes_generation_keeps_working(tmp_path, before, after):
    """An upgrade or a rollback of the upstream alone: no restart of the gateway."""
    async with World(tmp_path, before, 'http').running() as w, w.client(NEW) as c:
        assert (await c.call('mock__seen', {}))['structured']['mcp-protocol-version'] == before
        w.upstream.stop()
        w.upstream.era = after
        await w.upstream.start()
        await until(lambda: _allowed(c))
        used = (await c.call('mock__seen', {}))['structured']['mcp-protocol-version']
        # A server of the newer generation here also speaks the older one, which is kept
        # until the next refresh asks again.
        assert used == (after if after == OLD else before)


@pytest.mark.parametrize('client_era', [pytest.param(OLD, marks=needs_legacy), NEW])
async def test_clients_recover_from_a_gateway_restart(tmp_path, client_era):
    """Without a session there is nothing to lose. With one, a new client opens another."""
    setup, port = Setup(tmp_path), free_port()
    setup.write(setup.config())

    async def start():
        process = await asyncio.create_subprocess_exec(
            sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), '--database', str(setup.database),
            '--port', str(port), '--admin-port', str(free_port()),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        async with asyncio.timeout(30), httpx.AsyncClient() as http:
            while True:
                with contextlib.suppress(httpx.TransportError):
                    if (await http.get(f'http://127.0.0.1:{port}/readyz')).status_code == 200:
                        return process
                await asyncio.sleep(0.1)

    url = f'http://127.0.0.1:{port}/mcp'
    process = await start()
    try:
        async with CLIENTS[client_era](url, setup.alice) as c:
            assert (await c.call('mock__echo', {'value': '1'}))['text'] == '1'
            process.terminate()
            await asyncio.wait_for(process.wait(), 20)
            process = await start()
            if client_era == NEW:
                assert (await c.call('mock__echo', {'value': '2'}))['text'] == '2'
        async with CLIENTS[client_era](url, setup.alice) as c:
            assert (await c.call('mock__echo', {'value': '3'}))['text'] == '3'
    finally:
        process.kill()
        await process.wait()


# -- the wire, exactly ------------------------------------------------------------------------------------

# Computed by OmniLink v0.1.1, on version 1 of the MCP SDK. Grants are suspended when a
# capability's revision changes, so neither an SDK upgrade nor the protocol version an
# upstream speaks may change one.
REVISIONS = {
    'plain': '620ed956909ca03a25ce4cd80e99f2eff9734cdc4c15dcf97ec2da1350f8e5b0',
    'hints': '753ae433e1443dd4956913f3ae8ce1f11d823d81cd51c71f6693d372e0d78ec5',
    'structured': '1b63bdcf83a5ccba814b49beab7d52c24e6668a23331feacb565c2497fe2222d',
    'nothing': '6997e97fbf046a8b1a04a1e9a8ab0b734f0c46ae444987fd1f31a67f217169e1'}
UNTYPED = {
    'empty_schema': '7b2aba6025dc14a1cd92cf82fc1119f1df04a23e6fccb9732e2584032115034d',
    'untyped': '6d79101a1e210904a920f9bb7dd4985e7f51cb0a9b0b4124593ca2f596a29e8c'}


def raw(era, quirk=''):
    return StdioAdapter(sys.executable, (RAW, era, quirk), sandbox=None)


@pytest.mark.parametrize('era, expected', [(OLD, {**REVISIONS, **UNTYPED}), (NEW, REVISIONS)])
async def test_capability_revisions_never_change(era, expected):
    assert {t.name: descriptor(t).canonical().revision for t in await raw(era).discover()} == expected


@pytest.mark.parametrize('client_era', [pytest.param(OLD, marks=needs_legacy), NEW])
async def test_what_an_upstream_declares_reaches_the_client(tmp_path, client_era):
    w = World(tmp_path, NEW, 'stdio')
    names = [*REVISIONS, *UNTYPED]
    cfg = w.config(allow=names)
    cfg['servers'][0].update(command=sys.executable, args=[RAW, OLD])
    w.config = lambda: cfg
    async with w.running(), w.client(client_era) as c:
        tools = {t['name'].removeprefix('mock__'): t for t in await c.tools()}
        assert set(tools) == set(names)
        assert tools['empty_schema']['inputSchema'] == {'type': 'object'}
        assert tools['untyped']['inputSchema'] == {'type': 'object', 'properties': {'a': {}}}
        assert tools['hints']['inputSchema']['x-top'] == [1, None, 'é']
        assert tools['hints']['annotations']['destructiveHint'] is False
        for name in ('untyped', 'structured'):
            assert (await c.call(f'mock__{name}', {'a': 1}))['structured'] == {'n': 1}


async def test_an_upstream_that_ends_at_an_unknown_request_is_opened_with_initialize():
    adapter = raw(OLD, 'exits')
    assert len(await adapter.discover()) == len(REVISIONS) + len(UNTYPED)
    assert (await adapter.invoke('plain', {'a': 1})).content[0].text == '{"a": 1}'


async def test_the_version_is_asked_once_and_again_at_each_discovery(monkeypatch):
    modes = []
    bounded = transports.ClientAdapter._bounded_client
    monkeypatch.setattr(transports.ClientAdapter, '_bounded_client',
                        lambda self, legacy: (modes.append(legacy), bounded(self, legacy))[1])
    old, new = raw(OLD), raw(NEW)
    for adapter in (old, new):
        await adapter.discover()
        await adapter.invoke('plain', {})
        await adapter.discover()
    assert modes == [False, True, False, False, False, False]
    assert old.handshake_key() in transports._handshake and new.handshake_key() not in transports._handshake
    # A failure to open forgets it: the upstream may have been replaced.
    transports._handshake[(gone := dataclasses.replace(old, args=(RAW + '.missing',))).handshake_key()] = None
    with pytest.raises(Exception):
        await gone.invoke('plain', {})
    assert gone.handshake_key() not in transports._handshake


async def test_a_replaced_upstream_that_refuses_initialize_loses_no_call():
    adapter = raw(NEW)
    transports._handshake[adapter.handshake_key()] = None       # as if it had needed initialize
    assert (await adapter.invoke('plain', {'a': 1})).content[0].text == '{"a": 1}'
    assert adapter.handshake_key() not in transports._handshake


async def test_a_request_for_input_never_counts_as_a_completed_call(tmp_path):
    """OmniLink has nobody to ask, so the call fails, and is not reported as done."""
    w = World(tmp_path, NEW, 'stdio')
    cfg = w.config(allow=['plain'])
    cfg['servers'][0].update(command=sys.executable, args=[RAW, NEW, 'input'])
    w.config = lambda: cfg
    async with w.running(), w.client(NEW) as c:
        assert (await c.call('mock__plain', {}))['error']
        assert [o['status'] for o in w.outcomes()] and 'completed' not in [o['status'] for o in w.outcomes()]
