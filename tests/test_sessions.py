"""MCP sessions and sessionless requests, limited per principal; idle sessions end
(src/omnilink/sessions.py)."""
import asyncio
import contextlib
import subprocess
import sys

import httpx
import pytest

from omnilink.sessions import SessionLimitError, SessionLimits

from conftest import RawMCP, client, free_port
from test_data_listener import INIT, MCP, listening
from test_front import Setup, until

LIST = {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'}


@pytest.mark.parametrize('limit, idle', [(0, 60), (10_001, 60), (True, 60), (2, 0), (2, float('inf')),
                                         (2, 8 * 24 * 3600), ('2', 60)])
def test_invalid_limits_are_refused(limit, idle):
    with pytest.raises(SessionLimitError):
        SessionLimits(limit, idle)


class Sessions:
    def __init__(self, port):
        self.url = f'http://127.0.0.1:{port}/mcp'

    async def open(self, token):
        async with httpx.AsyncClient(trust_env=False) as http:
            r = await http.post(self.url, json=INIT, headers={**MCP, 'Authorization': f'Bearer {token}'})
        return r.status_code, r.headers.get('mcp-session-id')

    async def use(self, token, session):
        async with httpx.AsyncClient(trust_env=False) as http:
            r = await http.post(self.url, json=LIST, headers={**MCP, 'Authorization': f'Bearer {token}',
                                                              'mcp-session-id': session,
                                                              'MCP-Protocol-Version': '2025-06-18'})
        return r.status_code

    async def end(self, token, session):
        async with httpx.AsyncClient(trust_env=False) as http:
            r = await http.delete(self.url, headers={'Authorization': f'Bearer {token}', 'mcp-session-id': session,
                                                     'MCP-Protocol-Version': '2025-06-18'})
        return r.status_code


@pytest.fixture
async def limited(tmp_path, request):
    limits = request.param
    setup = Setup(tmp_path)
    setup.write(setup.config(allow_bob=('mcp:mock/echo',)))
    async with setup.runtime() as runtime:
        async with listening(runtime, sessions=limits) as port:
            yield setup, Sessions(port)


@pytest.mark.parametrize('limited', [SessionLimits(per_principal=3)], indirect=True)
async def test_a_principal_holds_at_most_its_limit_and_others_are_unaffected(limited):
    setup, s = limited
    opened = [await s.open(setup.alice) for _ in range(3)]
    assert all(status == 200 and session for status, session in opened)
    assert (await s.open(setup.alice))[0] == 503                     # the fourth is refused
    for _, session in opened:                                         # the open ones still work
        assert await s.use(setup.alice, session) == 200
    assert (await s.open(setup.bob))[0] == 200                       # another principal is unaffected
    assert await s.end(setup.alice, opened[0][1]) == 200              # ending one makes room
    assert (await s.open(setup.alice))[0] == 200
    assert (await s.open(setup.alice))[0] == 503


@pytest.mark.parametrize('limited', [SessionLimits(per_principal=3)], indirect=True)
async def test_sessions_stay_bound_to_their_principal(limited):
    setup, s = limited
    _, session = await s.open(setup.alice)
    assert await s.use(setup.bob, session) == 404
    assert await s.use(setup.alice, session) == 200


@pytest.mark.parametrize('limited', [SessionLimits(per_principal=2, idle_seconds=1)], indirect=True)
async def test_idle_sessions_end_and_free_their_place(limited):
    setup, s = limited
    sessions = [(await s.open(setup.alice))[1] for _ in range(2)]
    assert (await s.open(setup.alice))[0] == 503
    await asyncio.sleep(2.5)
    for session in sessions:
        assert await s.use(setup.alice, session) == 404             # ended when idle
    assert (await s.open(setup.alice))[0] == 200


@pytest.mark.parametrize('limited', [SessionLimits(per_principal=1, idle_seconds=2)], indirect=True)
async def test_a_session_in_use_is_not_idle(limited):
    setup, s = limited
    _, session = await s.open(setup.alice)
    for _ in range(4):                                                # 4 s of use, 2 s idle limit
        await asyncio.sleep(1)
        assert await s.use(setup.alice, session) == 200


@pytest.mark.parametrize('limited', [SessionLimits(per_principal=2)], indirect=True)
async def test_mcp_clients_keep_stateful_sessions(limited):
    setup, s = limited
    async with client(s.url, setup.alice, 'legacy') as c:
        assert c.transport.get_session_id()
        for value in ('a', 'b', 'c'):
            assert (await c.call_tool('mock__echo', {'value': value})).data == value


async def test_the_oauth_listener_limits_its_sessions_too(tmp_path):
    from omnilink.oauth import OAuthSettings, build_app
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        _, app, _ = build_app(runtime, OAuthSettings(free_port()), SessionLimits(per_principal=5, idle_seconds=30))
        assert app.state.session_limits == SessionLimits(5, 30)


@pytest.mark.parametrize('flags, message', [(['--session-limit', '0'], 'integer from 1 to 10000'),
                                            (['--session-idle-seconds', '0'], 'from 1 second to 7 days')])
def test_the_cli_refuses_invalid_limits(tmp_path, flags, message):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    done = subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), '--port',
                           str(free_port()), *flags], capture_output=True, text=True, timeout=60)
    assert done.returncode != 0 and message in done.stderr


# -- without sessions (2026-07-28) -------------------------------------------------------------------------

async def start_waiting(raw, http, tmp_path, n):
    marker = tmp_path / f'call{n}'
    task = asyncio.create_task(raw.post(http, 'tools/call', {'name': 'mock__wait',
                                                             'arguments': {'marker': str(marker)}}, n))
    await until(marker.with_suffix('.started').exists)
    return task


@pytest.fixture
async def waiting(tmp_path):
    """A gateway with a limit of 3, and a tool that stays in progress."""
    setup = Setup(tmp_path)
    allow = ('mcp:mock/echo', 'mcp:mock/wait')
    setup.write(setup.config(allow_alice=allow, allow_bob=allow))
    async with setup.runtime() as runtime:
        async with listening(runtime, sessions=SessionLimits(per_principal=3)) as port:
            async with httpx.AsyncClient(trust_env=False, timeout=60) as http:
                yield setup, Sessions(port), http


ECHO = {'name': 'mock__echo', 'arguments': {'value': 'x'}}


async def test_sessionless_requests_are_limited_while_they_run(waiting, tmp_path):
    setup, s, http = waiting
    alice, bob = RawMCP(s.url, setup.alice, '2026-07-28'), RawMCP(s.url, setup.bob, '2026-07-28')
    running = [await start_waiting(alice, http, tmp_path, n) for n in range(3)]
    try:
        refused = await alice.post(http, 'tools/call', ECHO, 9)
        assert refused.status_code == 503
        assert refused.json()['error']['message'] == 'Too many open sessions'
        assert (await alice.post(http, 'tools/list', {}, 9)).status_code == 503
        assert (await bob.post(http, 'tools/call', ECHO, 9)).status_code == 200      # another principal
        running.pop().cancel()                                                      # the client goes away
        await until(lambda: _status(alice.post(http, 'tools/call', ECHO, 9), 200))
    finally:
        for task in running:
            task.cancel()
        await asyncio.gather(*running, return_exceptions=True)
    # Nothing is left behind by many requests one after the other.
    for n in range(12):
        assert (await alice.post(http, 'tools/call', ECHO, n)).status_code == 200


async def _status(call, wanted):
    return (await call).status_code == wanted


async def test_sessions_and_sessionless_requests_share_one_limit(waiting, tmp_path):
    setup, s, http = waiting
    alice = RawMCP(s.url, setup.alice, '2026-07-28')
    sessions = [(await s.open(setup.alice))[1] for _ in range(2)]
    running = await start_waiting(alice, http, tmp_path, 1)
    try:
        assert (await s.open(setup.alice))[0] == 503
        assert (await alice.post(http, 'tools/call', ECHO, 2)).status_code == 503
        assert await s.use(setup.alice, sessions[0]) == 200             # what is open still works
        assert await s.end(setup.alice, sessions[0]) == 200
        assert (await alice.post(http, 'tools/call', ECHO, 2)).status_code == 200
    finally:
        running.cancel()
        await asyncio.gather(running, return_exceptions=True)


async def test_a_listening_stream_holds_a_place(waiting):
    setup, s, http = waiting
    alice = RawMCP(s.url, setup.alice, '2026-07-28')
    async with contextlib.AsyncExitStack() as streams:
        for n in range(3):
            body, headers = alice.message('subscriptions/listen', {'notifications': {'toolsListChanged': True}}, n)
            response = await streams.enter_async_context(http.stream('POST', s.url, json=body, headers=headers))
            assert response.status_code == 200
        assert (await alice.post(http, 'tools/list', {}, 9)).status_code == 503
    await until(lambda: _status(alice.post(http, 'tools/list', {}, 9), 200))


@pytest.mark.parametrize('version', ['2026-07-28', '2099-01-01', 'nonsense', ''])
async def test_no_version_header_avoids_the_limit(waiting, version):
    """Whatever the header says, a request is in a session, opens one, or counts itself."""
    setup, s, http = waiting
    sessions = [(await s.open(setup.alice))[1] for _ in range(3)]
    headers = {**MCP, 'Authorization': f'Bearer {setup.alice}', 'MCP-Protocol-Version': version}
    assert (await http.post(s.url, json=INIT, headers=headers)).status_code == 503
    assert (await http.post(s.url, json=LIST, headers=headers)).status_code == 503
    del sessions


async def test_a_flood_of_sessionless_requests_stays_within_the_limit(waiting, tmp_path):
    setup, s, http = waiting
    alice = RawMCP(s.url, setup.alice, '2026-07-28')
    async def one(n):
        marker = tmp_path / f'flood{n}'
        async with asyncio.timeout(4):
            answer = await alice.post(http, 'tools/call', {'name': 'mock__wait', 'arguments': {'marker': str(marker)}}, n)
            return answer.status_code
    answers = await asyncio.gather(*(one(n) for n in range(20)), return_exceptions=True)
    assert answers.count(503) == 17
    assert sum(isinstance(a, TimeoutError) for a in answers) == 3


async def test_the_oauth_listener_enforces_the_limits_too(tmp_path):
    import test_oauth as o
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        root = runtime.admins.create('root', 'admin')
        seeds = {'root': o.Logins(runtime.store, runtime.registry.audit).set('root', o.PASS)}
        settings = o.OAuthSettings(free_port())
        async with o.listening(runtime, settings, SessionLimits(per_principal=2, idle_seconds=1)) as http:
            w = o.World(setup, runtime, settings, http, seeds, root)
            # Two OAuth clients of one principal: the limit is the principal's.
            tokens = [(await o.flow(w))[1]['access_token'] for _ in range(2)]
            s = Sessions(settings.port)
            opened = [(await s.open(token))[1] for token in tokens]
            assert all(opened) and (await s.open(tokens[0]))[0] == 503
            async with httpx.AsyncClient(trust_env=False) as plain:
                sessionless = RawMCP(s.url, tokens[1], '2026-07-28')
                assert (await sessionless.post(plain, 'tools/list', {}, 1)).status_code == 503
                await asyncio.sleep(2.5)                                   # the sessions end when idle
                assert await s.use(tokens[0], opened[0]) == 404
                assert (await sessionless.post(plain, 'tools/list', {}, 1)).status_code == 200
