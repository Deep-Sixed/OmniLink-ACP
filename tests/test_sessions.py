"""Stateful MCP sessions, limited per principal and ended when idle
(src/omnilink/sessions.py)."""
import asyncio
import subprocess
import sys

import httpx
import pytest
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager

from omnilink.sessions import SessionLimitError, SessionLimits

from conftest import client, free_port
from test_data_listener import INIT, MCP, listening
from test_front import Setup

LIST = {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'}


def test_the_sdk_members_the_limit_wraps_still_exist():
    """An MCP SDK upgrade that renames these must fail here, not drop the limit."""
    manager = StreamableHTTPSessionManager(app=None)
    for member in ('_admit_session', '_server_instances', 'handle_request', 'session_idle_timeout'):
        assert hasattr(manager, member), member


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
    async with client(s.url, setup.alice) as c:
        assert c.transport.get_session_id()
        for value in ('a', 'b', 'c'):
            assert (await c.call_tool('mock__echo', {'value': value})).data == value


async def test_the_oauth_listener_limits_its_sessions_too(tmp_path):
    from omnilink.oauth import OAuthSettings, build_app
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        _, app, _ = build_app(runtime, OAuthSettings(free_port()), SessionLimits(per_principal=5, idle_seconds=30))
        async with app.router.lifespan_context(app):
            limiter = app.state.session_limiter
            assert limiter.limits == SessionLimits(5, 30)
            assert limiter.manager.session_idle_timeout == 30


@pytest.mark.parametrize('flags, message', [(['--session-limit', '0'], 'integer from 1 to 10000'),
                                            (['--session-idle-seconds', '0'], 'from 1 second to 7 days')])
def test_the_cli_refuses_invalid_limits(tmp_path, flags, message):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    done = subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), '--port',
                           str(free_port()), *flags], capture_output=True, text=True, timeout=60)
    assert done.returncode != 0 and message in done.stderr
