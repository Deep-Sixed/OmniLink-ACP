"""Connection admission on the HTTP listeners (src/omnilink/listeners.py).

A client that opens connections and never completes a request's headers must not be
able to exhaust the process's file descriptors, keep a connection open past the
header deadline, or make the log grow without bound; clients that send their requests
promptly are served throughout."""
import asyncio
import contextlib
import json
import logging
import os
import resource
import socket
import subprocess
import sys
import time

import httpx
import pytest
import uvicorn
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route

from omnilink.listeners import (ConnectionGuard, RepeatFilter, _Summary, budget, limit_loop_logging,
                                raise_descriptor_limit)

from conftest import free_port
from test_front import Setup

HALF = b'GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\n'          # headers never finished
FULL = b'GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'


async def ok(request):
    return PlainTextResponse('ok')


@contextlib.asynccontextmanager
async def listening(guard):
    port = free_port()
    config = uvicorn.Config(Starlette(routes=[Route('/ok', ok)]), host='127.0.0.1', port=port,
                            log_level='warning', lifespan='off', **guard.options())
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    for _ in range(200):
        if server.started:
            break
        await asyncio.sleep(.02)
    try:
        yield port
    finally:
        server.should_exit = True
        await asyncio.gather(task, return_exceptions=True)


async def request(port, data=FULL, timeout=5.0):
    reader, writer = await asyncio.open_connection('127.0.0.1', port)
    try:
        writer.write(data)
        await writer.drain()
        return await asyncio.wait_for(reader.read(), timeout)
    finally:
        writer.close()


async def half_open(port, n):
    out = []
    for _ in range(n):
        reader, writer = await asyncio.open_connection('127.0.0.1', port)
        writer.write(HALF)
        await writer.drain()
        out.append((reader, writer))
    return out


async def closed_by_server(reader, within):
    try:
        return await asyncio.wait_for(reader.read(), within) == b''
    except (asyncio.TimeoutError, ConnectionError):
        return False


def test_the_budget_follows_the_descriptor_limit():
    assert budget(1024) == (512, 128)
    assert budget(65536) == (8192, 256)
    assert budget(256)[0] >= 64 and budget(256)[1] >= 16       # never zero, whatever the limit
    soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    assert raise_descriptor_limit() >= soft                     # only ever raised


def test_invalid_limits_are_refused():
    with pytest.raises(ValueError):
        ConnectionGuard(0, 1)
    with pytest.raises(ValueError):
        ConnectionGuard(1, 1, header_timeout=0)


async def test_half_sent_requests_do_not_crowd_out_prompt_ones():
    guard = ConnectionGuard(max_connections=64, max_pending=8, header_timeout=30)
    async with listening(guard) as port:
        held = await half_open(port, 40)
        assert len(guard.pending) <= 8                          # bounded before any parsing
        assert (await request(port)).startswith(b'HTTP/1.1 200')
        # The oldest half-sent connections were dropped to make room.
        dropped = [await closed_by_server(r, 2) for r, _ in held[:30]]
        assert all(dropped) and guard.evicted >= 32
        for _, w in held:
            w.close()


async def test_a_burst_accepted_at_once_does_not_crowd_out_a_prompt_one():
    guard = ConnectionGuard(max_connections=64, max_pending=8, header_timeout=30)
    async with listening(guard) as port:
        # Without a turn of the event loop in between, so it accepts all of them together.
        held = [socket.create_connection(('127.0.0.1', port), timeout=5) for _ in range(200)]
        for s in held:
            s.sendall(HALF)
        prompt = socket.create_connection(('127.0.0.1', port), timeout=5)
        prompt.sendall(FULL)
        prompt.setblocking(False)
        answer = await asyncio.wait_for(asyncio.get_running_loop().sock_recv(prompt, 100), 5)
        assert answer.startswith(b'HTTP/1.1 200')
        assert guard.refused == 0 and guard.evicted >= 192
        for s in (*held, prompt):
            s.close()
        for _ in range(100):
            if not guard.open:
                break
            await asyncio.sleep(.02)
        assert guard.open == 0 and not guard.pending            # each place given back once


async def test_headers_must_complete_before_the_deadline():
    guard = ConnectionGuard(max_connections=64, max_pending=8, header_timeout=1.0)
    async with listening(guard) as port:
        (reader, writer), = await half_open(port, 1)
        started = time.monotonic()
        assert await closed_by_server(reader, 5)
        assert 0.8 <= time.monotonic() - started < 3
        assert guard.timed_out == 1 and not guard.pending and guard.open == 0
        writer.close()
        # Slow but within the deadline: served.
        reader, writer = await asyncio.open_connection('127.0.0.1', port)
        writer.write(b'GET /ok HTTP/1.1\r\n')
        await asyncio.sleep(.4)
        writer.write(b'Host: 127.0.0.1\r\nConnection: close\r\n\r\n')
        assert (await asyncio.wait_for(reader.read(), 5)).startswith(b'HTTP/1.1 200')
        writer.close()


async def test_the_deadline_applies_again_after_a_keep_alive_response():
    guard = ConnectionGuard(max_connections=64, max_pending=8, header_timeout=1.0)
    async with listening(guard) as port:
        reader, writer = await asyncio.open_connection('127.0.0.1', port)
        writer.write(b'GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
        assert (await reader.readuntil(b'ok')).startswith(b'HTTP/1.1 200')
        writer.write(b'GET /ok HTTP/1.1\r\n')                   # the next request, never finished
        assert await closed_by_server(reader, 3)
        writer.close()


async def test_connections_over_the_budget_are_refused_at_once():
    guard = ConnectionGuard(max_connections=4, max_pending=4, header_timeout=30)
    async with listening(guard) as port:
        held = await half_open(port, 4)
        reader, writer = await asyncio.open_connection('127.0.0.1', port)
        writer.write(FULL)
        assert await closed_by_server(reader, 2)                # aborted, nothing parsed
        assert guard.refused >= 1 and guard.open == 4
        writer.close()
        for _, w in held:
            w.close()
        await asyncio.sleep(.2)
        assert guard.open == 0
        assert (await request(port)).startswith(b'HTTP/1.1 200')


def test_summaries_log_once_per_interval():
    now = [0.0]
    records = []

    class Collect(logging.Handler):
        def emit(self, record):
            records.append(record.getMessage())
    logger = logging.getLogger('test.listeners.summary')
    logger.addHandler(Collect())
    summary = _Summary(logger, 60, clock=lambda: now[0])
    for _ in range(100_000):
        summary.count('dropped')
    now[0] = 61
    summary.count('dropped')
    assert len(records) == 2 and '100000 dropped' in records[1]


def test_repeated_messages_are_held_back():
    now = [0.0]
    f = RepeatFilter(burst=3, interval=60, clock=lambda: now[0])
    record = lambda: logging.LogRecord('uvicorn.error', logging.WARNING, '', 0, 'Invalid HTTP request received.',
                                       (), None)
    passed = sum(f.filter(record()) for _ in range(10_000))
    assert passed == 3
    now[0] = 61
    last = record()
    assert f.filter(last) and '9997 more' in last.msg


async def test_accept_errors_are_summarized_not_logged_each_time(caplog):
    loop = asyncio.get_running_loop()
    previous = loop.get_exception_handler()
    seen = []
    loop.set_exception_handler(lambda l, c: seen.append(c))
    try:
        limit_loop_logging(loop)
        with caplog.at_level(logging.WARNING, logger='omnilink.listeners'):
            for _ in range(10_000):
                loop.call_exception_handler({'message': 'socket.accept() out of system resource',
                                             'exception': OSError(24, 'Too many open files')})
        assert len([r for r in caplog.records if 'accept()' in r.getMessage()]) == 1
        loop.call_exception_handler({'message': 'something else'})
        assert seen == [{'message': 'something else'}]          # other errors reach the previous handler
    finally:
        loop.set_exception_handler(previous)


@pytest.mark.skipif(resource.getrlimit(resource.RLIMIT_NOFILE)[1] < 4096,
                    reason='the test client needs more descriptors than the gateway it floods')
def test_the_cli_survives_a_half_sent_flood_on_every_listener(tmp_path):
    """Without the guard, a gateway limited to 1024 descriptors stopped serving at about
    1030 half-sent requests and logged a traceback for every refused accept(). Each
    listener now keeps serving, closes the half-sent connections at the header deadline,
    and logs a bounded summary."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 8192), hard))
    setup = Setup(tmp_path)
    setup.write(setup.config())
    port, admin_port, oauth_port, secrets_port = (free_port() for _ in range(4))
    # The secrets API needs a vault file; nothing here reaches the backend it names.
    vault_file = tmp_path / 'vault.json'
    vault_file.write_text(json.dumps({'vault': {
        'address': 'https://127.0.0.1:1', 'ca_file': str(tmp_path / 'ca.pem'),
        'approle': {'role_id_file': str(tmp_path / 'role'), 'secret_id_file': str(tmp_path / 'secret')}}}))
    log = tmp_path / 'gateway.log'
    limit = lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 1024))
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith('_proxy')}
    with open(log, 'wb') as out:
        gateway = subprocess.Popen([sys.executable, '-m', 'omnilink.cli', '--config', str(setup.path), '--port',
                                    str(port), '--admin-port', str(admin_port), '--oauth-port', str(oauth_port),
                                    '--secrets-port', str(secrets_port), '--vault', str(vault_file)],
                                   stdout=out, stderr=subprocess.STDOUT, preexec_fn=limit, env=env)
    try:
        with httpx.Client(trust_env=False, timeout=5) as http:
            for _ in range(300):
                with contextlib.suppress(httpx.TransportError):
                    if http.get(f'http://127.0.0.1:{port}/readyz').status_code == 200:
                        break
                assert gateway.poll() is None, log.read_text()
                time.sleep(.1)

            def serving():
                # A fresh connection each time: an idle keep-alive connection is one
                # waiting for its next request's headers, and the oldest go first.
                get = lambda url: httpx.get(url, trust_env=False, timeout=5).status_code
                return (get(f'http://127.0.0.1:{port}/healthz'),
                        get(f'http://127.0.0.1:{admin_port}/api/v1/whoami'),
                        get(f'http://127.0.0.1:{oauth_port}/.well-known/oauth-authorization-server'),
                        httpx.post(f'http://127.0.0.1:{secrets_port}/api/v1/secrets/whoami', json={},
                                   trust_env=False, timeout=5).status_code)
            assert serving() == (200, 401, 200, 401)
            for target in (port, admin_port, oauth_port, secrets_port):
                held = []
                for _ in range(1200):
                    s = socket.create_connection(('127.0.0.1', target), timeout=5)
                    s.sendall(HALF)
                    held.append(s)
                assert serving() == (200, 401, 200, 401)
                assert len(os.listdir(f'/proc/{gateway.pid}/fd')) < 1000
                time.sleep(11)                                  # past the 10 s header deadline
                for s in held:
                    s.settimeout(0)
                    with contextlib.suppress(BlockingIOError, OSError):
                        assert s.recv(1) == b''                 # closed by the gateway
                    s.close()
                assert serving() == (200, 401, 200, 401)
        text = log.read_text(errors='ignore')
        assert 'Too many open files' not in text
        assert log.stat().st_size < 200_000
    finally:
        gateway.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            gateway.wait(15)
        if gateway.poll() is None:
            gateway.kill()
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


class _Server:
    """Stands in for the listeners' uvicorn server: records the config it was given."""
    seen = []

    def __init__(self, config, stopping):
        self.config = config
        _Server.seen.append(config)

    async def serve(self, sockets=None):
        return None


@pytest.mark.parametrize('listener', ['management', 'oauth', 'secrets'])
async def test_every_listener_serves_under_the_guard(listener, monkeypatch):
    """The management API, the OAuth listener and the secrets API run uvicorn with the
    guard's protocol (the data listener is covered end to end above)."""
    from omnilink import listeners, management, oauth, secrets_api
    _Server.seen.clear()
    monkeypatch.setattr(listeners, '_Server', _Server)
    guard = ConnectionGuard(64, 16)
    sock = socket.socket()
    if listener == 'management':
        monkeypatch.setattr(management, 'Management', lambda *a, **k: type('M', (), {'app': lambda self: ok})())
        await management.serve(None, sock=sock, guard=guard)
    elif listener == 'oauth':
        monkeypatch.setattr(oauth, 'build_app', lambda *a, **k: (ok, ok, None))
        await oauth.serve(None, oauth.OAuthSettings(free_port()), sock, guard=guard)
    else:
        class Secrets:
            async def aclose(self):
                return None
        monkeypatch.setattr(secrets_api, 'shared', lambda runtime: Secrets())
        monkeypatch.setattr(secrets_api, 'app', lambda runtime, secrets: ok)
        await secrets_api.serve(None, sock, guard=guard)
    config, = _Server.seen
    assert config.http is guard.protocol and config.ws == 'none'
