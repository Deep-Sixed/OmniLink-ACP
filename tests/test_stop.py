"""A gateway told to stop closes every listener at once: none takes a call that cannot run."""
import asyncio
import json
import signal
import sys

import pytest

from conftest import free_port

LISTENERS = ('data', 'admin', 'oauth', 'grpc')


async def accepts(port):
    try:
        _, writer = await asyncio.open_connection('127.0.0.1', port)
    except OSError:
        return False
    writer.close()
    return True


async def listening(ports):
    return [name for name, port in ports.items() if await accepts(port)]


@pytest.mark.parametrize('how', [signal.SIGTERM, signal.SIGINT])
async def test_no_listener_outlives_one_that_is_still_busy(tmp_path, how):
    ports = {}
    while len(set(ports.values())) < len(LISTENERS):
        ports = {name: free_port() for name in LISTENERS}
    config, log = tmp_path / 'gateway.json', tmp_path / 'log'
    config.write_text(json.dumps({'servers': [], 'clients': []}))
    with log.open('w') as out:
        process = await asyncio.create_subprocess_exec(
            sys.executable, '-c', 'import signal; signal.signal(signal.SIGINT, signal.default_int_handler); '
            'from omnilink.cli import main; main()', '--config', str(config), '--database', str(tmp_path / 'g.db'),
            '--port', str(ports['data']), '--admin-port', str(ports['admin']), '--oauth-port', str(ports['oauth']),
            '--grpc-port', str(ports['grpc']), stdout=out, stderr=out)
    try:
        async with asyncio.timeout(30):
            while len(await listening(ports)) < len(LISTENERS):
                assert process.returncode is None, log.read_text()
                await asyncio.sleep(0.1)
        # A request whose body is still to come keeps the OAuth listener busy.
        _, busy = await asyncio.open_connection('127.0.0.1', ports['oauth'])
        busy.write(f"POST /token HTTP/1.1\r\nHost: 127.0.0.1:{ports['oauth']}\r\nContent-Length: 9\r\n"
                   'Content-Type: application/x-www-form-urlencoded\r\n\r\n'.encode())
        await busy.drain()
        await asyncio.sleep(0.3)
        process.send_signal(how)
        await asyncio.sleep(2)
        assert process.returncode is None              # control: it is still stopping
        assert await listening(ports) == []
        busy.write(b'grant=no.')
        assert await asyncio.wait_for(process.wait(), 20) == 0
        busy.close()
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
    assert 'Traceback' not in log.read_text(), log.read_text()
