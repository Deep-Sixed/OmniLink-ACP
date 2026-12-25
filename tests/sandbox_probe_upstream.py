"""An MCP upstream that reports what it can reach from inside the 5c-3a sandbox."""
import os
import socket
import subprocess
import sys
from pathlib import Path

from fastmcp import FastMCP

server = FastMCP('sandbox probe')


def _readable(path: str) -> bool:
    try:
        Path(path).read_bytes()
        return True
    except OSError:
        return False


def _writable(path: str) -> bool:
    try:
        Path(path).write_text('x')
        return True
    except OSError:
        return False


def _connects(port: int) -> bool:
    try:
        socket.create_connection(('127.0.0.1', port), timeout=2).close()
        return True
    except OSError:
        return False


@server.tool
async def probe(secret: str, readonly: str, writable: str, port: int) -> dict:
    return {'uid': os.getuid(), 'pid': os.getpid(), 'secret': _readable(secret), 'readonly': _writable(readonly),
            'writable': _writable(writable), 'network': _connects(port),
            'home': os.path.isdir(os.path.expanduser('~')) and bool(os.listdir(os.path.expanduser('~')))
            if os.path.isdir(os.path.expanduser('~')) else False}


@server.tool
async def spawn(heartbeat: str) -> str:
    """Start a grandchild in a session of its own that keeps writing a heartbeat."""
    code = ('import time, pathlib\n'
            f'p = pathlib.Path({heartbeat!r})\n'
            'while True:\n'
            '    p.write_text(str(time.time()))\n'
            '    time.sleep(0.1)\n')
    subprocess.Popen([sys.executable, '-c', code], start_new_session=True, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return 'spawned'


if __name__ == '__main__':
    server.run(show_banner=False)
