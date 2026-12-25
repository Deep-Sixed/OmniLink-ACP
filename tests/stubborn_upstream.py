"""STDIO upstream that ignores SIGTERM and cannot exit cleanly.

Models a hung upstream: a non-daemon thread keeps the process alive past stdin EOF
and SIGTERM is ignored, so only SIGKILL ends it. By default the thread starts when
hang_on_exit runs. Options:
  --hang-on-exit MARKER  start the thread at startup (stubborn discovery)
  --slow-start MARKER    sleep before serving (cancellation during startup)
Both write the process ID to MARKER first.
"""
import os
import signal
import sys
import threading
import time
from pathlib import Path

from fastmcp import FastMCP

signal.signal(signal.SIGTERM, signal.SIG_IGN)
server = FastMCP('stubborn mock')


def hang():
    threading.Thread(target=time.sleep, args=(120,), daemon=False).start()


@server.tool
def hang_on_exit(marker: str) -> str:
    Path(marker).write_text(str(os.getpid()))
    hang()
    return 'ok'


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] in ('--hang-on-exit', '--slow-start'):
        Path(sys.argv[2]).write_text(str(os.getpid()))
        hang()
        if sys.argv[1] == '--slow-start':
            time.sleep(60)
    server.run(show_banner=False)
