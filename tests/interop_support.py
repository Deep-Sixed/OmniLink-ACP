"""Shared by the cross-SDK tests (5c-3b): the pinned Node SDKs in tests/interop."""
import os
import shutil
from pathlib import Path

import pytest

INTEROP = Path(__file__).with_name('interop')


def node() -> str | None:
    found = shutil.which('node') or (shutil.which('node', path='/opt/node22/bin'))
    if found is None or not (INTEROP / 'node_modules' / '@a2a-js' / 'sdk').is_dir() \
            or not (INTEROP / 'node_modules' / '@modelcontextprotocol' / 'sdk').is_dir():
        return None
    return found


_REASON = ('Node and the pinned SDKs are needed (npm ci --prefix tests/interop); '
           'OMNILINK_REQUIRE_INTEROP=1 makes this a failure')
needs_node = pytest.mark.skipif(node() is None and os.environ.get('OMNILINK_REQUIRE_INTEROP') != '1', reason=_REASON)


def require_node() -> str:
    found = node()
    if found is None:
        pytest.fail(_REASON)
    return found
