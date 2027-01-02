import dataclasses
import json
import os
import stat
import sys
from pathlib import Path

import pytest

from omnilink.transports import StdioAdapter as _StdioAdapter


@dataclasses.dataclass(frozen=True)
class StdioAdapter(_StdioAdapter):
    """Phase 2b's behaviour, outside the 5c-3a sandbox (tests/test_stdio_sandbox.py covers it)."""
    sandbox: object = None
from omnilink.upstream import UpstreamError

MOCK = str(Path(__file__).with_name('mock_upstream.py'))
SDK_FIXED = {'HOME', 'LOGNAME', 'PATH', 'SHELL', 'TERM', 'USER'}
# Set by the child Python itself (PEP 538 locale coercion), not inherited.
PYTHON_RUNTIME = {'LC_CTYPE'}


async def environment(adapter):
    result = await adapter.invoke('environment', {})
    return result.structured_content or json.loads(result.content[0].text)


async def test_gateway_secrets_are_not_inherited(monkeypatch):
    monkeypatch.setenv('OMNILINK_TEST_SECRET', 'must-not-leak')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'must-not-leak')
    report = await environment(StdioAdapter(sys.executable, (MOCK,)))
    names = set(report['names'])
    assert 'OMNILINK_TEST_SECRET' not in names and 'AWS_SECRET_ACCESS_KEY' not in names
    # Python itself may add a few runtime variables; nothing beyond the SDK's
    # fixed set may come from the gateway.
    assert {n for n in names if n in os.environ} <= SDK_FIXED | PYTHON_RUNTIME
    assert report['cwd'] == '/'


async def test_explicit_env_and_pass_env(monkeypatch, tmp_path):
    monkeypatch.setenv('PROBE_SOURCE', 'passed-through')
    monkeypatch.setenv('UNLISTED', 'must-not-leak')
    adapter = StdioAdapter(sys.executable, (MOCK,), env=(('PROBE', 'literal'),),
                           pass_env=('PROBE_SOURCE',), cwd=str(tmp_path))
    report = await environment(adapter)
    assert report['probe'] == 'literal'
    assert 'PROBE_SOURCE' in report['names'] and 'UNLISTED' not in report['names']
    assert Path(report['cwd']).resolve() == tmp_path.resolve()


async def test_missing_pass_env_fails_closed(monkeypatch):
    monkeypatch.delenv('NOT_SET_ANYWHERE', raising=False)
    adapter = StdioAdapter(sys.executable, (MOCK,), pass_env=('NOT_SET_ANYWHERE',))
    with pytest.raises(UpstreamError, match='pass_env'):
        await adapter.invoke('environment', {})


def test_command_validation(tmp_path):
    script = tmp_path / 'not-executable'
    script.write_text('#!/bin/sh\n')
    with pytest.raises(UpstreamError, match='absolute'):
        StdioAdapter('python3')
    with pytest.raises(UpstreamError, match='existing executable'):
        StdioAdapter(str(tmp_path / 'missing'))
    with pytest.raises(UpstreamError, match='existing executable'):
        StdioAdapter(str(script))
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    StdioAdapter(str(script))
    with pytest.raises(UpstreamError, match='args'):
        StdioAdapter(sys.executable, ('ok', 'bad\0arg'))
    with pytest.raises(UpstreamError, match='env'):
        StdioAdapter(sys.executable, env=(('lower', 'x'),))
    with pytest.raises(UpstreamError, match='pass_env'):
        StdioAdapter(sys.executable, pass_env=('bad name',))
    with pytest.raises(UpstreamError, match='cwd'):
        StdioAdapter(sys.executable, cwd='relative')


async def test_shell_metacharacters_are_not_interpreted(tmp_path):
    marker = tmp_path / 'pwned'
    adapter = StdioAdapter(sys.executable, (MOCK, f'; touch {marker}', f'$(touch {marker})'))
    await environment(adapter)
    assert not marker.exists()
