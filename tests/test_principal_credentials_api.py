"""Per-principal upstream credentials through the management API (registry mode).

In registry mode the management API is the only way to add an upstream, so a
principal-mode upstream (``credential_mode: principal`` with its pinned
``catalogue``) must be accepted there, validated exactly as in the configuration
file."""
import json

import pytest
from fastmcp.exceptions import ToolError

from omnilink.principal_credentials import PrincipalCredentials

from conftest import client
from test_principal_credentials import CATALOGUE, Upstream
from test_registry_mode import _migrate, plane  # noqa: F401  (the fixture)


def server(catalogue, url='http://127.0.0.1:9/mcp', **extra):
    return {'namespace': 'qg', 'transport': 'http', 'url': url, 'credential_mode': 'principal',
            'catalogue': str(catalogue), 'allow_private': ['127.0.0.1'], **extra}


async def authority(p, capability):
    caps = (await p.call('GET', '/capabilities', role='viewer')).json()
    return [c for c in caps if c['capability_id'] == capability][0]['authority']


async def names(p, token):
    async with client(p.mcp, token) as c:
        return {t.name for t in await c.list_tools()}


async def test_a_principal_mode_upstream_is_created_and_used_through_the_api(plane, tmp_path):
    p = plane
    await _migrate(p)
    catalogue = tmp_path / 'qg-tools.json'
    catalogue.write_text(json.dumps(CATALOGUE))
    upstream = Upstream()
    async with upstream.running():
        created = await p.call('POST', '/upstreams', json=server(catalogue, upstream.url))
        assert created.status_code == 200, created.text
        assert created.json()['catalogue_refreshed']
        assert upstream.seen == []                     # discovery is the pinned catalogue
        listed = [u for u in (await p.call('GET', '/upstreams')).json() if u['namespace'] == 'qg'][0]
        assert listed['credential_mode'] == 'principal' and not listed['has_credential']
        for tool in ('whoami', 'echo'):
            granted = await p.call('POST', '/grants', json={'client': 'alice', 'capability': f'mcp:qg/{tool}',
                                                            'authority': await authority(p, f'mcp:qg/{tool}')})
            assert granted.status_code == 200, granted.text
        # Granted, but no credential yet: not listed, refused with nothing sent.
        assert not {n for n in await names(p, p.setup.alice) if n.startswith('qg__')}
        with pytest.raises(ToolError):
            async with client(p.mcp, p.setup.alice) as c:
                await c.call_tool('qg__whoami', {})
        assert upstream.seen == []
        PrincipalCredentials(p.runtime.store, p.runtime.registry.audit).set(
            'alice', p.runtime.registry.active_upstream('qg'), 'alice-agent-token')
        assert {'qg__whoami', 'qg__echo'} <= await names(p, p.setup.alice)
        async with client(p.mcp, p.setup.alice) as c:
            result = await c.call_tool('qg__whoami', {})
        assert result.content[0].text == 'Bearer alice-agent-token'


@pytest.mark.parametrize('extra, message', [
    ({'credential': {'env': 'QG_TOKEN'}}, 'no shared credential'),
    ({'credential_mode': 'each'}, 'credential_mode must be'),
    ({'credential_mode': 1}, 'credential_mode must be a string'),
    ({'catalogue': 'relative.json'}, 'absolute path'),
])
async def test_invalid_principal_mode_upstreams_are_refused_by_the_api(plane, tmp_path, extra, message):
    p = plane
    await _migrate(p)
    body = {**server(tmp_path / 'qg-tools.json'), **extra}
    refused = await p.call('POST', '/upstreams', json=body)
    # Refused, without echoing values (the API's rule); the type check names the field.
    assert refused.status_code == 400, refused.text
    if message.endswith('must be a string'):
        assert message in refused.json()['error']
    assert 'qg' not in [u['namespace'] for u in (await p.call('GET', '/upstreams')).json()]


async def test_catalogue_without_principal_mode_is_refused_by_the_api(plane, tmp_path):
    p = plane
    await _migrate(p)
    body = server(tmp_path / 'qg-tools.json')
    del body['credential_mode']
    refused = await p.call('POST', '/upstreams', json=body)
    assert refused.status_code == 400
    assert 'qg' not in [u['namespace'] for u in (await p.call('GET', '/upstreams')).json()]
