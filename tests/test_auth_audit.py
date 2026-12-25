"""Refused client tokens on the data listener are audited
(``principal.auth_failed``), rate-limited, and never with the token."""
import hashlib
import json

import httpx
import pytest

from omnilink.auth import hash_token, new_token
from omnilink.front import AuthFailureAudit
from omnilink.management import Known, Management

from test_data_listener import INIT, MCP, listening
from test_front import Setup


@pytest.fixture
async def world(tmp_path):
    setup = Setup(tmp_path)
    cfg = setup.config()
    setup.carol, setup.dave = new_token(), new_token()
    cfg['clients'] += [{'id': 'carol', 'token_sha256': hash_token(setup.carol), 'allow': [], 'revoked': True},
                       {'id': 'dave', 'token_sha256': hash_token(setup.dave), 'allow': [],
                        'expires': '2020-01-01T00:00:00+00:00'}]
    setup.write(cfg)
    async with setup.runtime() as runtime:
        async with listening(runtime) as port:
            yield setup, runtime, port


async def attempt(port, token, path='/mcp'):
    async with httpx.AsyncClient(trust_env=False) as http:
        return (await http.post(f'http://127.0.0.1:{port}{path}', json=INIT,
                                headers={**MCP, 'Authorization': f'Bearer {token}'})).status_code


def failures(runtime):
    return [(r['principal_id'], r['outcome'], json.loads(r['detail']))
            for r in runtime.registry.audit.events('principal.auth_failed')]


async def test_each_kind_of_refusal_is_audited_with_its_reason(world):
    setup, runtime, port = world
    assert await attempt(port, setup.alice) == 200
    assert failures(runtime) == []                                       # a valid token is not a failure
    for token in ('short', 'x' * 48, setup.carol, setup.dave):
        assert await attempt(port, token) == 401
    assert failures(runtime) == [
        (None, 'deny', {'auth_failure': 'malformed', 'count': 1}),
        (None, 'deny', {'auth_failure': 'unknown', 'count': 1}),
        ('carol', 'deny', {'auth_failure': 'disabled', 'count': 1}),
        ('dave', 'deny', {'auth_failure': 'expired', 'count': 1}),
    ]


async def test_the_rest_and_a2a_routes_are_audited_too(world):
    setup, runtime, port = world
    async with httpx.AsyncClient(trust_env=False) as http:
        for path in ('/rest/mock/x', '/a2a/mock'):
            await http.post(f'http://127.0.0.1:{port}{path}', json={}, headers={'Authorization': f'Bearer {setup.carol}'})
    assert [f[0] for f in failures(runtime)] == ['carol']               # one window for both


async def test_a_flood_of_refusals_writes_one_event_per_window(world):
    setup, runtime, port = world
    for _ in range(50):
        await attempt(port, 'y' * 48)
    assert len(failures(runtime)) == 1


async def test_neither_the_token_nor_its_hash_is_recorded(world):
    setup, runtime, port = world
    for token in ('z' * 48, setup.carol, setup.dave):
        await attempt(port, token)
    rows = json.dumps([dict(r) for r in runtime.registry.audit.events()], default=str)
    for token in ('z' * 48, setup.carol, setup.dave):
        assert token not in rows and hashlib.sha256(token.encode()).hexdigest() not in rows


async def test_the_management_export_carries_the_reason(world):
    setup, runtime, port = world
    await attempt(port, setup.carol)
    row, = runtime.registry.audit.events('principal.auth_failed')
    exported = Management(runtime)._export(row, Known(runtime.store))
    assert exported['principal_id'] == 'carol' and exported['outcome'] == 'deny'
    assert exported['detail'] == {'auth_failure': 'disabled', 'count': 1}


async def test_held_refusals_are_counted_in_the_next_window():
    written = []

    class Audit:
        def record(self, kind, **fields):
            written.append((kind, fields))

    class Runtime:
        class registry:
            audit = Audit()
    now = [0.0]
    audit = AuthFailureAudit(Runtime(), interval=60, clock=lambda: now[0])
    for _ in range(10):
        await audit.refused('unknown', None)
    await audit.refused('expired', 'dave')                               # another pair has its own window
    now[0] = 61
    await audit.refused('unknown', None)
    assert [f['count'] for k, f in written if f['auth_failure'] == 'unknown'] == [1, 10]
    assert [f.get('principal_id') for k, f in written] == [None, 'dave', None]
