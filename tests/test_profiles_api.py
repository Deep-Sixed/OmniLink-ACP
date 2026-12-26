"""Mission profiles and permission mirroring through the management API (registry mode).

The API is a client of ``core.profiles``: the same planner, the same review tokens. These
tests cover what the API adds: roles and permissions, registry-mode ownership, strict
bodies, fixed error text, the audit export, and that a data-plane client sees exactly
what the plan said."""
import pytest
from fastmcp.exceptions import ToolError

from conftest import client
from test_registry_mode import _authority, _migrate, plane  # noqa: F401  (the fixture)


async def _create(p, name='echoer', caps=('mcp:mock/echo',), **extra):
    allow = [{'capability': c, 'authority': await _authority(p, c)} for c in caps]
    return await p.call('POST', '/profiles', json={'name': name, 'allow': allow, **extra})


async def _apply(p, *changes, role='admin'):
    preview = await p.call('POST', '/permissions/preview', role='viewer', json={'changes': list(changes)})
    assert preview.status_code == 200, preview.text
    applied = await p.call('POST', '/permissions/apply', role=role,
                           json={'changes': list(changes), 'review': preview.json()['review']})
    return preview.json(), applied


async def _bob(p):
    created = await p.call('POST', '/clients', json={'id': 'bob-2'})
    return created.json()['token']


async def _echo(p, token, value='x'):
    async with client(p.mcp, token) as c:
        return (await c.call_tool('mock__echo', {'value': value})).content[0].text


async def test_profile_changes_and_previews_need_registry_mode(plane):
    p = plane
    assert (await p.call('POST', '/profiles', json={'name': 'x'})).status_code == 409
    preview = await p.call('POST', '/permissions/preview', json={'changes': []})
    assert preview.status_code == 409 and 'registry mode' in preview.json()['error']
    assert (await p.call('GET', '/profiles')).json() == []


async def test_a_profile_lifecycle_with_reviewed_assignment(plane):
    p = plane
    await _migrate(p)
    token = await _bob(p)
    viewer = await p.call('POST', '/profiles', role='viewer', json={'name': 'echoer'})
    assert viewer.status_code == 403
    created = await _create(p)
    assert created.status_code == 200, created.text
    assert created.json()['version'] == 1
    listed = (await p.call('GET', '/profiles', role='viewer')).json()
    assert [(x['name'], x['state'], x['current_version'], x['assignments']) for x in listed] == [('echoer', 'active', 1, 0)]
    with pytest.raises(ToolError):
        await _echo(p, token)
    change = {'op': 'assign', 'profile': 'echoer', 'client': 'bob-2'}
    unreviewed = await p.call('POST', '/permissions/apply', json={'changes': [change]})
    assert unreviewed.status_code == 409 and 'review' in unreviewed.json()['error']
    plan, applied = await _apply(p, change)
    assert plan['expands'] and plan['preview'] and applied.status_code == 200, applied.text
    assert {a['target'] for a in plan['principals']['bob-2']['additions']} == {'mcp:mock/echo', 'mock'}
    assert await _echo(p, token) == 'x'
    # A new version restricts at once; the review it would need to add is the upgrade's.
    shown = (await p.call('GET', '/profiles/echoer')).json()
    assert shown['assignments'][0]['client'] == 'bob-2' and shown['definition']['allow'][0]['current']
    edited = await p.call('PUT', '/profiles/echoer', json={'allow': [], 'expected_version': 1})
    assert edited.status_code == 200, edited.text
    assert [r['target'] for r in edited.json()['principals']['bob-2']['restrictions']] == ['mcp:mock/echo', 'mock']
    with pytest.raises(ToolError):
        await _echo(p, token)
    stale_edit = await p.call('PUT', '/profiles/echoer', json={'allow': [], 'expected_version': 1})
    assert stale_edit.status_code == 409
    versions = (await p.call('GET', '/profiles/echoer/versions/1')).json()
    assert versions['version'] == 1 and versions['definition']['allow'][0]['target'] == 'mcp:mock/echo'
    assert (await p.call('GET', '/profiles/echoer/versions/9')).status_code == 404
    duplicated = await p.call('POST', '/profiles/echoer/duplicate', json={'name': 'echoer-v1', 'version': 1})
    assert duplicated.status_code == 200 and duplicated.json()['duplicated_from'] == {'profile': 'echoer', 'version': 1}
    assert (await p.call('POST', '/profiles/echoer/retire', role='viewer')).status_code == 403
    retired = await p.call('POST', '/profiles/echoer/retire')
    assert retired.status_code == 200 and retired.json()['state'] == 'retired'
    assert (await p.call('POST', '/profiles/echoer/retire')).status_code == 409
    assert (await p.call('GET', '/profiles/nobody')).status_code == 404


async def test_bodies_are_strict_and_errors_never_echo_a_request_value(plane):
    p = plane
    await _migrate(p)
    secret = 'sk_LIVE_0123456789abcdef'
    for body in ({'name': 'x', 'allow': [{'capability': secret, 'authority': {}}]},
                 {'name': 'x', 'grants': secret},
                 {'name': secret}):
        response = await p.call('POST', '/profiles', json=body)
        assert response.status_code == 400 and secret not in response.text, response.text
    response = await p.call('POST', '/permissions/preview', json={'changes': [{'op': 'assign', 'profile': secret,
                                                                              'client': 'alice'}]})
    assert response.status_code == 404 and secret not in response.text
    response = await p.call('POST', '/permissions/preview', json={'changes': [], 'extra': 1})
    assert response.status_code == 400
    response = await p.call('POST', '/mirror/preview', json={'source': 'alice', 'target': secret})
    assert response.status_code == 400 and secret not in response.text
    stale = {'capability': 'mcp:mock/echo', 'authority': {**await _authority(p), 'activation': 999999}}
    response = await p.call('POST', '/profiles', json={'name': 'x', 'allow': [stale]})
    assert response.status_code == 409 and 'not current' in response.json()['error']


async def test_an_expansion_on_a_stale_catalogue_is_refused(plane, monkeypatch):
    p = plane
    await _migrate(p)
    await _bob(p)
    assert (await _create(p)).status_code == 200
    change = {'op': 'assign', 'profile': 'echoer', 'client': 'bob-2'}
    review = (await p.call('POST', '/permissions/preview', json={'changes': [change]})).json()['review']
    monkeypatch.setattr(p.runtime.state, 'stale', {'mock': 'TimeoutError'})
    refused = await p.call('POST', '/permissions/apply', json={'changes': [change], 'review': review})
    assert refused.status_code == 409 and 'discovery' in refused.json()['error']
    monkeypatch.setattr(p.runtime.state, 'stale', {})
    assert (await p.call('POST', '/permissions/apply', json={'changes': [change], 'review': review})).status_code == 200


async def test_mirroring_and_the_client_views_through_the_api(plane):
    p = plane
    await _migrate(p)
    token = await _bob(p)
    body = {'source': 'alice', 'target': 'bob-2', 'namespaces': ['mock']}
    preview = await p.call('POST', '/mirror/preview', role='viewer', json=body)
    assert preview.status_code == 200, preview.text
    plan = preview.json()
    assert {m['target'] for m in plan['mirrored']} == {'mock', 'mcp:mock/echo', 'mcp:mock/environment',
                                                       'mcp:mock/fail'}
    assert (await p.call('POST', '/mirror', role='viewer', json={**body, 'review': plan['review']})).status_code == 403
    assert (await p.call('POST', '/mirror', json=body)).status_code == 409
    applied = await p.call('POST', '/mirror', json={**body, 'review': plan['review']})
    assert applied.status_code == 200, applied.text
    assert await _echo(p, token) == 'x'
    assert await _echo(p, p.setup.alice) == 'x'                              # the source is unchanged
    permissions = (await p.call('GET', '/clients/bob-2/permissions', role='viewer')).json()
    assert {a['target']: a['sources'] for a in permissions['allows']}['mcp:mock/echo'] == ['direct']
    assert (await p.call('GET', '/clients/nobody/permissions')).status_code == 404
    # A restriction needs no review, and reaches the data plane at once.
    restrict = {'op': 'restrict', 'client': 'bob-2', 'restrictions': {'deny': ['mcp:mock/echo']}}
    assert (await p.call('POST', '/permissions/apply', json={'changes': [restrict]})).status_code == 200
    with pytest.raises(ToolError):
        await _echo(p, token)
    assert await _echo(p, p.setup.alice) == 'x'                              # isolated: alice keeps echo
    template = await p.call('GET', '/clients/bob-2/delegation-template?namespace=cb')
    assert template.json() == {'client': 'bob-2', 'namespace': 'cb', 'profiles': [], 'scopes': [], 'devices': [],
                               'device_limit': None}
    assert (await p.call('GET', '/clients/bob-2/delegation-template')).status_code == 400


async def test_profile_changes_are_attributed_in_the_audit_export(plane):
    p = plane
    await _migrate(p)
    await _bob(p)
    await _create(p)
    await _apply(p, {'op': 'assign', 'profile': 'echoer', 'client': 'bob-2'})
    await p.call('POST', '/mirror', json={'source': 'bob-2', 'target': 'alice', 'profiles': True, 'grants': False,
                                          'review': (await p.call('POST', '/mirror/preview', json={
                                              'source': 'bob-2', 'target': 'alice', 'profiles': True,
                                              'grants': False})).json()['review']})
    events = (await p.call('GET', '/audit?limit=500&order=desc')).json()['events']
    actions = {e['detail'].get('action') for e in events if e['kind'] == 'admin.change'}
    assert {'profile.create', 'permissions.apply', 'mirror.apply'} <= actions
    assigned = [e for e in events if e['kind'] == 'profile.assigned']
    assert {e['principal_id'] for e in assigned} == {'bob-2', 'alice'}
    detail = [e for e in assigned if e['principal_id'] == 'bob-2'][0]['detail']
    assert detail['profile'] == 'echoer' and detail['version'] == 1 and detail['admin_id'] == 'root'
    assert len(detail['assignment']) == 32
    applied = [e for e in events if e['kind'] == 'permissions.applied'][0]['detail']
    assert applied['expands'] is True and len(applied['review']) == 32
    mirrored = [e for e in events if e['kind'] == 'mirror.applied'][0]
    assert mirrored['principal_id'] == 'alice' and mirrored['detail']['mirrored_from'] == 'bob-2'
