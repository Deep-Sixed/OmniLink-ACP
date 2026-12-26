"""Client display names: a label an administrator can change, beside an id that never
changes, and the apps that actually signed in as each client."""
import asyncio
import json

import httpx
import pytest

from omnilink.core.registry import Registry, RegistryError
from omnilink.core.store import Store
from omnilink.identifiers import valid_display_name
from omnilink.management import Management

from test_consent_principal import options, sign_in, start
from test_dashboard import browser_test, registry_console  # noqa: F401
from test_oauth import flow, tools, without_random_values, world  # noqa: F401
from test_registry_mode import _migrate, plane  # noqa: F401


def test_a_display_name_is_short_visible_text():
    for good in ('a', 'Claude (web)', 'Gemini 4 Neon – High', 'Ünïcode 名前', 'x' * 64):
        assert valid_display_name(good), good
    for bad in ('', ' a', 'a ', 'x' * 65, 'a\nb', 'a\x00', 'a\u202eb', 'a\u200bb', None, 1, ['a']):
        assert not valid_display_name(bad), repr(bad)


def test_renaming_keeps_the_identity_and_changes_no_policy(tmp_path):
    store = Store(tmp_path / 'a.db')
    registry = Registry(store)
    registry.add_principal('gemini-cli', 'a' * 64)
    revision = store.query_one('SELECT revision FROM policy_state')[0]
    registry.set_display_name('gemini-cli', 'Antigravity CLI')
    row = registry.get_principal('gemini-cli')
    assert (row['id'], row['display_name'], row['token_sha256']) == ('gemini-cli', 'Antigravity CLI', 'a' * 64)
    assert store.query_one('SELECT revision FROM policy_state')[0] == revision
    event = store.query_one("SELECT principal_id, detail FROM audit_events WHERE kind = 'principal.updated'")
    assert event['principal_id'] == 'gemini-cli' and json.loads(event['detail']) == {'fields': 'display_name'}
    registry.set_display_name('gemini-cli', None)
    assert registry.get_principal('gemini-cli')['display_name'] is None
    with pytest.raises(RegistryError, match='display_name'):
        registry.set_display_name('gemini-cli', 'a\nb')
    with pytest.raises(RegistryError, match='unknown'):
        registry.set_display_name('nobody', 'x')
    store.close()


async def test_the_management_api_names_a_client(plane):  # noqa: F811
    path = '/clients/alice/display-name'
    assert (await plane.call('PUT', path, json={'display_name': 'x'})).status_code == 409      # the file owns clients
    await _migrate(plane)
    assert (await plane.call('PUT', path, role='viewer', json={'display_name': 'x'})).status_code == 403
    for bad in ({'display_name': ''}, {'display_name': 'a\nb'}, {'display_name': 7}, {}, {'display_name': 'a', 'id': 'b'}):
        assert (await plane.call('PUT', path, json=bad)).status_code == 400, bad
    assert (await plane.call('PUT', '/clients/nobody/display-name', json={'display_name': 'x'})).status_code == 404
    before = (await plane.call('GET', '/grants')).json()
    named = await plane.call('PUT', path, json={'display_name': 'Alice’s laptop'})
    assert named.status_code == 200 and named.json() == {'id': 'alice', 'display_name': 'Alice’s laptop'}
    clients = {c['id']: c for c in (await plane.call('GET', '/clients')).json()}
    assert clients['alice']['display_name'] == 'Alice’s laptop' and clients['bob']['display_name'] is None
    assert clients['alice']['apps'] == []
    assert (await plane.call('GET', '/grants')).json() == before
    assert (await plane.call('PUT', path, json={'display_name': None})).json()['display_name'] is None


async def test_clients_list_the_apps_signed_in_as_them(world):  # noqa: F811
    await flow(world, principal='alice')
    await flow(world, principal='alice')                                  # the same app twice is listed once
    app = Management(world.runtime).app()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as http:
        async def listed():
            rows = (await http.get('/api/v1/clients', headers={'Authorization': f'Bearer {world.root_token}'})).json()
            return {c['id']: c['apps'] for c in rows}
        assert await listed() == {'alice': ['Test client'], 'bob': []}
        with world.runtime.store.transaction() as conn:
            conn.execute("UPDATE oauth_grants SET state = 'revoked'")
        assert await listed() == {'alice': [], 'bob': []}                 # only active sign-ins count


async def test_a_renamed_client_keeps_its_sign_in(world):  # noqa: F811
    _, issued = await flow(world, principal='alice')
    before = await tools(world, issued['access_token'])
    world.runtime.registry.set_display_name('alice', 'Somebody else')
    assert before and await tools(world, issued['access_token']) == before


async def test_the_sign_in_page_shows_names_only_after_signing_in(world):  # noqa: F811
    world.runtime.registry.set_display_name('bob', 'Bob <b>&</b> co')
    _, _, request_id, page = await start(world)
    assert 'Bob' not in without_random_values(page.text)
    page = await sign_in(world, request_id, page)
    assert 'bob' in options(page) and 'alice' in options(page)            # what is submitted is still the id
    assert '>Bob &lt;b&gt;&amp;&lt;/b&gt; co (bob)</option>' in page.text and '>alice</option>' in page.text


@browser_test
async def test_the_clients_page_renames_a_client(registry_console):  # noqa: F811
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('clients')
    row = c.page.locator('tr[data-client="bob"]')
    first = row.locator('td').first

    async def rename(text):
        c.answer = lambda d: d.dismiss() if text is None else d.accept(text)
        await row.locator('button[data-action="rename"]').click()

    for text in ('Antigravity CLI', '<img src=x onerror=alert(1)>'):       # a label is text, never markup
        await rename(text)
        await first.get_by_text(text, exact=True).wait_for()
        assert await first.locator('.muted').inner_text() == 'bob'
    assert await row.locator('img').count() == 0
    await rename(None)                                                    # cancelled: nothing is sent
    await rename('')
    await first.locator('.muted').wait_for(state='detached')
    assert await first.inner_text() == 'bob'
    assert len([u for u, _ in c.requests if u.endswith('/clients/bob/display-name')]) == 3
