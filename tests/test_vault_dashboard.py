"""OmniLink Vault, phase 5b.1, in a real browser: the dashboard's Vault page (12) and
its status strip item, against both backends."""
import asyncio
import contextlib
import json

from omnilink import vault

from test_dashboard import _browse, browser_test
from test_front import Setup
from test_vault_management import PASSWORD, backend  # noqa: F401  (the module-scoped backend fixture)


@contextlib.asynccontextmanager
async def console(tmp_path, config, *, registry=False):
    vault.configure(config)
    setup = Setup(tmp_path)
    setup.write(setup.config())
    try:
        async with setup.runtime() as runtime:
            setup.tokens = {'admin': runtime.admins.create('root', 'admin'),
                            'viewer': runtime.admins.create('watcher', 'viewer')}
            if registry:
                await runtime.migrate(by='root')
            async with _browse(setup, runtime) as c:
                yield c
    finally:
        vault.configure(None)


async def until(predicate, timeout=10.0):
    for _ in range(int(timeout / 0.1)):
        if predicate():
            return True
        await asyncio.sleep(0.1)
    return predicate()


async def labels(c, *ids):
    """The visible label of each control, by its id."""
    return [await c.page.text_content(f'label.field:has(#{i}) .field-label') for i in ids]


async def sign_in_to_backend(c, user):
    await c.go('vault')
    await c.page.click('#vault-sign-in')
    assert await labels(c, 'vault-password', 'vault-code') == ['Password', 'Authenticator code (TOTP)']
    await c.page.fill('#vault-password', PASSWORD)
    await c.page.fill('#vault-code', await user.codes.next())
    await c.page.click('#vault-sign-in-submit')
    await c.page.wait_for_selector('#vault-sign-out')


@browser_test
async def test_the_vault_page_signs_in_and_out_of_the_backend(backend, tmp_path):  # noqa: F811
    user = backend.user('browser-owner')
    async with console(tmp_path, backend.config(user)) as c:
        await c.sign_in(c.setup.tokens['admin'])
        assert await c.page.text_content('#health-vault .value') == 'Unsealed'
        await c.go('vault')
        product = {'openbao': 'OpenBao', 'vault': 'HashiCorp Vault'}[backend.server.backend]
        assert await c.page.text_content('#vault-backend') == product
        assert await c.page.locator('tr[data-vault-state="unsealed"]').count() == 1
        await sign_in_to_backend(c, user)
        assert backend.live_tokens(user) == 1
        assert 'Yes' in await c.page.inner_text('#vault-session')
        # The password is nowhere in the page or its storage, and its field is gone with
        # the dialog. (The backend token never reaches the browser: test_vault_management.)
        page_text = await c.page.content()
        stored = await c.page.evaluate('() => JSON.stringify([localStorage, sessionStorage, document.cookie])')
        assert PASSWORD not in page_text + stored
        assert await c.page.locator('#vault-password').count() == 0
        # The session id goes only to the vault endpoints of this API.
        sent = [(u, h) for u, h in c.requests if 'x-omnilink-vault-session' in {k.lower() for k in h}]
        assert sent and all('/api/v1/vault/' in u for u, _ in sent)
        await c.page.click('#vault-sign-out')
        await c.page.wait_for_selector('#vault-sign-in')
        assert backend.live_tokens(user) == 0


@browser_test
async def test_leaving_the_page_or_the_dashboard_revokes_the_management_session(backend, tmp_path):  # noqa: F811
    user = backend.user('browser-leaver')
    async with console(tmp_path, backend.config(user)) as c:
        await c.sign_in(c.setup.tokens['admin'])
        await sign_in_to_backend(c, user)
        await c.page.click('#signout')                          # the dashboard's own sign-out
        assert await until(lambda: backend.live_tokens(user) == 0)
        await c.sign_in(c.setup.tokens['admin'])
        await sign_in_to_backend(c, user)
        assert backend.live_tokens(user) == 1
        await c.page.goto('about:blank')                       # leaving the page
        assert await until(lambda: backend.live_tokens(user) == 0)


@browser_test
async def test_a_viewer_sees_the_vault_status_but_no_sign_in(backend, tmp_path):  # noqa: F811
    async with console(tmp_path, backend.config(backend.owner)) as c:
        await c.sign_in(c.setup.tokens['viewer'])
        assert await c.page.text_content('#health-vault .value') == 'Unsealed'
        await c.go('vault')
        assert await c.page.locator('#vault-sign-in').count() == 0
        assert 'admin role' in await c.page.text_content('#vault-session-none')


@browser_test
async def test_without_a_vault_the_page_says_so(tmp_path):
    async with console(tmp_path, None) as c:
        await c.sign_in(c.setup.tokens['admin'])
        assert await c.page.text_content('#health-vault .value') == 'Not configured'
        await c.go('vault')
        assert await c.page.locator('#vault-not-configured').count() == 1
        assert not [m for m in c.messages if 'pageerror' in m]


# -- the Secrets page (5b.2) -----------------------------------------------------------------------------------

@browser_test
async def test_the_secrets_page_creates_updates_reveals_and_deletes(backend, tmp_path):  # noqa: F811
    user = backend.user('browser-secrets')
    value, second = 'browser-secret-value-1', 'browser-secret-value-2'
    async with console(tmp_path, backend.config(user, projects=['qg']), registry=True) as c:
        await c.sign_in(c.setup.tokens['admin'])
        await sign_in_to_backend(c, user)
        await c.go('secrets')
        assert await labels(c, 'secret-area', 'secret-path', 'secret-value') == [
            'Secret mount', 'Secret path', 'Secret value']
        assert await c.page.get_attribute('#secret-value', 'type') == 'password'
        await c.page.select_option('#secret-area', '0')                 # secret/qg
        await c.page.fill('#secret-path', 'browser/key')
        await c.page.fill('#secret-value', value)
        await c.page.click('#secret-create button[type=submit]')
        row = '[data-secret="secret/qg/browser/key"]'
        await c.page.wait_for_selector(row)
        assert 'v1' in await c.page.inner_text(row) and 'root' in await c.page.inner_text(row)
        assert backend.server.api('GET', 'secret/data/qg/browser/key')['data']['data'] == {'token': value}
        await c.page.click(f'{row} button[data-action="new-version"]')
        assert await labels(c, 'secret-new-value') == ['New secret value']
        await c.page.fill('#secret-new-value', second)
        await c.page.click('#new-version-submit')
        await c.page.wait_for_selector(f'{row} >> text=v2')
        # Reveal: shown in the page only, then hidden; never in storage or the console.
        await c.page.click(f'{row} button[data-action="reveal"]')
        assert await c.page.text_content('#reveal-value') == second
        stored = await c.page.evaluate('() => JSON.stringify([localStorage, sessionStorage, document.cookie, location.href])')
        assert second not in stored and not [m for m in c.messages if second in m]
        await c.page.click('#reveal-hide')
        assert await c.page.locator('#reveal-card').count() == 0 and second not in await c.page.content()
        await c.page.click(f'{row} button[data-action="reveal"]')        # navigation clears it too
        await c.page.wait_for_selector('#reveal-card')
        await c.go('vault')
        assert second not in await c.page.content()
        await c.go('secrets')
        await c.page.click(f'{row} button[data-action="delete"]')        # the confirm is accepted
        await c.page.wait_for_selector(f'{row} >> text=deleted')
        await c.go('audit')
        await c.page.click('#audit-vault')
        await c.page.wait_for_selector('#audit-vault[aria-pressed="true"]')
        kinds = await c.page.eval_on_selector_all('main table tbody tr td.strong', 'ts => ts.map(t => t.textContent)')
        assert kinds and all(k.startswith('vault.') for k in kinds)
        assert {'vault.secret_written', 'vault.secret_revealed', 'vault.secret_deleted'} <= set(kinds)
        assert value not in await c.page.content() and second not in await c.page.content()


# -- Bindings, Health and Backend (5b.3) ---------------------------------------------------------------------

@browser_test
async def test_the_bindings_health_and_backend_pages(backend, tmp_path):  # noqa: F811
    import json
    import time
    s = backend.server
    s.write('upstreams/billing/shared', {'token': 'billing-value'})
    s.write('upstreams/qg/principals/alice', {'token': 'alice-value'})
    status = tmp_path / 'monitor-status.json'
    status.write_text(json.dumps({'checked_at': int(time.time()), 'mode': 'full', 'ok': False,
                                  'problems': ['last snapshot 30 hours old'],
                                  'checks': {'volumes': {'/srv/openbao/data': 41}, 'audit_writable': True}}))
    async with console(tmp_path, backend.config(backend.owner, health_file=str(status))) as c:
        reg = c.runtime.registry
        reg.register_upstream('qg', 'mcp', {'transport': 'http', 'url': 'https://qg.example/mcp',
                                            'credential_mode': 'principal', 'catalogue': '/etc/omnilink/qg.json'},
                              flags={'requires_delegation': True})
        reg.register_upstream('billing', 'mcp', {'transport': 'http', 'url': 'https://billing.example/mcp'},
                              json.dumps({'vault': 'omnilink/upstreams/billing/shared#token'}))
        await c.sign_in(c.setup.tokens['admin'])
        await c.go('bindings')
        assert 'Resolves' in await c.page.inner_text('[data-binding="shared billing"]')
        assert await labels(c, 'bind-principal', 'bind-namespace') == ['Principal', 'Upstream']
        await c.page.fill('#bind-principal', 'alice')
        await c.page.fill('#bind-namespace', 'qg')
        await c.page.click('#bind-form button[type=submit]')
        assert await labels(c, 'reference-input') == ['Vault reference']
        assert await c.page.input_value('#reference-input') == 'omnilink/upstreams/qg/principals/alice#token'
        await c.page.click('#reference-submit')
        row = '[data-binding="principal alice qg"]'
        await c.page.wait_for_selector(row)
        assert 'Resolves' in await c.page.inner_text(row)
        assert 'billing-value' not in await c.page.content() and 'alice-value' not in await c.page.content()
        await c.go('vault-health')
        assert 'Problem' in await c.page.inner_text('[data-health="result"]')
        assert await c.page.text_content('#health-problems li') == 'last snapshot 30 hours old'
        await c.go('vault-backend')
        fingerprint = await c.page.text_content('[data-backend="Pinned CA (SHA-256)"]')
        assert len(fingerprint) == 64
        assert not [m for m in c.messages if 'pageerror' in m]


# -- Access (page 14) and held operations in Approvals (5c.4) -------------------------------------------------

def _identity(runtime, principal='alice', backend_name=None):
    from omnilink.secrets_api import Access
    Access(runtime.store, runtime.registry).set_identity(
        principal, 'approle-agents', 'role-id-' + principal, 'secret-id-' + principal, set_by='test',
        backend_name=backend_name)


@browser_test
async def test_the_access_page_changes_grants_names_limits_and_the_kill_switch(backend, tmp_path):  # noqa: F811
    async with console(tmp_path, backend.config(backend.owner), registry=True) as c:
        _identity(c.runtime)
        await c.sign_in(c.setup.tokens['admin'])
        assert await c.page.text_content('#health-kill-switch .value') == 'Released'
        await c.go('vault-access')
        row = '[data-principal="alice"]'
        assert 'Active' in await c.page.inner_text(row)
        assert await labels(c, 'limits-principal', 'limits-reads', 'limits-writes', 'grant-principal', 'grant-prefix',
                            'grant-approval', 'name-name', 'name-target') == [
            'Principal', 'Reads per hour', 'Writes per hour', 'Principal', 'Prefix', 'Approval', 'Name', 'Target']
        assert await c.page.text_content('#grant-ops-label') == 'Operations'
        assert 'role-id-alice' not in await c.page.content() and 'secret-id-alice' not in await c.page.content()

        await c.page.fill('#grant-principal', 'alice')
        await c.page.fill('#grant-prefix', 'secret/qg/')
        await c.page.check('input[name="grant-op"][value="write"]')
        await c.page.select_option('#grant-approval', 'writes')
        await c.page.click('#grant-submit')
        grant = '[data-grant="alice secret/qg/"]'
        await c.page.wait_for_selector(grant)
        assert 'list, read, write' in await c.page.inner_text(grant)
        assert 'Writes and deletes held' in await c.page.inner_text(grant)

        await c.page.fill('#name-name', 'QG_API')
        await c.page.fill('#name-target', 'secret/qg/api#token')
        await c.page.click('#name-submit')
        await c.page.wait_for_selector('[data-name="QG_API"]')

        assert await c.page.input_value('#limits-reads') == '120'
        await c.page.fill('#limits-reads', '7')
        await c.page.fill('#limits-writes', '2')
        await c.page.click('#limits-submit')
        await c.page.wait_for_selector(f'{row} >> text="0 / 7"')

        await c.page.click(f'{row} [data-action="suspend"]')
        await c.page.wait_for_selector(f'{row} [data-action="resume"]')
        assert 'Suspended' in await c.page.inner_text(row)
        await c.page.click(f'{row} [data-action="resume"]')
        await c.page.wait_for_selector(f'{row} [data-action="suspend"]')

        await c.page.click('#kill-switch-engage')
        await c.page.wait_for_selector('#kill-switch-release')
        assert await c.page.text_content('#health-kill-switch .value') == 'Engaged'
        assert 'Kill switch' in await c.page.inner_text(row)
        await c.page.click('#kill-switch-release')
        await c.page.wait_for_selector('#kill-switch-engage')
        assert await c.page.text_content('#health-kill-switch .value') == 'Released'

        await c.page.click(f'{grant} [data-action="revoke"]')
        await c.page.wait_for_selector(grant, state='detached')
        await c.page.click('[data-name="QG_API"] [data-action="remove"]')
        await c.page.wait_for_selector('[data-name="QG_API"]', state='detached')
        changed = [json.loads(e['detail']) for e in c.runtime.registry.audit.events('vault.access_changed')]
        assert len(changed) >= 9 and {e['admin_id'] for e in changed[1:]} == {'root'}
        assert not [m for m in c.messages if 'pageerror' in m]


@browser_test
async def test_a_viewer_sees_the_kill_switch_but_not_the_access_page(backend, tmp_path):  # noqa: F811
    async with console(tmp_path, backend.config(backend.owner), registry=True) as c:
        await c.sign_in(c.setup.tokens['viewer'])
        assert await c.page.text_content('#health-kill-switch .value') == 'Released'
        assert await c.page.locator('#nav button[data-view="vault-access"]').count() == 0


@browser_test
async def test_held_vault_operations_are_approved_or_denied_on_the_approvals_page(backend, tmp_path):  # noqa: F811
    from omnilink.secrets_api import shared
    async with console(tmp_path, backend.config(backend.owner), registry=True) as c:
        _identity(c.runtime)
        approvals = shared(c.runtime).approvals
        mac = approvals.mac('the value')        # bound under this database's key
        write = approvals.hold('alice', 'write', 'secret/qg/api#token', cas=3, mac=mac, interface='jarvis-secret',
                               route='private')
        delete = approvals.hold('alice', 'delete', 'secret/qg/old#token', interface='mcp', route='public')
        # A viewer sees them, and cannot decide.
        await c.sign_in(c.setup.tokens['viewer'])
        await c.go('approvals')
        assert await c.page.locator(f'[data-held="{write}"] [data-action="approve"]').is_disabled()
        await c.page.click('#signout')
        await c.sign_in(c.setup.tokens['admin'])
        assert await c.page.text_content('#nav button[data-view="approvals"] .count') == '2'
        await c.go('approvals')
        held = f'[data-held="{write}"]'
        text = await c.page.inner_text(held)
        assert 'secret/qg/api#token' in text and 'version 3' in text and 'jarvis-secret · private' in text
        assert mac not in await c.page.content()
        await c.page.click(f'{held} [data-action="approve"]')
        await c.page.wait_for_selector(held, state='detached')
        assert approvals.approved('alice', 'write', 'secret/qg/api#token', route='private', cas=3, mac=mac) == write
        await c.page.click(f'[data-held="{delete}"] [data-action="deny"]')
        await c.page.wait_for_selector(f'[data-held="{delete}"]', state='detached')
        assert approvals.approved('alice', 'delete', 'secret/qg/old#token', route='public', cas=None, mac=None) is None
        assert 'No vault operation is held.' in await c.page.inner_text('#vault-held')
        assert not [m for m in c.messages if 'pageerror' in m]


@browser_test
async def test_membership_is_read_and_synced_from_the_access_page(backend, tmp_path):  # noqa: F811
    from test_vault_access import va
    from test_vault_backends import SERVER_NAME
    from omnilink.secrets_api import Access
    s = backend.server
    client = va.Client(f'https://{SERVER_NAME}:{s.tls_port}', str(s.ca.file), '127.0.0.1', 'root')
    va.add_project(client, 'qg')
    va.add_principal(client, 'agents', 'claude-code')
    s.api('PUT', 'sys/policies/acl/omnilink-manager', {'policy': va.manager_policy(['qg'])})
    entity = s.api('GET', 'identity/entity/name/principal-claude-code')['data']['id']
    async with console(tmp_path, backend.config(backend.owner), registry=True) as c:
        _identity(c.runtime, backend_name='claude-code')
        Access(c.runtime.store, c.runtime.registry).grant('alice', 'secret/qg/', ['read'], created_by='test')
        await c.sign_in(c.setup.tokens['admin'])
        await c.go('vault-access')
        row = '[data-principal="alice"]'
        assert await c.page.locator(f'{row} [data-action="membership"]').is_disabled()   # no backend session
        await sign_in_to_backend(c, backend.owner)
        await c.go('vault-access')
        await c.page.click(f'{row} [data-action="membership"]')
        await c.page.wait_for_selector('#membership-card')
        assert await c.page.get_attribute('#membership-drift', 'data-drift') == 'true'
        assert 'ro' in await c.page.inner_text('#membership-card [data-project="qg"]')
        await c.page.click('#membership-sync')
        await c.page.wait_for_selector('#membership-drift[data-drift="false"]')
        assert 'g-qg-ro' in await c.notice()
        members = s.api('GET', 'identity/group/name/g-qg-ro')['data'].get('member_entity_ids') or []
        assert entity in members
        assert not [m for m in c.messages if 'pageerror' in m]


@browser_test
async def test_the_health_page_and_strip_show_when_stored_logins_expire(backend, tmp_path):  # noqa: F811
    from omnilink.vault_expiry import DAY, shared
    async with console(tmp_path, backend.config(backend.owner)) as c:
        logins, clock = shared(c.runtime), [0.0]
        logins._wall = lambda: clock[0]
        await c.sign_in(c.setup.tokens['admin'])
        await c.go('vault-health')
        row = '#vault-logins [data-login="gateway"]'
        assert 'Unknown' in await c.page.inner_text(row) and 'Not checked yet' in await c.page.inner_text(row)
        assert await c.page.locator('#health-vault-logins').count() == 0        # nothing needs attention
        await logins.check()
        expires = logins._found[None].expires
        # The page and the strip mark a login alike, also exactly on a step.
        for left, text, warning, strip, mark in (
                (20.5, '20 days left', 'null', None, 'held'), (14, '14 days left', '14', '14 days left', 'needs'),
                (7, '7 days left', '7', '7 days left', 'needs'), (6.5, '6 days left', '7', '6 days left', 'needs'),
                (3.5, '3 days left', '7', '3 days left', 'needs'), (3, '3 days left', '3', '3 days left', 'stale'),
                (2.5, '2 days left', '3', '2 days left', 'stale'), (1, '1 day left', '1', '1 day left', 'stale'),
                (0.5, 'less than a day left', '1', 'less than a day left', 'stale'),
                (-1, 'Expired', '0', 'Expired', 'stale')):
            clock[0] = expires - left * DAY
            await c.page.reload()
            await c.sign_in(c.setup.tokens['admin'])
            await c.go('vault-health')
            shown = await c.page.inner_text(row)
            assert text in shown and logins.view()[0]['expires_at'][:10] in shown
            assert await c.page.get_attribute(row, 'data-warning') == warning
            assert await c.page.locator(f'{row} .g-{mark}').count() == 1
            if strip is None:
                assert await c.page.locator('#health-vault-logins').count() == 0
            else:
                assert await c.page.text_content('#health-vault-logins .value') == strip
                assert await c.page.locator(f'#health-vault-logins .g-{mark}').count() == 1
        assert not [m for m in c.messages if 'pageerror' in m]


@browser_test
async def test_the_health_page_and_strip_go_by_the_backends_time_or_say_unknown(backend, tmp_path, monkeypatch):  # noqa: F811
    """No clock is put in: the gateway's own path. The page, the strip and the warnings go by
    one time, the backend's, and say Unknown without it."""
    from email.utils import formatdate, parsedate_to_datetime

    from omnilink import vault_expiry
    from omnilink.vault_expiry import DAY, KIND, shared
    fault, real = [None], vault.VaultClient._request

    async def answers(self, method, path, **kwargs):
        response = await real(self, method, path, **kwargs)
        if path.endswith('/login') or path.endswith('/secret-id/lookup'):
            if fault[0] == 'missing':
                del response.headers['date']
            elif fault[0] is not None:                              # the backend's clock, so far ahead
                when = parsedate_to_datetime(response.headers['date']).timestamp()
                response.headers['date'] = formatdate(when + fault[0], usegmt=True)
        return response
    later, steady = [0.0], vault_expiry._steady
    monkeypatch.setattr(vault.VaultClient, '_request', answers)
    monkeypatch.setattr(vault_expiry, '_steady', lambda: steady() + later[0])
    async with console(tmp_path, backend.config(backend.owner)) as c:
        logins = shared(c.runtime)
        row = '#vault-logins [data-login="gateway"]'
        warned = lambda: c.runtime.store.query('SELECT id FROM audit_events WHERE kind = ?', (KIND,))

        async def shown(text, state, warning, strip, mark):
            await c.page.reload()
            await c.sign_in(c.setup.tokens['admin'])
            await c.go('vault-health')
            page, view = await c.page.inner_text(row), logins.view()[0]
            assert text in page and state in page, page
            assert view['expires_at'] is not None and view['expires_at'][:10] in page
            assert await c.page.get_attribute(row, 'data-warning') == warning
            assert await c.page.locator(f'{row} .g-{mark}').count() == 1
            if strip is None:
                assert await c.page.locator('#health-vault-logins').count() == 0
            else:
                assert await c.page.text_content('#health-vault-logins .value') == strip
                assert await c.page.locator(f'#health-vault-logins .g-{mark}').count() == 1
        unread = 'time could not be read'
        fault[0] = 'missing'                                        # no time, from the first check on
        assert await logins.check() is False
        await shown('Unknown', unread, 'null', None, 'off')
        assert 'days left' not in await c.page.inner_text(row) and len(warned()) == 0
        fault[0] = 20 * DAY                                         # its clock 20 days ahead: 11 days left by it
        assert await logins.check() is True
        await shown('11 days left', 'Checked', '14', '11 days left', 'needs')
        assert len(warned()) == 1
        fault[0] = 'missing'                                        # the last reading, run on
        assert await logins.check() is False
        await shown('11 days left', unread, '14', '11 days left', 'needs')
        assert 'not known' not in await c.page.inner_text(row)      # it shows the days: it does not deny them
        later[0] = DAY + 60                                         # too old to run on
        await shown('Unknown', unread, 'null', None, 'off')
        assert await logins.check() is False
        await shown('Unknown', unread, 'null', None, 'off')
        fault[0] = None                                             # the backend's own answers
        assert await logins.check() is True
        await shown('31 days left', 'Checked', 'null', None, 'held')
        assert len(warned()) == 1
        assert not [m for m in c.messages if 'pageerror' in m]
