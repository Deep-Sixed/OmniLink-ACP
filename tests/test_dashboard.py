"""Phase 3c: the management dashboard.

Two kinds of tests:

- **Security, without a browser:** how the static files are served (headers, CSP, no
  cookies, loopback host, no path outside the allowlisted files), and a static check of the
  dashboard's code for the sinks and storage APIs it must never use.
- **Functional, in a real browser (Playwright, Chromium):** sign-in, viewer and admin
  permissions, the token kept only in memory, migration, a client's lifecycle and a
  grant bound to reviewed authority, untrusted metadata rendered inert, degraded
  start-up diagnosed and repaired, conditional upstream changes, and approvals.
  They are skipped when Playwright is not installed, unless
  ``OMNILINK_REQUIRE_BROWSER=1`` (as in CI), which makes a missing browser a failure.
"""
import asyncio
import contextlib
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from omnilink.front import build_front
from omnilink.management import API_CSP, DASHBOARD_CSP, Management, bind, serve as serve_management
from omnilink.runtime import Runtime

from conftest import client, free_port, serve
from test_front import FAST, MOCK, Setup, until

DASHBOARD_DIR = Path(__file__).parent.parent / 'src' / 'omnilink' / 'dashboard'
XSS = str(Path(__file__).with_name('xss_upstream.py'))
STDIO = {'namespace': 'mock', 'transport': 'stdio', 'sandbox': False, 'command': sys.executable, 'args': [MOCK]}


def _auth(token):
    return {'Authorization': f'Bearer {token}'}


@pytest.fixture
async def api(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        token = runtime.admins.create('root', 'admin')
        app = Management(runtime).app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as http:
            yield http, token


# -- security, without a browser ------------------------------------------------------------------------

async def test_the_dashboard_files_are_served_with_a_strict_policy(api):
    http, _ = api
    redirect = await http.get('/dashboard')
    assert redirect.status_code == 308 and redirect.headers['location'] == '/dashboard/'
    for path, media in (('/dashboard/', 'text/html'), ('/dashboard/app.js', 'text/javascript'),
                        ('/dashboard/app.css', 'text/css'), ('/dashboard/icon.svg', 'image/svg+xml'),
                        ('/dashboard/archivo-400.woff2', 'font/woff2'), ('/dashboard/archivo-600.woff2', 'font/woff2'),
                        ('/dashboard/archivo-800.woff2', 'font/woff2')):
        response = await http.get(path)
        assert response.status_code == 200 and response.headers['content-type'].startswith(media), path
        headers = response.headers
        assert headers['content-security-policy'] == DASHBOARD_CSP
        assert headers['cache-control'] == 'no-store' and headers['x-content-type-options'] == 'nosniff'
        assert headers['x-frame-options'] == 'DENY' and headers['referrer-policy'] == 'no-referrer'
        assert 'set-cookie' not in headers
    assert "'unsafe-inline'" not in DASHBOARD_CSP and "'unsafe-eval'" not in DASHBOARD_CSP
    assert "frame-ancestors 'none'" in DASHBOARD_CSP and "connect-src 'self'" in DASHBOARD_CSP
    assert "font-src 'self'" in DASHBOARD_CSP                         # the bundled Archivo, nothing else


async def test_only_the_dashboard_files_are_served(api):
    http, _ = api
    for path in ('/dashboard/index.html', '/dashboard/../api/v1/health', '/dashboard/%2e%2e/pyproject.toml',
                 '/dashboard/app.js.map', '/dashboard/__init__.py', '/dashboard/x/app.js',
                 '/dashboard/ARCHIVO-OFL.txt', '/dashboard/archivo-400.woff'):
        response = await http.get(path)
        assert response.status_code == 404 or (response.status_code == 401 and '/api/' in str(response.url)), path


async def test_the_dashboard_holds_no_data_and_grants_nothing(api):
    http, token = api
    page = (await http.get('/dashboard/')).text + (await http.get('/dashboard/app.js')).text
    assert token not in page and 'omla_' not in page.replace("'omla_…'", '')
    # The API still needs the token: the dashboard is not a way around it.
    assert (await http.get('/api/v1/health')).status_code == 401
    assert (await http.get('/api/v1/health', headers={'Referer': 'http://127.0.0.1/dashboard/'})).status_code == 401
    assert (await http.get('/api/v1/health', headers={'Cookie': f'token={token}'})).status_code == 401


async def test_api_responses_carry_the_security_headers_and_no_cookie(api):
    http, token = api
    for response in (await http.get('/api/v1/health', headers=_auth(token)), await http.get('/api/v1/health'),
                     await http.get('/nowhere')):
        assert response.headers['content-security-policy'] == API_CSP
        assert response.headers['x-content-type-options'] == 'nosniff' and 'set-cookie' not in response.headers


async def test_the_dashboard_requires_the_loopback_host(api):
    http, _ = api
    assert (await http.get('/dashboard/', headers={'Host': 'evil.example'})).status_code == 400


SINKS = re.compile(r'innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function|'
                   r'setTimeout\s*\(\s*[\'"`]|setInterval\s*\(\s*[\'"`]|DOMParser|createContextualFragment|'
                   r'srcdoc|javascript:')
STORAGE = re.compile(r'localStorage|sessionStorage|indexedDB|document\.cookie|caches\.|serviceWorker|'
                     r'history\.(push|replace)State|location\.(hash|search)\s*=')
LOGGING = re.compile(r'console\.|alert\s*\(')


def test_the_dashboard_code_uses_no_html_sink_storage_or_logging():
    source = (DASHBOARD_DIR / 'app.js').read_text()
    code = re.sub(r'^\s*//.*$', '', source, flags=re.M)              # comments may name what is forbidden
    assert not SINKS.findall(code), SINKS.findall(code)
    assert not STORAGE.findall(code), STORAGE.findall(code)
    assert not LOGGING.findall(code), LOGGING.findall(code)
    assert "credentials: 'omit'" in code                              # never sends cookies
    # Every fetch goes to the API prefix on this origin, or (OAuth sign-in, 4a-2) to
    # this origin's sign-in configuration and the two authorization-server endpoints
    # that configuration names. The CSP allows that one other origin only.
    assert "const API = '/api/v1';" in code and "const SIGN_IN_CONFIG = '/dashboard/sign-in.json';" in code
    calls = re.findall(r'fetch\(([^,]+),', code)
    assert calls and all(c.startswith(('API + ', '`${API}/')) or c in (
        'SIGN_IN_CONFIG', 'oauthConfig.token_endpoint', 'oauthConfig.revocation_endpoint') for c in calls), calls


def test_the_callback_page_only_hands_the_answer_back():
    source = (DASHBOARD_DIR / 'callback.js').read_text()
    code = re.sub(r'^\s*//.*$', '', source, flags=re.M)
    assert not SINKS.findall(code) and not LOGGING.findall(code)
    assert 'fetch(' not in code and 'localStorage' not in code and 'sessionStorage' not in code
    # It removes the code from the address bar and posts to the same-origin channel only.
    assert "history.replaceState(null, '', window.location.pathname)" in code
    assert "new BroadcastChannel('omnilink-oauth')" in code and 'postMessage' not in code.replace(
        'channel.postMessage', '')


def test_the_dashboard_markup_has_no_inline_code_and_no_third_party_resource():
    for name in ('index.html', 'app.js', 'app.css', 'icon.svg', 'callback.html', 'callback.js'):
        text = (DASHBOARD_DIR / name).read_text()
        assert not re.findall(r'https?://(?!www\.w3\.org/2000/svg)', text), name   # nothing loaded from elsewhere
        assert '@import' not in text, name
        # url() only for the bundled fonts, by their own relative names.
        assert set(re.findall(r'url\(([^)]*)\)', text)) <= {'"archivo-400.woff2"', '"archivo-600.woff2"',
                                                             '"archivo-800.woff2"'}, name
    for page in ('index.html', 'callback.html'):
        html = (DASHBOARD_DIR / page).read_text()
        assert not re.search(r'<script(?![^>]*\bsrc=)[^>]*>', html)   # every script is a file
        assert not re.search(r'\son[a-z]+=', html) and 'style=' not in html and '<style' not in html
    svg = (DASHBOARD_DIR / 'icon.svg').read_text()
    assert '<script' not in svg and not re.search(r'\son[a-z]+=', svg)


def test_the_dashboard_files_are_in_the_package():
    from importlib import resources
    root = resources.files('omnilink') / 'dashboard'
    assert {p.name for p in root.iterdir()} >= {'index.html', 'app.js', 'app.css', 'icon.svg', 'ARCHIVO-OFL.txt',
                                                'archivo-400.woff2', 'archivo-600.woff2', 'archivo-800.woff2'}
    assert 'SIL Open Font License' in (root / 'ARCHIVO-OFL.txt').read_text()


# -- in a real browser ----------------------------------------------------------------------------------

try:
    from playwright.async_api import async_playwright
except ImportError:                                                  # pragma: no cover - depends on the runner
    async_playwright = None

browser_test = pytest.mark.skipif(async_playwright is None and os.environ.get('OMNILINK_REQUIRE_BROWSER') != '1',
                                  reason='Playwright is not installed')


class Console:
    """A served gateway (both planes) and a browser page on its dashboard."""
    answer = staticmethod(lambda dialog: dialog.accept())      # a test may answer a dialog itself

    def __init__(self, setup, runtime, base, mcp, page, context, messages, requests):
        self.setup, self.runtime, self.base, self.mcp = setup, runtime, base, mcp
        self.page, self.context, self.messages, self.requests = page, context, messages, requests

    async def sign_in(self, token, *, load=True):
        if load:
            await self.page.goto(self.base)
        await self.page.fill('#token', token)
        await self.page.click('#signin button[type=submit]')
        await self.page.wait_for_selector('#identity')
        await self.page.wait_for_selector('main[data-ready="overview"]')

    async def go(self, view):
        await self.page.click(f'#nav button[data-view="{view}"]')
        await self.page.wait_for_selector(f'main[data-ready="{view}"]')

    async def notice(self):
        # Generous: an upstream change waits for any discovery in progress (the sync
        # lock), then discovers, which is slow on a loaded runner.
        box = self.page.locator('#notice')
        await box.wait_for(state='visible', timeout=60000)
        return await box.text_content()

    async def approve(self, client_id, capability):
        """Review a pending entry, then approve exactly what the review shows."""
        await self.page.click(f'[data-pending="{client_id} {capability}"] button[data-action="review"]')
        await self.page.wait_for_selector('#review-card #approve-reviewed')
        await self.page.click('#approve-reviewed')

    async def hold(self, pattern, *, status=None, when=None):
        """Hold back the responses to requests matching ``pattern`` (and ``when``, if
        given) until the returned event is set. The request itself reaches the server
        at once (so a change commits); only its response is delayed. With ``status``,
        the held response is replaced by an empty one with that status."""
        release, arrived, bodies = asyncio.Event(), asyncio.Event(), []

        async def handler(route):
            if when is not None and not when(route.request):
                await route.continue_()
                return
            response = await route.fetch()
            try:
                bodies.append(await response.text())
            except Exception:
                bodies.append('')
            arrived.set()
            await release.wait()
            try:
                if status is None:
                    await route.fulfill(response=response)
                else:
                    await route.fulfill(status=status, body='{"error": "unauthorized"}',
                                        content_type='application/json')
            except Exception:
                pass                                                  # the page aborted it meanwhile
        await self.page.route(pattern, handler)
        return release, arrived, bodies

    async def tool(self, token, value='x'):
        async with client(self.mcp, token) as c:
            return (await c.call_tool('mock__echo', {'value': value})).content[0].text


async def _console(runtime, setup):
    if async_playwright is None:
        pytest.fail('OMNILINK_REQUIRE_BROWSER=1 but Playwright is not installed')
    port = free_port()
    server = asyncio.create_task(serve_management(runtime, sock=bind(port)))
    base = f'http://127.0.0.1:{port}/dashboard/'
    async with httpx.AsyncClient() as http:
        for _ in range(200):
            try:
                await http.get(base)
                break
            except httpx.TransportError:
                await asyncio.sleep(0.05)
    return server, base


def browser_fixture(name: str, migrated: bool):
    @pytest.fixture(name=name)
    async def fixture(tmp_path):
        setup = Setup(tmp_path)
        setup.write(setup.config())
        async with setup.runtime() as runtime:
            setup.tokens = {'admin': runtime.admins.create('root', 'admin'),
                            'viewer': runtime.admins.create('watcher', 'viewer')}
            if migrated:
                await runtime.migrate(by='root')
            async with _browse(setup, runtime) as console:
                yield console
    return fixture


@contextlib.asynccontextmanager
async def _browse(setup, runtime):
    server, base = await _console(runtime, setup)
    try:
        async with serve(build_front(runtime)) as mcp, async_playwright() as pw:
            browser = await pw.chromium.launch()
            try:
                context = await browser.new_context()
                context.set_default_timeout(15000)
                page = await context.new_page()
                messages, requests = [], []
                page.on('console', lambda m: messages.append(m.text))
                page.on('pageerror', lambda e: messages.append(f'pageerror: {e}'))
                page.on('request', lambda r: requests.append((r.url, r.headers)))
                console = Console(setup, runtime, base, mcp, page, context, messages, requests)
                page.on('dialog', lambda d: asyncio.ensure_future(console.answer(d)))
                yield console
            finally:
                await browser.close()
    finally:
        server.cancel()
        await asyncio.gather(server, return_exceptions=True)


file_console = browser_fixture('file_console', migrated=False)
registry_console = browser_fixture('registry_console', migrated=True)


@browser_test
async def test_a_viewer_reads_everything_and_is_offered_no_change(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['viewer'])
    assert await c.page.text_content('#identity') == 'watcher' and await c.page.text_content('#role') == 'viewer'
    views = await c.page.eval_on_selector_all('#nav button', 'bs => bs.map(b => b.dataset.view)')
    assert views == ['overview', 'endpoints', 'clients', 'upstreams', 'capabilities', 'grants', 'delegations',
                     'approvals', 'audit', 'admins', 'oauth', 'vault', 'profiles']
    assert await c.page.text_content('#health-status .value') == 'Ready'
    held = await c.page.eval_on_selector_all('.perm.on', 'ps => ps.map(p => p.textContent)')
    assert held == ['VIEW']                                          # the viewer's permissions, shown
    for view in ('upstreams', 'capabilities', 'clients', 'grants', 'approvals', 'oauth', 'endpoints', 'delegations',
                 'profiles'):
        await c.go(view)
        assert await c.page.locator('main button[data-action]').count() == 0, view
        assert await c.page.locator('main textarea, #new-client').count() == 0, view
    await c.go('capabilities')
    assert await c.page.locator('tr[data-capability="mcp:mock/echo"]').count() == 1
    await c.go('audit')
    assert await c.page.locator('main table tbody tr').count() > 0
    for view in ('overview', 'grants', 'approvals'):                 # nothing is ever rendered as '[object …]'
        await c.go(view)
        assert '[object' not in await c.page.inner_text('body'), view
    await c.go('admins')                                             # refused in the page, nothing requested
    assert await c.page.locator('#admins-denied').count() == 1
    assert not [u for u, _ in c.requests if u.endswith('/api/v1/admins')]
    assert not [m for m in c.messages if 'pageerror' in m]


@browser_test
async def test_the_token_is_kept_only_in_memory(registry_console):
    c = registry_console
    token = c.setup.tokens['admin']
    await c.sign_in(token)
    await c.go('clients')
    stored = await c.page.evaluate('''async () => ({
        local: localStorage.length, session: sessionStorage.length, cookie: document.cookie,
        idb: (await indexedDB.databases()).length, url: location.href})''')
    assert stored == {'local': 0, 'session': 0, 'cookie': '', 'idb': 0, 'url': c.base}
    assert await c.context.cookies() == []
    for url, headers in c.requests:
        assert token not in url
        if '/api/v1/' in url:
            assert headers.get('authorization') == f'Bearer {token}' and 'cookie' not in headers
        else:
            assert 'authorization' not in headers                    # static files never get the token
    assert not [m for m in c.messages if token in m]
    await c.page.reload()                                            # forgotten on reload
    await c.page.wait_for_selector('#signin')
    assert await c.page.locator('#identity').count() == 0
    await c.sign_in(token)
    await c.page.click('#signout')
    await c.page.wait_for_selector('#signin')
    assert 'Signed out' in await c.page.text_content('#signin')


@browser_test
async def test_a_wrong_or_changed_token_is_refused(registry_console):
    c = registry_console
    await c.page.goto(c.base)
    await c.page.fill('#token', 'omla_not-a-real-token')
    await c.page.click('#signin button[type=submit]')
    await c.page.wait_for_selector('#signin-error')
    await c.sign_in(c.setup.tokens['admin'])
    c.runtime.admins.create('spare', 'admin')
    c.runtime.admins.rotate('root')                                  # elsewhere, while signed in
    await c.page.click('#nav button[data-view="clients"]')
    await c.page.wait_for_selector('#signin-error')
    assert 'no longer valid' in await c.page.text_content('#signin-error')


@browser_test
async def test_an_administrator_migrates_a_file_mode_database(file_console):
    c = file_console
    await c.sign_in(c.setup.tokens['admin'])
    assert await c.page.text_content('#health-mode .value') == 'File mode'
    assert await c.page.is_visible('#fileband')
    await c.go('clients')
    assert await c.page.locator('#new-client').count() == 0           # read-only in file mode
    await c.go('overview')
    await c.page.fill('#migrate-confirm', 'not yet')
    await c.page.click('#migrate')
    assert 'Type MIGRATE' in await c.notice()
    assert c.runtime.store.configuration_mode == 'file'
    await c.page.fill('#migrate-confirm', 'MIGRATE')
    await c.page.click('#migrate')
    # (wait_for_function cannot run here: the dashboard's CSP refuses string evaluation)
    await c.page.locator('#health-mode .value', has_text='Registry mode').wait_for()
    assert 'Verified backup' in await c.notice()
    assert c.runtime.store.configuration_mode == 'registry'


@browser_test
async def test_a_client_is_created_its_token_shown_once_and_granted_reviewed_authority(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('clients')
    await c.page.fill('#new-client', 'carol')
    await c.page.click('form:has(#new-client) button[type=submit]')
    await c.page.wait_for_selector('#new-token')
    carol = (await c.page.text_content('#new-token')).strip()
    assert len(carol) > 30 and c.runtime.registry.get_principal('carol') is not None
    await c.page.click('#dismiss-token')
    assert await c.page.locator('#new-token').count() == 0
    assert carol not in await c.page.content()                       # gone from the page
    with pytest.raises(Exception):
        await c.tool(carol)                                          # no grant yet
    await c.go('capabilities')
    row = c.page.locator('tr[data-capability="mcp:mock/echo"]')
    await row.locator('select.grant-client').select_option('carol')
    await row.locator('button', has_text='Grant').click()
    assert 'Granted mcp:mock/echo to carol' in await c.notice()
    assert await c.tool(carol, 'from the dashboard') == 'from the dashboard'
    await c.go('clients')
    await c.page.click('tr[data-client="carol"] button[data-action="disable"]')
    await until(lambda: not c.runtime.registry.get_principal('carol')['enabled'])
    with pytest.raises(Exception):
        await c.tool(carol)
    assert not [m for m in c.messages if carol in m]


@browser_test
async def test_a_grant_on_changed_authority_is_refused(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('capabilities')                                       # authority read now
    upstream = c.runtime.registry.active_upstream('mock')
    c.runtime.registry.update_upstream(upstream.id, destination={**upstream.destination, 'env': {'PROBE': 'x'}})
    row = c.page.locator('tr[data-capability="mcp:mock/echo"]')
    await row.locator('select.grant-client').select_option('bob')
    await row.locator('button', has_text='Grant').click()
    assert 'Refused' in await c.notice()
    assert not [g for g in c.runtime.registry.grants_for([('principal', 'bob')]) if g.target == 'mcp:mock/echo']


@browser_test
async def test_untrusted_metadata_is_shown_as_inert_text(registry_console):
    from xss_upstream import PAYLOAD
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('upstreams')
    await c.page.fill('#new-upstream', json.dumps({'namespace': 'markup', 'transport': 'stdio', 'sandbox': False,
                                                   'command': sys.executable, 'args': [XSS]}))
    await c.page.click('form:has(#new-upstream) button[type=submit]')
    assert 'discovered markup' in await c.notice()
    await c.go('capabilities')
    await c.page.click('tr[data-capability="mcp:markup/probe"] button[data-action="metadata"]')
    await c.page.wait_for_selector('#metadata')
    text = await c.page.text_content('#metadata')
    assert '<img src=x onerror=' in text and '<script>' in text        # shown literally
    assert await c.page.evaluate('window.__pwned') is None             # and never run
    assert await c.page.locator('#metadata img, #metadata script, main img, main script').count() == 0
    assert 'Untrusted upstream content' in await c.page.text_content('#metadata-card')
    assert PAYLOAD.split('"')[0] in text


@browser_test
async def test_a_conditional_replacement_is_refused_after_a_change_elsewhere(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('upstreams')                                          # ID and revision read now
    revision = c.runtime.registry.active_upstream('mock').revision
    upstream = c.runtime.registry.active_upstream('mock')
    c.runtime.registry.update_upstream(upstream.id, destination={**upstream.destination, 'env': {'PROBE': 'y'}})
    await c.page.click('tr[data-namespace="mock"] button[data-action="replace"]')
    await c.page.fill('#replace-upstream', json.dumps(STDIO))
    await c.page.click('#replace-card button[type=submit]')
    assert 'the upstream changed' in await c.notice()
    assert c.runtime.registry.active_upstream('mock').revision == revision + 1   # only the change elsewhere
    assert await c.page.input_value('#replace-upstream') == json.dumps(STDIO)    # kept for another try


@browser_test
async def test_a_suspended_grant_is_reviewed_and_approved(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('upstreams')
    await c.page.click('tr[data-namespace="mock"] button[data-action="replace"]')
    await c.page.fill('#replace-upstream', json.dumps({**STDIO, 'env': {'PROBE': 'changed'}}))
    await c.page.click('#replace-card button[type=submit]')
    assert 'discovered' in await c.notice()
    with pytest.raises(Exception):
        await c.tool(c.setup.alice)                                  # suspended by the change
    await c.go('approvals')
    await c.page.click('[data-pending="alice mcp:mock/echo"] button[data-action="review"]')
    await c.page.wait_for_selector('#review-card #approve-reviewed')
    facts = await c.page.inner_text('#review-authority')
    assert '[object' not in facts and 'Review token' in facts
    assert '#' in await c.page.inner_text('#review-grants')          # each re-bound grant, listed
    await c.page.click('#approve-reviewed')
    assert 'Approved mcp:mock/echo for alice' in await c.notice()
    assert await c.tool(c.setup.alice, 'approved') == 'approved'


@browser_test
async def test_a_degraded_start_is_diagnosed_and_repaired_from_the_dashboard(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        setup.tokens = {'admin': runtime.admins.create('root', 'admin')}
        await runtime.migrate(by='root')
        up = runtime.registry.active_upstream('mock')
        runtime.registry.update_upstream(up.id, destination={**up.destination, 'command': '/bin/false', 'args': []})
    async with Runtime(None, setup.database, cleanup_timeout=1.0, intervals=FAST,
                       discovery_timeout=5.0) as runtime:
        assert not runtime.state.ready
        async with _browse(setup, runtime) as c:
            await c.sign_in(setup.tokens['admin'])
            assert await c.page.text_content('#health-status .value') == 'Fail-closed'
            assert await c.page.text_content('#health-error') == 'discovery_failed'
            assert 'Repair or replace it under Upstreams' in await c.page.text_content('#diagnosis')
            assert await c.page.locator('button[data-refresh="mock"]').count() == 1
            with pytest.raises(Exception):
                await c.tool(setup.alice)                            # fail-closed
            await c.go('upstreams')
            await c.page.click('tr[data-namespace="mock"] button[data-action="replace"]')
            await c.page.fill('#replace-upstream', json.dumps(STDIO))
            await c.page.click('#replace-card button[type=submit]')
            assert 'discovered' in await c.notice()
            await c.go('overview')
            assert await c.page.text_content('#health-status .value') == 'Ready'
            assert await c.page.is_hidden('#banner')
            await c.go('approvals')
            await c.approve('alice', 'mcp:mock/echo')
            assert 'Approved' in await c.notice()
            assert await c.tool(setup.alice, 'repaired') == 'repaired'


# -- review 6079580201 (PR #14): sessions, renders, changes and reviews ---------------------------------

async def test_p3_5_pending_entries_carry_the_full_authority(tmp_path):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        token = runtime.admins.create('root', 'admin')
        await runtime.migrate(by='root')
        upstream = runtime.registry.active_upstream('mock')
        runtime.registry.update_upstream(upstream.id, destination={**upstream.destination, 'env': {'PROBE': 'x'}})
        await runtime.refresh(['mock'])
        app = Management(runtime).app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as http:
            entries = (await http.get('/api/v1/pending', headers=_auth(token))).json()['entries']
            capabilities = (await http.get('/api/v1/capabilities', headers=_auth(token))).json()
    echo = [e for e in entries if e['capability'] == 'mcp:mock/echo'][0]
    current = [c for c in capabilities if c['capability_id'] == 'mcp:mock/echo'][0]['authority']
    assert echo['authority'] == current                                # the same shape and values
    assert set(echo['authority']) == {'upstream_id', 'upstream_revision', 'capability_revision', 'activation'}


async def _signed_out_and_back(c, token):
    # On the same page: a reload would end every earlier continuation by itself.
    await c.page.click('#signout')
    await c.page.wait_for_selector('#signin')
    await c.sign_in(token, load=False)


@browser_test
async def test_p2_1_a_late_admin_response_never_reaches_a_later_viewer_session(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('capabilities')
    release, arrived, _ = await c.hold('**/api/v1/capabilities/metadata*')
    await c.page.click('tr[data-capability="mcp:mock/echo"] button[data-action="metadata"]')
    await arrived.wait()
    await _signed_out_and_back(c, c.setup.tokens['viewer'])
    release.set()
    await asyncio.sleep(0.5)
    assert await c.page.text_content('#identity') == 'watcher'
    assert await c.page.locator('#metadata-card, #metadata').count() == 0
    assert await c.page.get_attribute('main', 'data-ready') == 'overview'


@browser_test
async def test_p2_1_a_late_401_never_signs_out_a_later_session(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    seen = []

    def first(request):
        seen.append(request.url)
        return len(seen) == 1                                       # only the first request is held

    release, arrived, _ = await c.hold('**/api/v1/clients', status=401, when=first)
    await c.page.click('#nav button[data-view="clients"]')
    await arrived.wait()
    await _signed_out_and_back(c, c.setup.tokens['admin'])
    release.set()
    await asyncio.sleep(0.5)
    assert await c.page.locator('#identity').count() == 1 and await c.page.locator('#signin').count() == 0


@browser_test
async def test_p2_1_of_two_sign_ins_the_latest_wins(registry_console):
    c = registry_console
    admin, viewer = c.setup.tokens['admin'], c.setup.tokens['viewer']
    release, arrived, _ = await c.hold('**/api/v1/whoami',
                                       when=lambda r: r.headers.get('authorization') == f'Bearer {admin}')
    await c.page.goto(c.base)
    await c.page.fill('#token', admin)
    await c.page.click('#signin button[type=submit]')
    await arrived.wait()
    await c.page.fill('#token', viewer)
    await c.page.click('#signin button[type=submit]')
    await c.page.wait_for_selector('main[data-ready="overview"]')
    release.set()
    await asyncio.sleep(0.5)
    assert await c.page.text_content('#identity') == 'watcher'
    await c.page.click('#nav button[data-view="clients"]')
    await c.page.wait_for_selector('main[data-ready="clients"]')
    admin_requests = [u for u, h in c.requests if '/api/v1/' in u and h.get('authorization') == f'Bearer {admin}']
    assert all(u.endswith('/whoami') for u in admin_requests)        # the old token is never used again


@browser_test
@pytest.mark.parametrize('action', ['create', 'rotate'])
async def test_p2_2_a_new_client_token_is_never_shown_after_the_session_ended(registry_console, action):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('clients')
    if action == 'create':
        release, arrived, bodies = await c.hold('**/api/v1/clients', when=lambda r: r.method == 'POST')
        await c.page.fill('#new-client', 'dave')
        await c.page.click('form:has(#new-client) button[type=submit]')
    else:
        release, arrived, bodies = await c.hold('**/api/v1/clients/bob/rotate')
        await c.page.click('tr[data-client="bob"] button[data-action="rotate"]')
    await arrived.wait()                                             # committed on the server
    secret = json.loads(bodies[0])['token']
    await _signed_out_and_back(c, c.setup.tokens['viewer'])
    release.set()
    await asyncio.sleep(0.5)
    assert await c.page.locator('#new-token, #secret-card').count() == 0
    assert secret not in await c.page.content()
    assert await c.page.text_content('#identity') == 'watcher'
    if action == 'create':
        assert c.runtime.registry.get_principal('dave') is not None   # aborting is not a rollback


@browser_test
async def test_p2_2_auth_lost_while_rebuilding_after_a_rotation_discards_the_token(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('clients')
    rotated = asyncio.Event()

    async def health(route):
        if rotated.is_set():
            await route.fulfill(status=401, body='{"error": "unauthorized"}', content_type='application/json')
        else:
            await route.continue_()

    async def rotate(route):
        response = await route.fetch()
        rotated.set()
        bodies.append(await response.text())
        await route.fulfill(response=response)

    bodies = []
    await c.page.route('**/api/v1/health', health)
    await c.page.route('**/api/v1/clients/bob/rotate', rotate)
    await c.page.click('tr[data-client="bob"] button[data-action="rotate"]')
    await c.page.wait_for_selector('#signin-error')
    message = await c.page.text_content('#signin-error')
    assert 'rotate that client again' in message and 'no longer valid' in message
    assert json.loads(bodies[0])['token'] not in await c.page.content()


@browser_test
async def test_p3_3_only_the_latest_navigation_is_shown(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    release, arrived, _ = await c.hold('**/api/v1/upstreams')
    await c.page.click('#nav button[data-view="upstreams"]')
    await arrived.wait()
    await c.go('clients')
    release.set()
    await asyncio.sleep(0.5)
    assert await c.page.get_attribute('main', 'data-ready') == 'clients'
    assert await c.page.locator('tr[data-namespace]').count() == 0
    assert await c.page.locator('tr[data-client="alice"]').count() == 1


@browser_test
async def test_p3_3_a_late_metadata_response_never_lands_in_another_view(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('capabilities')
    release, arrived, _ = await c.hold('**/api/v1/capabilities/metadata*')
    await c.page.click('tr[data-capability="mcp:mock/echo"] button[data-action="metadata"]')
    await arrived.wait()
    await c.go('clients')
    release.set()
    await asyncio.sleep(0.5)
    assert await c.page.locator('#metadata-card').count() == 0
    assert await c.page.get_attribute('main', 'data-ready') == 'clients'


@browser_test
async def test_p3_3_only_the_latest_grant_filter_is_shown(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('grants')
    release, arrived, _ = await c.hold('**/api/v1/grants?subject=alice*')
    await c.page.fill('#grant-subject', 'alice')
    await c.page.click('#grant-filter')
    await arrived.wait()
    await c.page.fill('#grant-subject', 'nobody')
    await c.page.click('#grant-filter')
    await c.page.wait_for_selector('#grant-list[data-filter="subject=nobody"]')
    release.set()
    await asyncio.sleep(0.5)
    assert await c.page.get_attribute('#grant-list', 'data-filter') == 'subject=nobody'
    assert await c.page.locator('#grant-list tr[data-grant]').count() == 0


@browser_test
async def test_p3_4_a_change_cannot_be_submitted_twice(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('clients')
    release, arrived, _ = await c.hold('**/api/v1/clients/bob/rotate')
    button = c.page.locator('tr[data-client="bob"] button[data-action="rotate"]')
    await button.click()
    await arrived.wait()
    assert await button.is_disabled()                                # every control waits for the change
    assert await c.page.locator('#nav button[data-view="grants"]').count() == 1
    await button.dispatch_event('click')                             # and a forced second click does nothing
    await c.page.click('#nav button[data-view="grants"]')            # nor does navigating away
    release.set()
    await c.page.wait_for_selector('#new-token')
    rotations = [u for u, _ in c.requests if u.endswith('/clients/bob/rotate')]
    assert len(rotations) == 1


@browser_test
async def test_p3_4_a_failed_connection_is_an_unknown_outcome(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('clients')
    await c.page.route('**/api/v1/clients', lambda route: asyncio.ensure_future(
        route.abort() if route.request.method == 'POST' else route.continue_()))
    await c.page.fill('#new-client', 'erin')
    await c.page.click('form:has(#new-client) button[type=submit]')
    message = await c.notice()
    assert 'may or may not have been applied' in message and 'must not be repeated blindly' in message
    assert not await c.page.locator('#new-client').is_disabled()       # usable again


@browser_test
async def test_p3_5_an_approval_is_offered_only_for_the_authority_reviewed(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('upstreams')
    await c.page.click('tr[data-namespace="mock"] button[data-action="replace"]')
    await c.page.fill('#replace-upstream', json.dumps({**STDIO, 'env': {'PROBE': 'changed'}}))
    await c.page.click('#replace-card button[type=submit]')
    assert 'discovered' in await c.notice()
    await c.go('approvals')
    row = c.page.locator('[data-pending="alice mcp:mock/echo"]')
    listed = await row.text_content()
    registry = c.runtime.registry
    assert registry.binding_for('capability', 'mcp:mock/echo').capability_revision[:12] in listed
    # The capability changes after the list was loaded.
    upstream = registry.active_upstream('mock')
    from omnilink.core.model import CapabilityDescriptor
    registry.refresh_catalogue(upstream.id, [CapabilityDescriptor('echo', 'changed meanwhile', {
        'type': 'object', 'properties': {'value': {'type': 'string'}}, 'required': ['value']})],
        upstream_revision=upstream.revision)
    await row.locator('button[data-action="review"]').click()
    assert 'changed since this list was loaded' in await c.notice()
    assert await c.page.locator('#approve-reviewed').count() == 0
    await c.page.wait_for_selector('main[data-ready="approvals"]')
    await c.approve('alice', 'mcp:mock/echo')                       # reviewed again: now it matches
    assert 'Approved mcp:mock/echo for alice' in await c.notice()


# -- re-review 6080223718 (residuals) -------------------------------------------------------------------

@browser_test
async def test_an_ended_sessions_change_never_releases_a_newer_sessions_lock(registry_console):
    c = registry_console
    admin = c.setup.tokens['admin']
    await c.sign_in(admin)
    await c.go('clients')
    first = asyncio.Event()

    def once(request):
        if first.is_set():
            return False
        first.set()
        return True

    release_old, arrived_old, _ = await c.hold('**/api/v1/clients/bob/rotate', when=once)
    await c.page.click('tr[data-client="bob"] button[data-action="rotate"]')
    await arrived_old.wait()                                         # session A's change is pending
    await _signed_out_and_back(c, admin)                             # session B
    await c.go('clients')
    release_new, arrived_new, _ = await c.hold('**/api/v1/clients/alice/rotate')
    await c.page.click('tr[data-client="alice"] button[data-action="rotate"]')
    await arrived_new.wait()                                         # session B's change is pending
    release_old.set()                                                # A's response arrives and is discarded
    await asyncio.sleep(0.5)
    # With B's lock wrongly released, navigation would be allowed again and would
    # rebuild the view with live controls; with it held, both clicks are ignored.
    await c.page.click('#nav button[data-view="grants"]')
    await c.page.click('#nav button[data-view="clients"]')
    await asyncio.sleep(0.5)
    disable = c.page.locator('tr[data-client="bob"] button[data-action="disable"]')
    assert await disable.is_disabled()                               # B's lock still holds
    await disable.dispatch_event('click')
    await asyncio.sleep(0.3)
    assert not [u for u, _ in c.requests if u.endswith('/clients/bob/disable')]
    release_new.set()
    await c.page.wait_for_selector('#new-token')
    assert await c.page.text_content('#secret-card h2') == 'New token for alice'
    assert c.runtime.registry.get_principal('bob')['enabled']


@browser_test
async def test_leaving_the_page_abandons_a_sign_in_still_waiting(registry_console):
    c = registry_console
    release, arrived, _ = await c.hold('**/api/v1/whoami')
    await c.page.goto(c.base)
    await c.page.fill('#token', c.setup.tokens['admin'])
    await c.page.click('#signin button[type=submit]')
    await arrived.wait()                                             # the sign-in is waiting for its answer
    # The page is hidden (as when it enters the back-forward cache), then shown again.
    await c.page.evaluate("() => window.dispatchEvent(new PageTransitionEvent('pagehide', {persisted: true}))")
    release.set()
    await asyncio.sleep(0.5)
    assert await c.page.locator('#identity').count() == 0
    assert await c.page.locator('#signin').count() == 1
    assert not [u for u, _ in c.requests if '/api/v1/' in u and not u.endswith('/whoami')]


# -- review 6084443464 (PR #15) -------------------------------------------------------------------------

async def _suspend_mock(c):
    await c.go('upstreams')
    await c.page.click('tr[data-namespace="mock"] button[data-action="replace"]')
    await c.page.fill('#replace-upstream', json.dumps({**STDIO, 'env': {'PROBE': 'changed'}}))
    await c.page.click('#replace-card button[type=submit]')
    assert 'discovered' in await c.notice()
    await c.go('approvals')


async def _open_review(c, client_id='alice', capability='mcp:mock/echo'):
    await c.page.click(f'[data-pending="{client_id} {capability}"] button[data-action="review"]')
    await c.page.wait_for_selector('#review-card #review-grants')


@browser_test
async def test_p2_1_each_rebound_grant_shows_its_own_previous_authority(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await _suspend_mock(c)
    await _open_review(c)
    items = c.page.locator('#review-grants li')
    texts = [await items.nth(i).inner_text() for i in range(await items.count())]
    assert len(texts) == 2                                          # the upstream grant and the capability grant
    upstream = [t for t in texts if 'upstream mock' in t][0]
    capability = [t for t in texts if 'capability mcp:mock/echo' in t][0]
    assert 'was upstream' in upstream and 'activation' not in upstream
    assert 'was upstream' in capability and 'activation' in capability and 'capability ' in capability
    assert 'unchanged' not in await c.page.inner_text('#review-card')


@browser_test
@pytest.mark.parametrize('history', ['failed', 'missing'])
async def test_p2_1_an_unreadable_history_is_unknown_never_unchanged(registry_console, history):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await _suspend_mock(c)

    async def grants(route):
        if 'state=suspended' not in route.request.url:
            await route.continue_()
        elif history == 'failed':
            await route.fulfill(status=500, body='{"error": "x"}', content_type='application/json')
        else:
            await route.fulfill(status=200, body='[]', content_type='application/json')

    await c.page.route('**/api/v1/grants?*', grants)
    await _open_review(c)
    rebinds = await c.page.inner_text('#review-grants')
    expected = 'could not be read' if history == 'failed' else 'no record of this grant'
    assert rebinds.count('previous authority unknown') == 2 and expected in rebinds
    assert 'unchanged' not in await c.page.inner_text('#review-card')


@browser_test
async def test_p2_2_an_unavailable_source_is_never_shown_as_empty(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.page.route('**/api/v1/pending', lambda route: asyncio.ensure_future(
        route.fulfill(status=500, body='{"error": "x"}', content_type='application/json')))
    await c.page.click('#nav button[data-view="clients"]')
    await c.page.wait_for_selector('main[data-ready="clients"]')
    await c.go('overview')
    awaiting = await c.page.inner_text('#awaiting')
    assert 'Could not load the pending approvals' in awaiting and 'Nothing to review' not in awaiting
    stat = await c.page.inner_text('[data-stat="approvals"]')
    assert '—' in stat and 'unavailable' in stat and 'nothing to review' not in stat
    await c.go('approvals')
    assert await c.page.locator('[data-unavailable="the pending approvals"]').count() == 1
    assert 'Nothing to review' not in await c.page.inner_text('main')


@browser_test
async def test_p3_3_an_enabled_client_is_not_shown_as_holding_access(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('clients')
    await c.page.fill('#new-client', 'carol')
    await c.page.click('form:has(#new-client) button[type=submit]')
    await c.page.wait_for_selector('#new-token')
    await c.page.click('#dismiss-token')
    assert 'Enabled · no grants' in await c.page.inner_text('tr[data-client="carol"]')
    assert 'Held' in await c.page.inner_text('tr[data-client="alice"]')
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    c.runtime.registry.update_principal('alice', expires_at=datetime.fromisoformat(past))
    await c.go('overview')
    await c.go('clients')
    assert 'Enabled · expired' in await c.page.inner_text('tr[data-client="alice"]')
    await c.go('overview')
    assert 'Enabled · no grants' in await c.page.inner_text('.node[data-key="c:carol"]')
    stat = await c.page.inner_text('[data-stat="clients"]')
    assert 'without access' in stat


@browser_test
async def test_p3_4_a_batch_rejection_is_one_operation_and_reports_a_partial_outcome(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await _suspend_mock(c)
    await _open_review(c)
    ids = await c.page.eval_on_selector_all('#review-grants li', 'ls => ls.map(l => l.dataset.grant)')
    assert len(ids) == 2
    seen = []

    async def reject(route):
        seen.append(route.request.url)
        if len(seen) == 2:
            await route.fulfill(status=500, body='{"error": "x"}', content_type='application/json')
        else:
            await route.continue_()

    await c.page.route('**/api/v1/grants/*/reject', reject)
    await c.page.click('#reject-reviewed')
    message = await c.notice()
    assert 'Partly done (not atomic)' in message and f'Rejected: #{ids[0]}' in message
    assert f'Stopped at #{ids[1]}' in message
    assert len(seen) == 2
    rejections = [e for e in c.runtime.registry.audit.events('grant.rejected')]
    assert len(rejections) == 1                                      # the first committed; the second did not


# -- re-review 6084606868 (residual P2-2) ---------------------------------------------------------------

def _fail(path):
    async def handler(route):
        await route.fulfill(status=500, body='{"error": "x"}', content_type='application/json')
    return path, handler


@browser_test
async def test_p2_2r_unavailable_capabilities_are_never_counted_as_zero(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.page.route(*_fail('**/api/v1/capabilities'))
    await c.go('upstreams')
    cells = await c.page.eval_on_selector_all('tr[data-namespace="mock"] td', 'ts => ts.map(t => t.innerText)')
    assert cells[5] == '—'                                           # the capabilities column
    await c.go('overview')
    meta = await c.page.inner_text('.node[data-key="u:mock"]')
    assert 'caps unavailable' in meta and '0 caps' not in meta
    assert 'unavailable' in await c.page.inner_text('[data-stat="capabilities"]')


@browser_test
async def test_p2_2r_unavailable_grants_are_never_shown_as_no_grants(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.page.route(*_fail('**/api/v1/grants'))
    await c.go('upstreams')
    assert 'grant state unknown' in await c.page.inner_text('tr[data-namespace="mock"]')
    await c.go('capabilities')
    row = await c.page.inner_text('tr[data-capability="mcp:mock/echo"]')
    assert 'grants unavailable' in row and 'no allow grant' not in row and 'unauthorized' not in row


@browser_test
async def test_p2_2r_deny_grants_are_not_counted_as_holders(registry_console):
    c = registry_console
    registry = c.runtime.registry
    registry.grant('principal', 'bob', 'deny', 'capability', 'mcp:mock/echo')    # a deny is not bound to a revision
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('capabilities')
    assert '1 subject' in await c.page.inner_text('tr[data-capability="mcp:mock/echo"]')     # alice only
    assert 'no allow grant recorded' in await c.page.inner_text('tr[data-capability="mcp:mock/wait"]')


# -- OAuth sign-in (4a-2) ------------------------------------------------------------------------------------------


@contextlib.asynccontextmanager
async def _oauth_console(tmp_path, access_seconds=600):
    from omnilink.core.logins import Logins, totp, totp_step
    from omnilink.core.oauth import DASHBOARD_CLIENT
    from omnilink.management import AdminOAuth
    from omnilink.oauth import ADMIN_SCOPES, OAuthSettings
    from test_oauth import PASS, listening
    if async_playwright is None:
        pytest.fail('OMNILINK_REQUIRE_BROWSER=1 but Playwright is not installed')
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        setup.tokens = {'admin': runtime.admins.create('root', 'admin'),
                        'viewer': runtime.admins.create('watcher', 'viewer')}
        await runtime.migrate(by='root')
        logins = Logins(runtime.store, runtime.registry.audit)
        seeds = {'root': logins.set('root', PASS), 'watcher': logins.set('watcher', PASS)}
        admin_port = free_port()
        oauth_port = free_port()
        while oauth_port == admin_port:
            oauth_port = free_port()
        settings = OAuthSettings(oauth_port, access_seconds=access_seconds, admin_port=admin_port)
        oauth = AdminOAuth(settings.issuer, settings.admin_resource, DASHBOARD_CLIENT, settings.dashboard_redirect,
                           ADMIN_SCOPES)
        async with listening(runtime, settings):
            server = asyncio.create_task(serve_management(runtime, sock=bind(admin_port), oauth=oauth))
            base = f'http://127.0.0.1:{admin_port}/dashboard/'
            try:
                async with httpx.AsyncClient() as http:
                    for _ in range(200):
                        try:
                            await http.get(base)
                            break
                        except httpx.TransportError:
                            await asyncio.sleep(0.05)
                async with async_playwright() as pw:
                    browser = await pw.chromium.launch()
                    try:
                        context = await browser.new_context()
                        context.set_default_timeout(15000)
                        page = await context.new_page()
                        messages, requests = [], []
                        page.on('console', lambda m: messages.append(m.text))
                        page.on('pageerror', lambda e: messages.append(f'pageerror: {e}'))
                        context.on('request', lambda r: requests.append((r.url, r.headers, r.post_data)))
                        context.on('page', lambda pg: pg.on('dialog', lambda d: asyncio.ensure_future(d.accept())))
                        page.on('dialog', lambda d: asyncio.ensure_future(d.accept()))
                        c = Console(setup, runtime, base, None, page, context, messages, requests)

                        def code(admin='root'):
                            with runtime.store.transaction() as conn:
                                conn.execute('UPDATE admin_logins SET last_totp_step = 0 WHERE admin_id = ?', (admin,))
                            return totp(seeds[admin], totp_step())

                        c.code, c.settings, c.passphrase = code, settings, PASS
                        yield c
                    finally:
                        await browser.close()
            finally:
                server.cancel()
                await asyncio.gather(server, return_exceptions=True)


async def _oauth_sign_in(c, admin='root'):
    await c.page.goto(c.base)
    await c.page.wait_for_selector('#oauth-signin')
    async with c.page.expect_popup() as info:
        await c.page.click('#oauth-signin')
    popup = await info.value
    await popup.wait_for_selector('input[name=admin]')
    assert await popup.locator('input[name=principal]').count() == 0          # the administrator is the subject
    await popup.fill('input[name=admin]', admin)
    await popup.fill('input[name=passphrase]', c.passphrase)
    await popup.fill('input[name=totp]', c.code(admin))
    await popup.click('button[value=approve]')
    await c.page.wait_for_selector('#identity')
    await c.page.wait_for_selector('main[data-ready="overview"]')
    return popup


@browser_test
async def test_oauth_sign_in_keeps_every_token_in_memory(tmp_path):
    from omnilink.core.oauth import OAuthState
    async with _oauth_console(tmp_path) as c:
        await _oauth_sign_in(c)
        assert 'root' in await c.page.text_content('#identity')
        await c.go('clients')
        stored = await c.page.evaluate('''async () => ({
            local: localStorage.length, session: sessionStorage.length, cookie: document.cookie,
            idb: (await indexedDB.databases()).length, url: location.href})''')
        assert stored == {'local': 0, 'session': 0, 'cookie': '', 'idb': 0, 'url': c.base}
        assert await c.context.cookies() == []
        grants = OAuthState(c.runtime.store, None).grants()
        assert [(g['client_id'], g['admin_id'], g['state']) for g in grants] == \
            [('omnilink-dashboard', 'root', 'active')]
        # The code and the tokens never appear in a URL the page requests, and the
        # tokens go only to the API (as a header) and to the authorization server.
        api_auth = [h.get('authorization', '') for u, h, _ in c.requests if '/api/v1/' in u]
        assert api_auth and all(a.startswith('Bearer omlo_') for a in api_auth)
        for url, headers, _ in c.requests:
            assert 'omlo_' not in url and 'omlr_' not in url
            if '/api/v1/' not in url:
                assert 'authorization' not in headers
        assert not [m for m in c.messages if 'oml' in m]
        # Signing out revokes the grant: its tokens are refused from then on.
        await c.page.click('#signout')
        await c.page.wait_for_selector('#signin')
        from test_front import until
        await until(lambda: OAuthState(c.runtime.store, None).grants()[0]['state'] == 'revoked')


@browser_test
async def test_oauth_sign_in_as_a_viewer_offers_no_change(tmp_path):
    async with _oauth_console(tmp_path) as c:
        await _oauth_sign_in(c, admin='watcher')
        identity = await c.page.text_content('#identity')
        assert 'watcher' in identity
        await c.go('clients')
        assert await c.page.locator('form:has(#new-client) button[type=submit]').count() == 0


@browser_test
async def test_a_callback_with_another_state_is_ignored(tmp_path):
    async with _oauth_console(tmp_path) as c:
        await c.page.goto(c.base)
        await c.page.wait_for_selector('#oauth-signin')
        async with c.page.expect_popup() as info:
            await c.page.click('#oauth-signin')
        popup = await info.value
        await popup.wait_for_selector('input[name=admin]')
        # Another page of this origin delivers a code with the wrong state (a forged
        # or stale callback): it is never exchanged.
        other = await c.context.new_page()
        await other.goto(c.base + 'callback?code=forged&state=not-the-one')
        await c.page.wait_for_timeout(500)
        assert not [u for u, _, _ in c.requests if u.endswith('/token')]
        assert await c.page.locator('#identity').count() == 0
        assert 'code=' not in other.url                                       # removed from the address bar
        # The real answer still completes the sign-in.
        await popup.fill('input[name=admin]', 'root')
        await popup.fill('input[name=passphrase]', c.passphrase)
        await popup.fill('input[name=totp]', c.code())
        await popup.click('button[value=approve]')
        await c.page.wait_for_selector('#identity')


@browser_test
async def test_a_denied_sign_in_returns_to_the_form(tmp_path):
    async with _oauth_console(tmp_path) as c:
        await c.page.goto(c.base)
        await c.page.wait_for_selector('#oauth-signin')
        async with c.page.expect_popup() as info:
            await c.page.click('#oauth-signin')
        popup = await info.value
        await popup.wait_for_selector('button[value=deny]')
        await popup.click('button[value=deny]')
        await c.page.wait_for_selector('#signin-error')
        assert 'refused or cancelled' in await c.page.text_content('#signin-error')
        assert await c.page.locator('#identity').count() == 0


@browser_test
async def test_the_session_renews_its_access_token(tmp_path):
    from omnilink.core.oauth import OAuthState
    async with _oauth_console(tmp_path, access_seconds=6) as c:
        await _oauth_sign_in(c)
        from test_front import until
        store = c.runtime.store
        await until(lambda: store.query_one("SELECT COUNT(*) FROM oauth_tokens WHERE kind = 'refresh'"
                                            " AND state = 'rotated'")[0] >= 1, timeout=20)
        await c.page.wait_for_timeout(2500)                               # the first access token has expired
        await c.go('grants')                                              # and the page still works
        assert await c.page.locator('#identity').count() == 1
        assert OAuthState(store, None).grants()[0]['state'] == 'active'


@browser_test
async def test_the_token_sign_in_is_offered_without_oauth(registry_console):
    c = registry_console
    await c.page.goto(c.base)
    await c.page.wait_for_selector('#token')
    assert await c.page.locator('#oauth-signin').count() == 0


@browser_test
async def test_the_oauth_view_lists_grants_and_revokes_them(tmp_path):
    from omnilink.core.oauth import OAuthState
    async with _oauth_console(tmp_path) as c:
        await _oauth_sign_in(c)                       # this session's own grant (an administrator subject)
        # A second grant, made in another browser session, to revoke from here.
        other_page = await c.context.new_page()
        c.page, first = other_page, c.page
        await _oauth_sign_in(c)
        c.page = first
        await c.go('oauth')
        rows = c.page.locator('tr[data-oauth-grant]')
        assert await rows.count() == 2
        assert 'administrator root' in await rows.first.inner_text()
        grants = OAuthState(c.runtime.store, None).grants()
        other = grants[1]['id']
        await c.page.click(f'tr[data-oauth-grant="{other}"] button[data-action="revoke-oauth"]')
        assert 'Revoked the OAuth grant' in await c.notice()
        assert {g['id']: g['state'] for g in OAuthState(c.runtime.store, None).grants()}[other] == 'revoked'
        await c.page.wait_for_selector('main[data-ready="oauth"]')
        assert 'Revoked' in await c.page.locator(f'tr[data-oauth-grant="{other}"]').inner_text()


# -- mission profiles ------------------------------------------------------------------------------------

@browser_test
async def test_a_profile_is_created_assigned_after_review_edited_and_retired(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('profiles')
    await c.page.fill('#new-profile', 'echoer')
    await c.page.fill('#new-profile-description', '<img src=x id=injected> research')
    await c.page.check('input[name=profile-capability][value="mcp:mock/echo"]')
    await c.page.click('#create-profile button[type=submit]')
    await c.page.wait_for_selector('#profile-detail[data-profile="echoer"]')
    assert await c.page.locator('#injected').count() == 0                  # rendered as text
    assert await c.page.locator('#profile-detail [data-allow="mcp:mock/echo"]').count() == 1
    with pytest.raises(Exception):
        await c.tool(c.setup.bob)
    # Assigning is previewed: the plan lists what it gives, and applying sends its review token.
    await c.page.select_option('#assign-client', 'bob')
    await c.page.click('#assign-form button[type=submit]')
    await c.page.wait_for_selector('#plan-card[data-expands="true"]')
    gives = await c.page.inner_text('#plan-card [data-plan-client="bob"] [data-list="additions"]')
    assert 'allow capability mcp:mock/echo' in gives
    applied = [u for u, _ in c.requests if u.endswith('/api/v1/permissions/apply')]
    assert applied == []                                                  # a preview changes nothing
    await c.page.click('#apply-plan')
    assert 'Assigned echoer to bob' in await c.notice()
    await c.page.wait_for_selector('#profile-detail [data-assignment="bob"]')
    assert await c.tool(c.setup.bob) == 'x'
    # A new version without echo takes it away from bob at once.
    definition = json.loads(await c.page.input_value('#edit-profile'))
    definition['allow'] = []
    await c.page.fill('#edit-profile', json.dumps(definition))
    await c.page.click('#edit-form button[type=submit]')
    assert 'Saved echoer version 2' in await c.notice()
    with pytest.raises(Exception):
        await c.tool(c.setup.bob)
    await c.page.wait_for_selector('#profile-detail h2:has-text("version 2")')          # the page rebuilt
    await c.page.click('#retire-profile')
    await c.page.wait_for_selector('#notice:has-text("Retired echoer")')
    await c.page.wait_for_selector('tr[data-profile="echoer"].dim')
    assert await c.page.locator('#assign-form, #edit-form').count() == 0     # a retired profile is frozen
    assert not [m for m in c.messages if 'pageerror' in m]


@browser_test
async def test_a_clients_permissions_are_restricted_and_mirrored_after_review(registry_console):
    c = registry_console
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('clients')
    await c.page.click('tr[data-client="alice"] button[data-open="alice"]')
    await c.page.wait_for_selector('#permissions-card')
    assert 'direct' in await c.page.inner_text('#permissions-card [data-holds="mcp:mock/echo"]')
    assert 'does not end its access to secrets' in await c.page.inner_text('#permissions-card #vault-separate')
    await c.page.select_option('#mirror-target', 'bob')
    await c.page.fill('#mirror-namespaces', 'mock')
    await c.page.click('#mirror-form button[type=submit]')
    await c.page.wait_for_selector('#plan-card[data-expands="true"]')
    assert 'mcp:mock/echo' in await c.page.inner_text('#plan-card [data-list="mirrored"]')
    await c.page.click('#apply-plan')
    assert "Mirrored alice's permissions to bob" in await c.notice()
    assert await c.tool(c.setup.bob) == 'x'
    # A restriction is planned too, needs no review token, and applies at once.
    await c.page.wait_for_selector('main[data-ready="clients"]')
    await c.page.click('tr[data-client="bob"] button[data-open="bob"]')
    await c.page.wait_for_selector('#permissions-card #restrictions')
    await c.page.fill('#restrictions', json.dumps({'deny': ['mcp:mock/echo']}))
    await c.page.click('#restrict-form button[type=submit]')
    await c.page.wait_for_selector('#plan-card[data-expands="false"]')
    await c.page.click('#apply-plan')
    assert 'Changed the restrictions of bob' in await c.notice()
    with pytest.raises(Exception):
        await c.tool(c.setup.bob)
    assert await c.tool(c.setup.alice) == 'x'                              # alice is untouched
    applied = [json.loads(e['detail']) for e in c.runtime.registry.audit.events('permissions.applied')]
    assert applied[-1]['expands'] is False
    assert not [m for m in c.messages if 'pageerror' in m]


@browser_test
async def test_a_viewer_sees_profiles_and_permissions_without_any_change_control(registry_console):
    c = registry_console
    from omnilink.core.profiles import Profiles
    profiles = Profiles(c.runtime.registry)
    authority = dict(zip(('upstream_id', 'upstream_revision', 'capability_revision', 'activation'),
                         c.runtime.registry.binding_for('capability', 'mcp:mock/echo').authority()))
    profiles.create('echoer', {'allow': [{'capability': 'mcp:mock/echo', 'authority': authority}]})
    await c.sign_in(c.setup.tokens['viewer'])
    await c.go('profiles')
    await c.page.click('button[data-open="echoer"]')
    await c.page.wait_for_selector('#profile-detail[data-profile="echoer"]')
    assert await c.page.locator('main form, main textarea, #retire-profile, main button[data-action]').count() == 0
    await c.go('clients')
    await c.page.click('tr[data-client="alice"] button[data-open="alice"]')
    await c.page.wait_for_selector('#permissions-card')
    assert await c.page.locator('#permissions-card form, #permissions-card textarea').count() == 0
    assert not [u for u, _ in c.requests if '/preview' in u or u.endswith('/apply') or u.endswith('/mirror')]


@browser_test
async def test_a_profile_is_created_with_device_limits_and_a_delegation_template(registry_console):
    c = registry_console
    c.runtime.registry.register_upstream('cb', 'mcp', {'transport': 'contextbridge', 'url': 'https://cb.example/mcp',
                                                       'resource': 'https://cb.example/mcp', 'catalogue': '/cb.json'},
                                         flags={'requires_delegation': True})
    await c.sign_in(c.setup.tokens['admin'])
    await c.go('profiles')
    form = '#create-profile [data-contextbridge="cb"]'
    # A template may not ask for a device the limit excludes: the API refuses, nothing is created.
    await c.page.fill('#new-profile', 'field')
    await c.page.select_option(f'{form} [data-limit-mode="cb"]', 'only')
    await c.page.fill(f'{form} [data-limit-devices="cb"]', 'laptop, desk')
    await c.page.check(f'{form} [data-template-scope="cb"][value="computer:read"]')
    await c.page.fill(f'{form} [data-template-devices="cb"]', 'rig')
    await c.page.click('#create-profile button[type=submit]')
    assert 'device limits do not permit' in await c.notice()
    assert c.runtime.store.query('SELECT * FROM mission_profiles') == []
    await c.page.fill(f'{form} [data-template-devices="cb"]', 'laptop')
    await c.page.click('#create-profile button[type=submit]')
    await c.page.wait_for_selector('#profile-detail[data-profile="field"]')
    assert 'cb: desk, laptop' in await c.page.inner_text('#profile-detail [data-list="devices"]')
    assert 'computer:read' in await c.page.inner_text('#profile-detail [data-list="templates"]')
    from omnilink.core.profiles import Profiles
    definition = Profiles(c.runtime.registry).get('field')['definition']
    assert definition['devices'] == {'cb': ['desk', 'laptop']}
    assert definition['contextbridge'] == {'cb': {'scopes': ['computer:read'], 'devices': ['laptop']}}
    # Left alone, a ContextBridge upstream adds neither a limit nor a template.
    await c.page.fill('#new-profile', 'plain')
    await c.page.click('#create-profile button[type=submit]')
    await c.page.wait_for_selector('#profile-detail[data-profile="plain"]')
    plain = Profiles(c.runtime.registry).get('plain')['definition']
    assert plain['devices'] == {} and plain['contextbridge'] == {}
    assert not [m for m in c.messages if 'pageerror' in m]
