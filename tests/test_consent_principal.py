"""The consent page's principal choice, in two steps.

The consent page is public: anyone who registers a client can open it. So the
administrator signs in first (passphrase and authenticator code), and only then sees
the enabled principals, in a dropdown, to choose the one the client will act as.
Nobody learns principal names before signing in. A principal the operator maps to
the client's verified redirect host (``--oauth-principal-hint``) starts selected;
without a hint nothing does. A form naming the principal with the sign-in still
works in one step."""
import re
import subprocess
import sys
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import pytest

import omnilink.oauth as oauth_module
from omnilink.core.logins import Logins
from omnilink.oauth import OAuthSettings

from conftest import client, free_port
from test_front import Setup
from test_oauth import (PASS, REDIRECT, World, _code_from, _hidden, authorize, exchange, listening, pkce, register,
                        to_client, without_random_values)


async def _world(tmp_path, **settings):
    setup = Setup(tmp_path)
    setup.write(setup.config())
    runtime_cm = setup.runtime()
    runtime = await runtime_cm.__aenter__()
    root_token = runtime.admins.create('root', 'admin')
    seeds = {'root': Logins(runtime.store, runtime.registry.audit).set('root', PASS)}
    oauth_settings = OAuthSettings(free_port(), redirect_hosts=('client.example',), **settings)
    listener = listening(runtime, oauth_settings)
    http = await listener.__aenter__()

    async def close():
        await listener.__aexit__(None, None, None)
        await runtime_cm.__aexit__(None, None, None)

    return World(setup, runtime, oauth_settings, http, seeds, root_token), close


@pytest.fixture
async def world(tmp_path):
    w, close = await _world(tmp_path)
    yield w
    await close()


@pytest.fixture
async def hinted(tmp_path):
    """127.0.0.1 (this test client's redirect host) is mapped to bob."""
    w, close = await _world(tmp_path, principal_hints=(('127.0.0.1', 'bob'), ('chatgpt.com', 'alice')))
    yield w
    await close()


async def start(w):
    """A registered client's authorization request; the consent page and its request id."""
    client_id = (await register(w)).json()['client_id']
    verifier, challenge = pkce()
    response = await authorize(w, client_id, challenge)
    assert response.status_code == 302, response.text
    request_id = parse_qs(urlsplit(response.headers['location']).query)['request'][0]
    page = await w.http.get('/consent', params={'request': request_id})
    assert page.status_code == 200
    return client_id, verifier, request_id, page


async def sign_in(w, request_id, page, **extra):
    form = {'request': request_id, 'form_token': _hidden(page.text, 'form_token'), 'action': 'approve',
            'admin': 'root', 'passphrase': PASS, 'totp': w.code('root'), **extra}
    return await w.http.post('/consent', data=form)


async def choose(w, request_id, page, principal, *, token=None, action='approve'):
    form = {'request': request_id, 'form_token': _hidden(page.text, 'form_token'), 'action': action,
            'signed_in': token if token is not None else _hidden(page.text, 'signed_in'), 'principal': principal}
    return await w.http.post('/consent', data=form)


def options(page) -> list[str]:
    return re.findall(r'<option value="([^"]+)"', page.text)


def selected(page) -> list[str]:
    return re.findall(r'<option value="([^"]*)" selected', page.text)


async def test_nobody_sees_principal_names_before_signing_in(world):
    w = world
    _, _, _, page = await start(w)
    shown = without_random_values(page.text)
    assert 'alice' not in shown and 'bob' not in shown
    assert '<select' not in page.text and 'name="principal"' not in page.text
    assert 'After you sign in, you choose' in page.text and '>Sign in</button>' in page.text
    # A wrong sign-in shows no names either.
    _, _, request_id, page = await start(w)
    wrong = await sign_in(w, request_id, page, passphrase='not the passphrase')
    shown = without_random_values(wrong.text)
    assert wrong.status_code == 401 and 'alice' not in shown and 'bob' not in shown and '<select' not in shown


async def test_after_signing_in_the_administrator_chooses_from_the_enabled_principals(world):
    w = world
    client_id, verifier, request_id, page = await start(w)
    step2 = await sign_in(w, request_id, page)
    assert step2.status_code == 200 and 'Signed in as <strong>root</strong>' in step2.text
    assert options(step2) == ['alice', 'bob']
    assert selected(step2) == ['']                                   # no hint: nothing chosen for you
    assert "frame-ancestors 'none'" in step2.headers['content-security-policy']
    done = await choose(w, request_id, step2, 'alice')
    code = _code_from(done)
    tokens = (await exchange(w, client_id, code, verifier)).json()
    assert tokens['scope'] == 'mcp'
    async with client(w.settings.resource, tokens['access_token']) as c:
        assert {t.name for t in await c.list_tools()}               # alice's tools
    (grant,) = w.store.query("SELECT principal_id, approved_by FROM oauth_grants")
    assert (grant['principal_id'], grant['approved_by']) == ('alice', 'root')


async def test_a_disabled_principal_is_not_offered(world):
    w = world
    w.runtime.registry.set_principal_enabled('bob', False)
    _, _, request_id, page = await start(w)
    step2 = await sign_in(w, request_id, page)
    assert options(step2) == ['alice']


async def test_the_principal_mapped_to_the_redirect_host_starts_selected(hinted):
    w = hinted
    _, _, request_id, page = await start(w)
    step2 = await sign_in(w, request_id, page)
    assert options(step2) == ['alice', 'bob'] and selected(step2) == ['bob']
    assert 'Preselected for this client' in step2.text
    # The hint is a suggestion: the administrator may still choose another.
    assert _code_from(await choose(w, request_id, step2, 'alice'))


async def test_a_hint_naming_an_unavailable_principal_selects_nothing(hinted):
    w = hinted
    w.runtime.registry.set_principal_enabled('bob', False)
    _, _, request_id, page = await start(w)
    step2 = await sign_in(w, request_id, page)
    assert options(step2) == ['alice'] and selected(step2) == ['']


def test_hints_match_the_redirect_host_exactly():
    settings = OAuthSettings(1, principal_hints=(('chatgpt.com', 'chatgpt'), ('localhost', 'claude-code')))
    assert settings.principal_hint('https://chatgpt.com/connector/oauth/x') == 'chatgpt'
    assert settings.principal_hint('https://CHATGPT.com/cb') == 'chatgpt'
    assert settings.principal_hint('http://localhost:52442/callback') == 'claude-code'
    assert settings.principal_hint('https://evil.chatgpt.com.example/cb') is None
    assert settings.principal_hint('https://claude.ai/api/mcp/auth_callback') is None
    assert replace(settings, principal_hints=()).principal_hint('https://chatgpt.com/x') is None


async def test_step_two_needs_its_own_sign_in_token(world):
    """A missing, wrong or another request's token issues nothing and asks to sign in again."""
    w = world
    _, _, request_id, page = await start(w)
    step2 = await sign_in(w, request_id, page)
    _, _, other_id, other_page = await start(w)
    other = await sign_in(w, other_id, other_page)
    for token in ('', 'x' * 32, _hidden(other.text, 'signed_in')):
        refused = await choose(w, request_id, step2, 'alice', token=token)
        assert refused.status_code == 401 and 'Sign in again' in refused.text
        assert '<select' not in refused.text
    assert not w.store.query("SELECT 1 FROM oauth_codes")
    # A refused token also ends the sign-in: the right token no longer works.
    again = await choose(w, request_id, step2, 'alice')
    assert again.status_code == 401
    # The other request's sign-in is untouched.
    assert _code_from(await choose(w, other_id, other, 'bob'))


async def test_the_sign_in_expires(world, monkeypatch):
    w = world
    monkeypatch.setattr(oauth_module, 'SIGNED_IN_SECONDS', -1)
    _, _, request_id, page = await start(w)
    step2 = await sign_in(w, request_id, page)
    refused = await choose(w, request_id, step2, 'alice')
    assert refused.status_code == 401 and 'Sign in again' in refused.text


async def test_choosing_an_unavailable_principal_keeps_the_sign_in(world):
    """A principal disabled meanwhile, or one not offered, is refused; the administrator
    chooses again without signing in again."""
    w = world
    _, _, request_id, page = await start(w)
    step2 = await sign_in(w, request_id, page)
    w.runtime.registry.set_principal_enabled('bob', False)
    for principal in ('bob', 'nobody', '<script>'):
        refused = await choose(w, request_id, step2, principal)
        assert refused.status_code == 400 and 'choose another' in refused.text
        assert options(refused) == ['alice'] and '<script>' not in refused.text
    assert _code_from(await choose(w, request_id, refused, 'alice'))
    kinds = [r['reason'] for r in w.store.query(
        "SELECT json_extract(detail, '$.reason') AS reason FROM audit_events WHERE kind = 'oauth.consent_refused'")]
    assert kinds == ['principal'] * 3


async def test_a_code_is_issued_once(world):
    w = world
    _, _, request_id, page = await start(w)
    step2 = await sign_in(w, request_id, page)
    assert _code_from(await choose(w, request_id, step2, 'alice'))
    again = await choose(w, request_id, step2, 'bob')
    assert again.status_code == 400 and 'expired or is unknown' in again.text


async def test_the_administrator_can_deny_after_signing_in(world):
    w = world
    _, _, request_id, page = await start(w)
    step2 = await sign_in(w, request_id, page)
    denied = await choose(w, request_id, step2, '', action='deny')
    assert 'error=access_denied' in to_client(denied)
    assert not w.store.query("SELECT 1 FROM oauth_codes")


async def test_one_step_still_works_for_a_form_naming_the_principal(world):
    w = world
    _, _, request_id, page = await start(w)
    assert _code_from(await sign_in(w, request_id, page, principal='bob'))


@pytest.mark.parametrize('hint', ['chatgpt.com', 'chatgpt.com=', '=chatgpt', 'chatgpt.com=Chat GPT',
                                  'https://chatgpt.com=chatgpt'])
def test_the_cli_validates_principal_hints(tmp_path, hint):
    data = free_port()
    config = tmp_path / 'g.json'
    config.write_text('{"servers": [], "clients": []}')
    done = subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(config), '--port', str(data),
                           '--oauth-port', str(free_port()), '--oauth-principal-hint', hint],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode != 0 and 'HOST=PRINCIPAL' in done.stderr


def test_the_cli_refuses_a_host_mapped_twice(tmp_path):
    data = free_port()
    config = tmp_path / 'g.json'
    config.write_text('{"servers": [], "clients": []}')
    done = subprocess.run([sys.executable, '-m', 'omnilink.cli', '--config', str(config), '--port', str(data),
                           '--oauth-port', str(free_port()), '--oauth-principal-hint', 'chatgpt.com=a',
                           '--oauth-principal-hint', 'ChatGPT.com=b'], capture_output=True, text=True, timeout=60)
    assert done.returncode != 0 and 'more than once' in done.stderr
