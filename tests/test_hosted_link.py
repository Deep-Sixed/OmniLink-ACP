"""6b: hosted ContextBridge linking. ContextBridge answers at OmniLink's own
``/delegation/callback``, which the running gateway serves; the owner's browser lands
on a page saying the principal is connected. No loopback port, no tunnel.

Against a real ContextBridge (the pinned test dependency, unchanged) and OmniLink's
real OAuth listener."""
import asyncio
import json
import re
import subprocess
import sys
from urllib.parse import parse_qs, urlsplit

import pytest

import omnilink.contextbridge as cb
from omnilink.contextbridge import (CALLBACK_PATH, DelegationError, LinkRequests, callback_uri, request_link)
from omnilink.oauth import OAuthSettings

from conftest import free_port
from contextbridge_fixture import contextbridge, needs_contextbridge
from test_contextbridge import READ, start
from test_oauth import listening

pytestmark = needs_contextbridge


async def hosted(tmp_path):
    """A ContextBridge, OmniLink serving it, and OmniLink's OAuth listener (the origin
    ContextBridge answers to)."""
    w, close = await start(tmp_path)
    settings = OAuthSettings(free_port())
    return w, close, settings


async def begin(w, settings, principal='alice', devices=('local',)):
    return await request_link(w.runtime.store, w.runtime.registry.audit, w.runtime.registry.active_upstream('cb'),
                              principal, list(devices), ['computer:read'], settings.issuer)


def test_the_callback_is_omnilinks_own_origin():
    assert callback_uri('https://acp.example.com') == 'https://acp.example.com' + CALLBACK_PATH
    assert callback_uri('https://acp.example.com:8443/') == 'https://acp.example.com:8443' + CALLBACK_PATH
    assert callback_uri('http://127.0.0.1:9000') == 'http://127.0.0.1:9000' + CALLBACK_PATH
    for bad in ('http://acp.example.com', 'https://acp.example.com/x', 'https://acp.example.com?q=1',
                'https://u:p@acp.example.com', 'ftp://acp.example.com', '', None):
        with pytest.raises(DelegationError):
            callback_uri(bad)


def test_a_hosted_link_is_opened_on_contextbridges_public_origin():
    """OmniLink reaches ContextBridge privately (its loopback listener); the owner's
    browser, anywhere, opens the authorization page on ContextBridge's public origin,
    the origin of its resource. The offline link keeps the registered origin."""
    oauth = cb.ContextBridgeOAuth({'url': 'http://127.0.0.1:8793/mcp', 'resource': 'https://mcp.example.app/mcp'},
                                  ('127.0.0.1',))
    hosted = oauth.authorize_url('client', 'https://acp.example.com/delegation/callback', 's', 'c', ['computer:read'],
                                 public=True)
    assert hosted.startswith('https://mcp.example.app/authorize?')
    assert oauth.authorize_url('client', 'http://127.0.0.1:9/callback', 's', 'c', ['computer:read']) \
        .startswith('http://127.0.0.1:8793/authorize?')


def test_the_link_names_the_requested_devices():
    """ContextBridge's consent can be limited to the delegation's devices: OmniLink names
    them (``devices``, space-separated, sorted, once each). With none, nothing is named."""
    oauth = cb.ContextBridgeOAuth({'url': 'http://127.0.0.1:8793/mcp', 'resource': 'https://mcp.example.app/mcp'},
                                  ('127.0.0.1',))
    url = oauth.authorize_url('client', 'https://acp.example.com/delegation/callback', 's', 'c', ['computer:read'],
                              public=True, devices=['workstation', 'desktop', 'workstation'])
    assert parse_qs(urlsplit(url).query)['devices'] == ['desktop workstation']
    assert 'devices' not in parse_qs(urlsplit(oauth.authorize_url('client', 'http://127.0.0.1:9/callback', 's', 'c',
                                                                  ['computer:read'])).query)


def _consent_knows_requested_devices() -> bool:
    try:
        contextbridge('from contextbridge.oauth.provider import requested_devices')
    except (OSError, subprocess.CalledProcessError):
        return False
    return True


@pytest.mark.skipif(not _consent_knows_requested_devices(),
                    reason='the pinned ContextBridge predates consent limited to requested devices')
async def test_contextbridges_consent_offers_only_the_delegations_devices(tmp_path):
    """Against a ContextBridge that knows ``devices``: its consent page offers only the
    delegation's devices, and says the client asked for those only. (An older one ignores
    the parameter; every other test here runs against it.)"""
    w, close, settings = await hosted(tmp_path)
    try:
        async with listening(w.runtime, settings):
            url, _ = await begin(w, settings, devices=('local',))
            import httpx
            async with httpx.AsyncClient(timeout=30) as http:
                answer = await http.get(url)
                assert answer.status_code == 302, answer.text
                page = await http.get(answer.headers['location'])
            assert re.findall(r'name="device" value="([^"]+)"', page.text) == ['local']
            assert 'asked for these devices only' in page.text
    finally:
        await close()


async def test_a_hosted_link_lands_on_a_connected_page_and_the_delegation_works(tmp_path):
    w, close, settings = await hosted(tmp_path)
    try:
        async with listening(w.runtime, settings):
            url, state = await begin(w, settings)
            assert f"redirect_uri={settings.issuer.replace(':', '%3A').replace('/', '%2F')}" in url
            page = await w.bridge.approve(url)                   # ContextBridge redirects to OmniLink's callback
            assert page.status_code == 200 and 'Connected' in page.text and 'alice' in page.text
            assert "script" not in page.text.lower() and "frame-ancestors 'none'" in page.headers['content-security-policy']
            outcome = LinkRequests(w.runtime.delegations.files).outcome(state)
            assert outcome['status'] == 'connected' and outcome['devices'] == ['local']
            async with w.client() as c:                          # the new delegation carries calls
                result = await c.call_tool('cb__read_file', {'path': 'hello.txt'})
            assert 'hello from the device' in json.dumps(result.structured_content
                                                         or [b.model_dump() for b in result.content])
            # The same answer again: the request was used once and is gone.
            import httpx
            async with httpx.AsyncClient() as http:
                again = await http.get(str(page.url))
            assert again.status_code == 400 and 'Not connected' in again.text
            kinds = [r['kind'] for r in w.runtime.store.query(
                "SELECT kind FROM audit_events WHERE kind LIKE 'delegation.%' ORDER BY id")]
            assert kinds[-2:] == ['delegation.requested', 'delegation.created']
    finally:
        await close()


async def test_a_refusal_in_contextbridge_grants_nothing(tmp_path):
    w, close, settings = await hosted(tmp_path)
    try:
        async with listening(w.runtime, settings):
            url, state = await begin(w, settings)
            page = await w.bridge.approve(url, deny=True)
            assert page.status_code == 400 and 'not approved' in page.text
            assert w.runtime.delegations.active('alice', w.runtime.registry.active_upstream('cb').id) is None
            assert LinkRequests(w.runtime.delegations.files).outcome(state)['status'] == 'refused'
    finally:
        await close()


async def test_unknown_used_and_expired_links_are_refused(tmp_path, monkeypatch):
    w, close, settings = await hosted(tmp_path)
    try:
        async with listening(w.runtime, settings) as http:
            for query in ({}, {'state': 'x' * 30, 'code': 'c'}, {'state': '<script>', 'code': 'c'}):
                answer = await http.get(CALLBACK_PATH, params=query)
                assert answer.status_code == 400 and 'unknown, already used or expired' in answer.text
                assert '<script>' not in answer.text
            monkeypatch.setattr(cb, 'REQUEST_SECONDS', -1)        # already past its time
            url, state = await begin(w, settings)
            page = await w.bridge.approve(url)
            assert page.status_code == 400 and 'expired' in page.text
            assert w.runtime.delegations.active('alice', w.runtime.registry.active_upstream('cb').id) is None
    finally:
        await close()


async def test_the_command_links_through_the_running_gateway(tmp_path):
    """``omnilink-admin delegate --via``: the gateway is running (it holds the lock),
    the command prints the address, the owner approves, the browser lands on the
    connected page, and the command reports the active delegation."""
    w, close, settings = await hosted(tmp_path)
    try:
        async with listening(w.runtime, settings):
            process = await asyncio.create_subprocess_exec(
                sys.executable, '-m', 'omnilink.admin', '--database', str(w.setup.database), 'delegate', 'alice',
                'cb', '--via', settings.issuer, '--timeout', '60',
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            url = (await asyncio.wait_for(process.stdout.readline(), 60)).decode().strip()
            assert url.startswith(w.bridge.origin + '/authorize?')
            page = await w.bridge.approve(url)
            assert 'Connected' in page.text
            out, err = await asyncio.wait_for(process.communicate(), 60)
            assert process.returncode == 0, err.decode()
            assert 'is active for alice on cb (devices: local)' in out.decode()
    finally:
        await close()


async def test_the_command_refuses_via_when_omnilink_is_not_running(tmp_path):
    from test_front import Setup
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime():                                  # served once, then stopped
        pass
    done = subprocess.run([sys.executable, '-m', 'omnilink.admin', '--config', str(setup.path), '--database',
                           str(setup.database), 'delegate', 'alice', 'cb', '--via', 'https://acp.example.com'],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode != 0 and 'not running' in done.stderr
