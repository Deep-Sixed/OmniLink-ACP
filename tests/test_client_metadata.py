"""OAuth Client ID Metadata Documents: a client whose client_id is the https URL of
a document describing it, fetched only from a host the operator lists."""
import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from omnilink import client_metadata
from omnilink.client_metadata import ClientMetadataError, client_metadata as validate, is_metadata_url
from omnilink.core.logins import Logins
from omnilink.oauth import OAuthSettings

from conftest import free_port
from test_front import Setup
from test_oauth import (PASS, REDIRECT, World, _code_from, consent, exchange, listening, pkce, refresh,
                        register, tools, world)  # noqa: F401 (world: a fixture)

HOST = 'docs.example'
URL = f'https://{HOST}/.well-known/mcp-client.json'
SCOPE = 'mcp a2a rest'
# A provider's published document: one client, callbacks on its production, enterprise,
# staging and testing hosts under two domains.
PROVIDER = {
    'client_id': 'https://www.provider.example/.well-known/mcp-client.json', 'client_name': 'Provider',
    'client_uri': 'https://www.provider.example',
    'logo_uri': 'https://cdn.provider.example/logo%20black.svg',
    'redirect_uris': [f'https://{h}/rest/connections/oauth_callback' for h in (
        'www.provider.example', 'www.provider.example.net', 'enterprise.provider.example',
        'enterprise.provider.example.net', 'staging.provider.example', 'staging.provider.example.net',
        'testing.provider.example', 'testing.provider.example.net')],
    'grant_types': ['authorization_code', 'refresh_token'], 'response_types': ['code'],
    'token_endpoint_auth_method': 'none'}


def document(**changes):
    doc = {'client_id': URL, 'client_name': 'Docs client', 'redirect_uris': [REDIRECT],
           'grant_types': ['authorization_code', 'refresh_token'], 'response_types': ['code'],
           'token_endpoint_auth_method': 'none'}
    doc.update(changes)
    return {k: v for k, v in doc.items() if v is not None}


# -- the URL and the document ----------------------------------------------------------------------------

@pytest.mark.parametrize('url, ok', [
    (URL, True),
    (f'https://{HOST}/client', True),
    (f'http://{HOST}/client', False),                       # https only
    ('https://other.example/client', False),                # not a listed host
    (f'https://{HOST.upper()}/client', False),              # exactly as listed (clients send it lower-case)
    (f'https://{HOST}/', False), (f'https://{HOST}', False),  # a path is required
    (f'https://{HOST}/client?x=1', False), (f'https://{HOST}/client#f', False),
    (f'https://{HOST}:8443/client', False), (f'https://{HOST}:443/client', False),
    (f'https://user@{HOST}/client', False),
    (f'https://{HOST}/a/../client', False), (f'https://{HOST}/./client', False),
    (f'https://{HOST}/' + 'x' * 600, False),
    ('0d0a6e3c5f0a4c7e9b1d', False),                        # an ID from dynamic registration
])
def test_only_https_urls_with_a_path_on_a_listed_host_are_metadata_documents(url, ok):
    assert is_metadata_url(url, (HOST,)) is ok
    assert is_metadata_url(url, ()) is False                 # off unless hosts are listed


def test_a_providers_document_is_accepted_with_all_its_redirects():
    metadata = validate(PROVIDER['client_id'], json.dumps(PROVIDER).encode(), SCOPE)
    assert metadata['redirect_uris'] == PROVIDER['redirect_uris']
    assert metadata['client_name'] == 'Provider' and metadata['scope'] == SCOPE
    assert metadata['token_endpoint_auth_method'] == 'none'


@pytest.mark.parametrize('raw, reason', [
    (b'not json', 'not JSON'),
    (b'[]', 'not a JSON object'),
    (json.dumps(document(client_id='https://docs.example/other')).encode(), 'not the URL'),
    (json.dumps(document(client_id=None)).encode(), 'not the URL'),
    (json.dumps(document(client_secret='s')).encode(), 'client secret'),
    (json.dumps(document(token_endpoint_auth_method='client_secret_post')).encode(), 'public clients'),
    (json.dumps(document(redirect_uris=[])).encode(), 'redirect_uris'),
    (json.dumps(document(redirect_uris='https://a.example/cb')).encode(), 'redirect_uris'),
    (json.dumps(document(redirect_uris=['http://a.example/cb'])).encode(), 'redirect_uris'),
    (json.dumps(document(redirect_uris=['https://u:p@a.example/cb'])).encode(), 'redirect_uris'),
    (json.dumps(document(redirect_uris=['https://a.example/cb#f'])).encode(), 'redirect_uris'),
    (json.dumps(document(redirect_uris=['com.example.app:/cb'])).encode(), 'redirect_uris'),
    (json.dumps(document(redirect_uris=[f'https://a{i}.example/cb' for i in range(21)])).encode(),
     'redirect_uris'),
    (json.dumps(document(grant_types=['client_credentials'])).encode(), 'grant_types'),
    (json.dumps(document(grant_types=['refresh_token'])).encode(), 'grant_types'),
    (json.dumps(document(response_types=['token'])).encode(), 'grant_types'),
])
def test_a_document_that_cannot_describe_a_public_client_is_refused(raw, reason):
    with pytest.raises(ClientMetadataError, match=reason):
        validate(URL, raw, SCOPE)


def test_only_known_fields_are_kept_from_a_document():
    metadata = validate(URL, json.dumps(document(scope='admin:write', jwks={'keys': []},
                                                 client_name='x' * 600)).encode(), SCOPE)
    assert metadata['scope'] == SCOPE and 'jwks' not in metadata and 'client_name' not in metadata


# -- fetching ---------------------------------------------------------------------------------------------

def _serving(status=200, body=b'{}', headers=None):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(status, content=body, headers=headers or {})
    return httpx.MockTransport(handler), seen


async def test_a_document_is_fetched_with_a_plain_get():
    transport, seen = _serving(body=b'{"a": 1}')
    assert await client_metadata.fetch_document(URL, transport) == b'{"a": 1}'
    assert seen[0].method == 'GET' and str(seen[0].url) == URL and 'authorization' not in seen[0].headers


async def test_a_redirect_is_not_followed():
    transport, seen = _serving(status=302, headers={'Location': 'http://169.254.169.254/'})
    with pytest.raises(ClientMetadataError, match='HTTP 302'):
        await client_metadata.fetch_document(URL, transport)
    assert len(seen) == 1


async def test_a_document_over_the_size_limit_is_refused():
    transport, _ = _serving(body=b'x' * (client_metadata.MAX_DOCUMENT_BYTES + 1))
    with pytest.raises(ClientMetadataError, match='larger than'):
        await client_metadata.fetch_document(URL, transport)


async def test_an_unreachable_document_is_refused_without_detail():
    def handler(request):
        raise httpx.ConnectError('connection refused to 10.0.0.1')
    with pytest.raises(ClientMetadataError) as caught:
        await client_metadata.fetch_document(URL, httpx.MockTransport(handler))
    assert str(caught.value) == 'the document could not be fetched (ConnectError)'


async def test_a_slow_document_is_given_up_after_one_deadline_for_all_of_it(monkeypatch):
    class Slow(httpx.AsyncByteStream):
        async def __aiter__(self):
            for _ in range(200):                                   # each read is quick; all of them are not
                await asyncio.sleep(0.05)
                yield b' '
    monkeypatch.setattr(client_metadata, 'FETCH_SECONDS', 0.3)
    transport = httpx.MockTransport(lambda request: httpx.Response(200, stream=Slow()))
    async with asyncio.timeout(5):
        with pytest.raises(ClientMetadataError, match='TimeoutError'):
            await client_metadata.fetch_document(URL, transport)


def test_a_malformed_url_is_refused_not_an_error():
    assert not is_metadata_url('https://[bad', (HOST,))
    with pytest.raises(ClientMetadataError, match='redirect_uris'):
        validate(URL, json.dumps(document(redirect_uris=['https://[bad'])).encode(), SCOPE)


# -- the listener ----------------------------------------------------------------------------------------

class Documents:
    """Stands in for the network: the documents served, and every URL fetched."""

    def __init__(self):
        self.served = {URL: json.dumps(document()).encode()}
        self.fetched = []

    async def fetch(self, url):
        self.fetched.append(url)
        if url not in self.served:
            raise ClientMetadataError('the document answered HTTP 404')
        return self.served[url]


@pytest.fixture
async def docs_world(tmp_path, monkeypatch):
    documents = Documents()
    monkeypatch.setattr(client_metadata, 'fetch_document', documents.fetch)
    setup = Setup(tmp_path)
    setup.write(setup.config())
    async with setup.runtime() as runtime:
        root_token = runtime.admins.create('root', 'admin')
        logins = Logins(runtime.store, runtime.registry.audit)
        seeds = {'root': logins.set('root', PASS)}
        settings = OAuthSettings(free_port(), client_metadata_hosts=(HOST,))
        async with listening(runtime, settings) as http:
            yield World(setup, runtime, settings, http, seeds, root_token), documents


async def test_the_metadata_says_metadata_documents_are_supported_when_hosts_are_listed(docs_world):
    w, _ = docs_world
    meta = (await w.http.get('/.well-known/oauth-authorization-server')).json()
    assert meta['client_id_metadata_document_supported'] is True


async def test_without_listed_hosts_the_metadata_does_not_claim_support(world):
    meta = (await world.http.get('/.well-known/oauth-authorization-server')).json()
    assert not meta.get('client_id_metadata_document_supported')


async def test_a_metadata_document_client_completes_the_flow_without_registering(docs_world):
    w, documents = docs_world
    verifier, challenge = pkce()
    code = _code_from(await consent(w, URL, challenge))
    response = await exchange(w, URL, code, verifier)
    assert response.status_code == 200, response.text
    issued = response.json()
    assert await tools(w, issued['access_token'])
    renewed = await refresh(w, URL, issued['refresh_token'])
    assert renewed.status_code == 200, renewed.text
    # Kept as an OAuth client (its grants refer to it), fetched once and then cached.
    row = w.store.query_one('SELECT metadata FROM oauth_clients WHERE client_id = ?', (URL,))
    assert json.loads(row['metadata'])['client_name'] == 'Docs client'
    assert documents.fetched == [URL]
    events = [json.loads(r['detail']) for r in w.store.query(
        "SELECT detail FROM audit_events WHERE kind = 'oauth.client_registered'")]
    assert {'oauth_client': URL, 'reason': 'metadata_document'} in events


async def test_its_redirects_come_from_its_document_and_no_other(docs_world):
    w, documents = docs_world
    documents.served[URL] = json.dumps(document(redirect_uris=['https://cb.docs.example/oauth'])).encode()
    _, challenge = pkce()
    allowed = await w.http.get('/authorize', params={
        'response_type': 'code', 'client_id': URL, 'redirect_uri': 'https://cb.docs.example/oauth', 'state': 's',
        'code_challenge': challenge, 'code_challenge_method': 'S256', 'scope': 'mcp',
        'resource': w.settings.resource})
    assert allowed.status_code == 302 and '/consent?' in allowed.headers['location']
    other = await w.http.get('/authorize', params={
        'response_type': 'code', 'client_id': URL, 'redirect_uri': 'https://cb.docs.example/other', 'state': 's',
        'code_challenge': challenge, 'code_challenge_method': 'S256', 'scope': 'mcp',
        'resource': w.settings.resource})
    assert other.status_code == 400 and 'location' not in other.headers
    # A redirect host it declares is not thereby allowed to clients from registration.
    assert (await register(w, redirect='https://cb.docs.example/oauth')).status_code == 400


@pytest.mark.parametrize('client_id', [f'https://{HOST}/missing', 'https://other.example/client'])
async def test_a_document_that_is_missing_or_not_on_a_listed_host_is_an_unknown_client(docs_world, client_id):
    w, documents = docs_world
    _, challenge = pkce()
    response = await w.http.get('/authorize', params={
        'response_type': 'code', 'client_id': client_id, 'redirect_uri': REDIRECT, 'state': 's',
        'code_challenge': challenge, 'code_challenge_method': 'S256', 'scope': 'mcp',
        'resource': w.settings.resource})
    assert response.status_code == 400 and 'location' not in response.headers
    assert 'https://other.example/client' not in documents.fetched                # never fetched
    assert w.store.query_one('SELECT * FROM oauth_clients WHERE client_id = ?', (client_id,)) is None


async def test_a_refused_document_is_audited_by_its_url_and_reason(docs_world):
    w, documents = docs_world
    documents.served[URL] = json.dumps(document(client_secret='s')).encode()
    _, challenge = pkce()
    await w.http.get('/authorize', params={
        'response_type': 'code', 'client_id': URL, 'redirect_uri': REDIRECT, 'state': 's',
        'code_challenge': challenge, 'code_challenge_method': 'S256', 'scope': 'mcp',
        'resource': w.settings.resource})
    row = w.store.query_one("SELECT detail FROM audit_events WHERE kind = 'oauth.client_metadata_refused'")
    assert json.loads(row['detail']) == {'oauth_client': URL,
                                         'reason': 'a metadata document must not carry a client secret'}


async def test_a_metadata_document_client_cannot_ask_for_the_management_api(docs_world):
    w, _ = docs_world
    _, challenge = pkce()
    response = await w.http.get('/authorize', params={
        'response_type': 'code', 'client_id': URL, 'redirect_uri': REDIRECT, 'state': 's',
        'code_challenge': challenge, 'code_challenge_method': 'S256', 'scope': 'admin:read',
        'resource': w.settings.resource})
    assert response.status_code == 302 and 'error=invalid_scope' in response.headers['location']


async def test_a_cached_document_client_is_kept_even_if_its_row_was_evicted(docs_world):
    w, documents = docs_world
    _, challenge = pkce()
    await consent(w, URL, challenge, action='deny')               # fetched, cached and kept
    with w.store.transaction() as conn:                               # as registration's eviction would
        conn.execute('DELETE FROM oauth_clients WHERE client_id = ?', (URL,))
    verifier, challenge = pkce()
    code = _code_from(await consent(w, URL, challenge))
    assert (await exchange(w, URL, code, verifier)).status_code == 200
    assert documents.fetched == [URL]                                  # from the cache


async def test_unknown_urls_cannot_cause_unlimited_fetches_or_audit_records(docs_world, monkeypatch):
    w, documents = docs_world
    clock = [1000.0]
    # This module's clock only: the event loop needs the real one.
    monkeypatch.setattr(client_metadata, 'time', SimpleNamespace(monotonic=lambda: clock[0]))

    async def ask(client_id):
        return await w.http.get('/authorize', params={'response_type': 'code', 'client_id': client_id})

    def audited():
        return len(w.runtime.registry.audit.events('oauth.client_metadata_refused'))

    _, challenge = pkce()
    await consent(w, URL, challenge, action='deny')               # a client OmniLink keeps
    documents.fetched.clear()
    clock[0] += client_metadata.CACHE_SECONDS + 1                     # its cached document has expired
    for i in range(client_metadata.MAX_FETCHES + 15):
        assert (await ask(f'https://{HOST}/{i}')).status_code == 400
    assert len(documents.fetched) == audited() == client_metadata.MAX_FETCHES
    _, challenge = pkce()
    await consent(w, URL, challenge, action='deny')               # still served: it has its own budget
    assert documents.fetched[-1] == URL
    clock[0] += client_metadata.BUDGET_SECONDS + 1
    await ask(f'https://{HOST}/later')
    assert documents.fetched[-1] == f'https://{HOST}/later'
