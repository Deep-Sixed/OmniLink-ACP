"""OmniLink Vault, phase 5b.2: the Secrets page's API (docs/openbao-phase-5b-plan.md).

Against OpenBao and HashiCorp Vault in development mode, provisioned as in
test_vault_management (the production management policy for project ``qg``, the
dashboard user's limits, TOTP enforced, check-and-set required on ``secret/`` and
``human/``).
"""
import json
import logging

import pytest

from test_vault_management import PASSWORD, backend, plane  # noqa: F401  (the module-scoped backend fixture)

VALUE = 'dashboard-written-secret-value'


def config(backend, user, **management):  # noqa: F811
    return backend.config(user, projects=['qg'], **management)


async def signed_in(p, user):
    sid = (await p.sign_in(user)).json()['session']
    return sid


def body(path, **extra):
    return {'mount': 'secret', 'project': 'qg', 'path': path, **extra}


async def listing(p, sid, mount='secret', project='qg'):
    query = f'?mount={mount}' + (f'&project={project}' if project else '')
    return await p.http.get('/api/v1/vault/secrets' + query, headers=p.headers(session=sid))


async def test_the_listing_shows_metadata_never_values(backend, tmp_path):  # noqa: F811
    user = backend.user('lister')
    s = backend.server
    s.api('POST', 'secret/data/qg/app/api', {'options': {'cas': 0}, 'data': {'token': 'cli-written-1'}})
    s.api('POST', 'secret/data/qg/db', {'options': {'cas': 0}, 'data': {'token': 'cli-written-2'}})
    s.api('POST', 'human/data/note', {'options': {'cas': 0}, 'data': {'token': 'human-only'}})
    async with plane(tmp_path, config(backend, user)) as p:
        sid = await signed_in(p, user)
        status = (await p.status(session=sid)).json()
        assert status['projects'] == ['qg'] and status['reveal'] is True
        response = await listing(p, sid)
        assert response.status_code == 200, response.text
        entries = {e['path']: e for e in response.json()['entries']}
        assert {'app/api', 'db'} <= set(entries)
        assert entries['db']['version'] == 1 and entries['db']['updated'] and entries['db']['deleted'] is False
        assert entries['db']['written_by'] is None                        # written outside the dashboard
        human = await listing(p, sid, mount='human', project=None)
        assert 'note' in {e['path'] for e in human.json()['entries']}
        assert 'cli-written' not in response.text + human.text and 'human-only' not in human.text
        # Arbitrary paths and other projects are refused before any backend call.
        for query in ('?mount=secret&project=nexus', '?mount=omnilink', '?mount=sys', '?mount=secret'):
            refused = await p.http.get('/api/v1/vault/secrets' + query, headers=p.headers(session=sid))
            assert refused.status_code == 400 and refused.json() == {'error': 'invalid'}, query
        # Without a session, as a viewer, or as a client: refused.
        assert (await listing(p, None)).json() == {'error': 'no_session'}
        viewer = await p.http.get('/api/v1/vault/secrets?mount=secret&project=qg', headers=p.headers('viewer'))
        assert viewer.status_code == 403


async def test_writes_use_check_and_set_and_are_audited_without_values(backend, tmp_path, caplog):  # noqa: F811
    caplog.set_level(logging.DEBUG)
    user = backend.user('writer')
    async with plane(tmp_path, config(backend, user), registry=True) as p:
        sid = await signed_in(p, user)
        created = await p.post('/vault/secrets/write', body('written/new', value=VALUE, cas=0), session=sid)
        assert created.status_code == 200, created.text
        assert created.json() == {'version': 1, 'field': 'token'}
        assert backend.server.api('GET', 'secret/data/qg/written/new')['data']['data'] == {'token': VALUE}
        again = await p.post('/vault/secrets/write', body('written/new', value=VALUE + '-2', cas=1), session=sid)
        assert again.json() == {'version': 2, 'field': 'token'}
        stale = await p.post('/vault/secrets/write', body('written/new', value='lost', cas=1), session=sid)
        assert stale.status_code == 409 and stale.json() == {'error': 'cas_mismatch'}
        exists = await p.post('/vault/secrets/write', body('written/new', value='lost', cas=0), session=sid)
        assert exists.json() == {'error': 'cas_mismatch'}                 # cas 0 never overwrites
        entry = next(e for e in (await listing(p, sid)).json()['entries'] if e['path'] == 'written/new')
        assert entry['version'] == 2 and entry['written_by'] == 'root'
        audited = p.audit('vault.secret_written')
        assert [(a['vault_mount'], a['vault_path'], a['vault_version']) for a in audited] == [
            ('secret', 'qg/written/new', 1), ('secret', 'qg/written/new', 2)]
        text = json.dumps([dict(r) for r in p.runtime.store.query('SELECT * FROM audit_events')]) + \
            ' '.join(r.getMessage() for r in caplog.records)
        assert VALUE not in text and PASSWORD not in text
        for bad in (body('x', value='', cas=0), body('x', value='a\nb', cas=0), body('x', value='v', cas=-1),
                    body('../x', value='v', cas=0), body('x', value='v', cas=0, field='no/slash'),
                    {**body('x', value='v', cas=0), 'project': 'nexus'}):
            assert (await p.post('/vault/secrets/write', bad, session=sid)).status_code == 400, bad


async def test_a_secret_with_more_than_one_field_is_never_written_or_revealed(backend, tmp_path):  # noqa: F811
    user = backend.user('multi')
    backend.server.api('POST', 'secret/data/qg/multi', {'options': {'cas': 0}, 'data': {'user': 'u', 'pass': 'p'}})
    async with plane(tmp_path, config(backend, user), registry=True) as p:
        sid = await signed_in(p, user)
        write = await p.post('/vault/secrets/write', body('multi', value='v', cas=1), session=sid)
        reveal = await p.post('/vault/secrets/reveal', body('multi'), session=sid)
        for response in (write, reveal):
            assert response.status_code == 409 and response.json() == {'error': 'multi_field'}
        assert backend.server.api('GET', 'secret/data/qg/multi')['data']['data'] == {'user': 'u', 'pass': 'p'}


async def test_reveal_shows_one_value_audited_and_limited(backend, tmp_path):  # noqa: F811
    user = backend.user('revealer')
    backend.server.api('POST', 'secret/data/qg/shown', {'options': {'cas': 0}, 'data': {'token': VALUE}})
    async with plane(tmp_path, config(backend, user)) as p:                # Reveal is a read: file mode too
        sid = await signed_in(p, user)
        p.manager().reveal_max = 2
        shown = await p.post('/vault/secrets/reveal', body('shown'), session=sid)
        assert shown.status_code == 200 and shown.json() == {'value': VALUE, 'field': 'token', 'version': 1,
                                                             'hide_after': 30}
        assert shown.headers['cache-control'] == 'no-store'
        assert (await p.post('/vault/secrets/reveal', body('shown'), session=sid)).status_code == 200
        limited = await p.post('/vault/secrets/reveal', body('shown'), session=sid)
        assert limited.status_code == 429 and limited.json() == {'error': 'rate_limited'}
        assert [a['vault_path'] for a in p.audit('vault.secret_revealed')] == ['qg/shown', 'qg/shown']
        assert VALUE not in json.dumps([dict(r) for r in p.runtime.store.query('SELECT * FROM audit_events')])
    async with plane(tmp_path / 'off', config(backend, user, reveal=False)) as p:
        sid = await signed_in(p, user)
        off = await p.post('/vault/secrets/reveal', body('shown'), session=sid)
        assert off.status_code == 403 and off.json() == {'error': 'reveal_off'}


async def test_writes_and_reveal_need_a_fresh_login(backend, tmp_path):  # noqa: F811
    user = backend.user('stale-login')
    backend.server.api('POST', 'secret/data/qg/fresh', {'options': {'cas': 0}, 'data': {'token': VALUE}})
    async with plane(tmp_path, config(backend, user), registry=True) as p:
        sid = await signed_in(p, user)
        p.manager().step_up = 0.0                                          # the 5 minutes have passed
        for path, payload in (('/vault/secrets/write', body('fresh', value='v', cas=1)),
                              ('/vault/secrets/reveal', body('fresh')), ('/vault/secrets/delete', body('fresh'))):
            response = await p.post(path, payload, session=sid)
            assert response.status_code == 403 and response.json() == {'error': 'step_up'}, path
        assert (await listing(p, sid)).status_code == 200                  # reads need any live session


async def test_soft_delete_and_file_mode(backend, tmp_path):  # noqa: F811
    user = backend.user('deleter')
    backend.server.api('POST', 'secret/data/qg/gone', {'options': {'cas': 0}, 'data': {'token': VALUE}})
    async with plane(tmp_path, config(backend, user), registry=True) as p:
        sid = await signed_in(p, user)
        deleted = await p.post('/vault/secrets/delete', body('gone'), session=sid)
        assert deleted.json() == {'deleted': True, 'version': 1}
        entry = next(e for e in (await listing(p, sid)).json()['entries'] if e['path'] == 'gone')
        assert entry['deleted'] is True
        missing = await p.post('/vault/secrets/delete', body('never-written'), session=sid)
        assert missing.status_code == 404 and missing.json() == {'error': 'not_found'}
        assert p.audit('vault.secret_deleted')[0]['vault_path'] == 'qg/gone'
    async with plane(tmp_path / 'file', config(backend, user)) as p:      # file mode: read-only, as the design says
        sid = await signed_in(p, user)
        for path, payload in (('/vault/secrets/write', body('x', value='v', cas=0)),
                              ('/vault/secrets/delete', body('gone'))):
            response = await p.post(path, payload, session=sid)
            assert response.status_code == 409 and response.json() == {'error': 'read_only'}


async def test_the_management_token_cannot_reach_beyond_its_policy(backend, tmp_path):  # noqa: F811
    """Defense in depth below OmniLink's own checks: the backend refuses the management
    session's token on policies, other projects and the gateway's mount."""
    user = backend.user('bounded')
    async with plane(tmp_path, config(backend, user)) as p:
        sid = await signed_in(p, user)
        token = p.token_of(sid)
        s = backend.server
        for method, path, payload in (
                ('PUT', 'sys/policies/acl/escalate', {'policy': 'path "*" { capabilities = ["sudo"] }'}),
                ('POST', 'secret/data/nexus/x', {'options': {'cas': 0}, 'data': {'token': 'v'}}),
                ('GET', 'omnilink/data/upstreams/qg/shared', None),
                ('POST', 'auth/userpass-dashboard/users/owner-dashboard', {'token_policies': ['root']})):
            with pytest.raises(Exception) as refused:
                s.api(method, path, payload, token=token)
            assert getattr(refused.value, 'code', None) == 403, (method, path)
