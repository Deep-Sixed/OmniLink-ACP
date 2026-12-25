"""OmniLink Vault, phase 5c.4: the Access page's API, held operations in the
management API, and g-* group membership (docs/openbao-phase-5c-plan.md "5c.4").

Against OpenBao and HashiCorp Vault in development mode, provisioned as in
test_vault_management: the production management policy and a TOTP dashboard user.
For membership, also vault_admin's projects (qg, other) and the principal
``claude-code`` (OmniLink's ``alice``, ``--backend-name claude-code``).
"""
import json

from test_vault_backends import SERVER_NAME, _production_module
from test_vault_management import backend, plane  # noqa: F401  (the module-scoped backend fixture)

from omnilink.secrets_api import Access, needed_levels, shared

va = _production_module()


async def put(p, path, body, who='admin'):
    return await p.http.put('/api/v1' + path, content=json.dumps(body).encode(),
                            headers={**p.headers(who), 'Content-Type': 'application/json'})


async def get(p, path, who='admin', session=None):
    return await p.http.get('/api/v1' + path, headers=p.headers(who, session))


def identity(p, principal='alice', backend_name=None):
    Access(p.runtime.store, p.runtime.registry).set_identity(
        principal, 'approle-agents', 'role-id-' + principal, 'secret-id-' + principal, set_by='test',
        backend_name=backend_name)


def test_needed_levels():
    assert needed_levels([{'prefix': 'secret/qg/', 'operations': ['read']},
                          {'prefix': 'secret/qg/x/', 'operations': ['list', 'write']},
                          {'prefix': 'secret/o/', 'operations': ['delete']},
                          {'prefix': 'secret/r/', 'operations': ['list']}]) == {'qg': 'rw', 'o': 'rwd', 'r': 'ro'}


async def test_the_access_page_changes_grants_names_limits_and_the_kill_switch(backend, tmp_path):  # noqa: F811
    async with plane(tmp_path, backend.config(backend.owner), registry=True) as p:
        identity(p)
        grant = {'principal': 'alice', 'prefix': 'secret/qg/', 'operations': ['read', 'write'],
                 'approval': 'writes', 'public_route': True}
        # Viewers and clients change nothing.
        assert (await put(p, '/vault/access/grants', grant, 'viewer')).status_code == 403
        assert (await put(p, '/vault/access/grants', grant, 'client')).status_code == 401
        done = await put(p, '/vault/access/grants', grant)
        assert done.status_code == 200, done.text
        for bad in ({**grant, 'operations': ['read', 'destroy']}, {**grant, 'prefix': 'omnilink/x/'},
                    {**grant, 'approval': 'sometimes'}, {**grant, 'public_route': 'yes'},
                    {**grant, 'principal': "mallory'); --"}, {**grant, 'extra': 1}):
            refused = await put(p, '/vault/access/grants', bad)
            assert refused.status_code == 400, bad
            assert 'mallory' not in refused.text
        assert (await put(p, '/vault/access/names', {'name': 'QG_API', 'target': 'secret/qg/api#token'})
                ).status_code == 200
        assert (await put(p, '/vault/access/limits', {'principal': 'alice', 'reads_per_hour': 5,
                                                      'writes_per_hour': 1})).status_code == 200
        assert (await put(p, '/vault/access/limits', {'principal': 'alice', 'reads_per_hour': '5',
                                                      'writes_per_hour': 1})).status_code == 400
        view = (await get(p, '/vault/access')).json()
        (alice,) = view['principals']
        assert alice['principal'] == 'alice' and alice['identity'] == {
            'mount': 'approle-agents', 'suspended': False, 'backend_name': 'alice'}
        assert alice['limits'] == {'reads_per_hour': 5, 'writes_per_hour': 1}
        assert alice['grants'] == [{'prefix': 'secret/qg/', 'operations': ['read', 'write'], 'approval': 'writes',
                                    'public_route': True}]
        assert alice['levels'] == {'qg': 'rw'} and alice['held'] == 0 and alice['last_use'] is None
        assert view['names'] == [{'name': 'QG_API', 'target': 'secret/qg/api#token'}]
        assert view['suspended'] is False
        assert 'role-id-alice' not in json.dumps(view) and 'secret-id-alice' not in json.dumps(view)
        assert (await get(p, '/vault/access', 'viewer')).status_code == 403

        # Suspension, the kill switch and resuming: revoke to stop, approve to resume.
        assert (await p.post('/vault/access/suspend', {'principal': 'alice'}, who='viewer')).status_code == 403
        assert (await p.post('/vault/access/suspend', {'principal': 'alice'})).status_code == 200
        assert (await p.post('/vault/access/suspend', {'principal': None})).status_code == 200
        view = (await get(p, '/vault/access')).json()
        assert view['suspended'] is True and view['principals'][0]['identity']['suspended'] is True
        for who in ('alice', None):
            assert (await p.post('/vault/access/resume', {'principal': who})).status_code == 200
        assert (await get(p, '/vault/access')).json()['suspended'] is False
        assert (await p.post('/vault/access/grants/revoke', {'principal': 'alice', 'prefix': 'secret/qg/'})
                ).status_code == 200
        assert (await p.post('/vault/access/names/remove', {'name': 'QG_API'})).status_code == 200
        assert (await p.post('/vault/access/names/remove', {'name': 'QG_API'})).status_code == 400

        # Every change is authorized and audited with its administrator.
        actions = [a['action'] for a in p.audit('admin.change') if a.get('action', '').startswith('vault.')]
        assert actions == ['vault.grant', 'vault.name', 'vault.limits', 'vault.suspend', 'vault.suspend',
                           'vault.resume', 'vault.resume', 'vault.revoke', 'vault.unname']
        changed = p.audit('vault.access_changed')
        assert len(changed) == 10 and all(c.get('admin_id') == 'root' for c in changed[1:])   # [0]: offline
    # File mode: the Vault tab is read-only.
    async with plane(tmp_path / 'file', backend.config(backend.owner)) as p:
        identity(p)
        refused = await put(p, '/vault/access/grants', {'principal': 'alice', 'prefix': 'secret/qg/',
                                                        'operations': ['read']})
        assert refused.status_code == 409
        assert (await get(p, '/vault/access')).status_code == 200


async def test_held_operations_are_listed_and_decided_exactly_as_shown(backend, tmp_path):  # noqa: F811
    async with plane(tmp_path, backend.config(backend.owner), registry=True) as p:
        identity(p)
        approvals = shared(p.runtime).approvals
        mac = approvals.mac('the value')        # bound under this database's key
        entry = approvals.hold('alice', 'write', 'secret/qg/api#token', cas=1, mac=mac, interface='cli',
                               route='private')
        listed = (await get(p, '/vault/approvals', 'viewer')).json()['entries']
        (shown,) = listed
        assert shown['id'] == entry and shown['binds_value'] is True and 'value_mac' not in shown
        assert mac not in json.dumps(listed)
        assert (await get(p, '/vault/access')).json()['principals'][0]['held'] == 1
        body = {'id': entry, 'decision': 'approve', 'review': shown['review']}
        assert (await p.post('/vault/approvals/decide', body, who='viewer')).status_code == 403
        wrong = await p.post('/vault/approvals/decide', {**body, 'review': '0' * 64})
        assert wrong.status_code == 409 and 'review token' in wrong.json()['error']
        done = await p.post('/vault/approvals/decide', body)
        assert done.status_code == 200 and done.json()['state'] == 'approved'
        again = await p.post('/vault/approvals/decide', body)
        assert again.status_code == 409
        assert approvals.approved('alice', 'write', 'secret/qg/api#token', cas=1, mac=mac) == entry
        decided = p.audit('vault.approval_decided')
        assert decided[-1]['admin_id'] == 'root' and decided[-1]['vault_approval'] == entry
        assert any(a.get('action') == 'vault.approval' for a in p.audit('admin.change'))
        other = approvals.hold('alice', 'delete', 'secret/qg/api#token', interface='cli', route='private')
        denied = await p.post('/vault/approvals/decide', {'id': other, 'decision': 'deny'})
        assert denied.status_code == 200 and denied.json()['state'] == 'denied'
        assert (await get(p, '/vault/approvals')).json()['entries'] == []


async def test_group_membership_is_read_and_synced_through_the_management_session(backend, tmp_path):  # noqa: F811
    s = backend.server
    c = va.Client(f'https://{SERVER_NAME}:{s.tls_port}', str(s.ca.file), '127.0.0.1', 'root')
    for project in ('qg', 'other'):
        va.add_project(c, project)
    va.add_principal(c, 'agents', 'claude-code')
    s.api('PUT', 'sys/policies/acl/omnilink-manager', {'policy': va.manager_policy(['qg', 'other'])})
    entity = s.api('GET', 'identity/entity/name/principal-claude-code')['data']['id']
    # Drift to start with: in g-other-rwd, which no grant needs.
    s.api('POST', 'identity/group/name/g-other-rwd', {'member_entity_ids': [entity]})
    async with plane(tmp_path, backend.config(backend.owner), registry=True) as p:
        identity(p, backend_name='claude-code')
        access = Access(p.runtime.store, p.runtime.registry)
        access.grant('alice', 'secret/qg/', ['read', 'write'], created_by='test')
        access.grant('alice', 'secret/other/x/', ['list'], created_by='test')
        # No management session: nothing is read.
        assert (await get(p, '/vault/access/membership?principal=alice')).json() == {'error': 'no_session'}
        session = (await p.sign_in(backend.owner)).json()['session']
        view = (await get(p, '/vault/access/membership?principal=alice', session=session)).json()
        assert view['drift'] is True
        assert view['projects']['qg'] == {'needed': 'rw', 'member_of': [], 'no_group': [], 'drift': True}
        assert view['projects']['other'] == {'needed': 'ro', 'member_of': ['rwd'], 'no_group': [], 'drift': True}
        assert (await p.post('/vault/access/membership/sync', {'principal': 'alice'}, who='viewer',
                             session=session)).status_code == 403
        synced = await p.post('/vault/access/membership/sync', {'principal': 'alice'}, session=session)
        assert synced.status_code == 200, synced.text
        assert sorted(synced.json()['changed']) == ['g-other-ro', 'g-other-rwd', 'g-qg-rw']
        members = lambda g: s.api('GET', f'identity/group/name/{g}')['data'].get('member_entity_ids') or []
        assert entity in members('g-qg-rw') and entity in members('g-other-ro')
        assert entity not in members('g-other-rwd') and entity not in members('g-qg-rwd')
        # The groups' policies are untouched: only members changed.
        assert s.api('GET', 'identity/group/name/g-qg-rw')['data']['policies'] == ['p-qg-rw']
        view = (await get(p, '/vault/access/membership?principal=alice', session=session)).json()
        assert view['drift'] is False and view['other_groups'] == 0
        assert p.audit('vault.membership_synced')[-1]['admin_id'] == 'root'
        # Revoking every qg grant: the next sync takes it out of qg.
        access.revoke('alice', 'secret/qg/')
        synced = await p.post('/vault/access/membership/sync', {'principal': 'alice'}, session=session)
        assert synced.json()['changed'] == ['g-qg-rw']
        assert entity not in members('g-qg-rw')
        # A principal without its backend entity, or without an identity.
        identity(p, 'bob', backend_name='no-such-one')
        assert (await get(p, '/vault/access/membership?principal=bob', session=session)).json() == \
            {'error': 'no_entity'}
        assert (await get(p, '/vault/access/membership?principal=nobody', session=session)).status_code == 404
