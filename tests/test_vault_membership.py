"""OmniLink Vault, phase 5c.0: project groups grant only principals (the design's
membership-enforcement gate, docs/openbao-phase-5c-plan.md).

Against OpenBao and HashiCorp Vault in development mode, provisioned with the real
administrator tool (deploy/openbao/scripts/vault_admin.py: add-project, add-principal,
the omnilink-manager policy). A principal in a ``g-*`` group reaches its project and
nothing else; any other entity added to the group (the gateway's runtime identity, the
dashboard user, a userpass user) gets nothing; the management session can change only
``member_entity_ids`` of ``g-*`` groups."""
import urllib.error

import pytest

from test_vault_backends import BINARIES, SERVER_NAME, Server, _production_module

va = _production_module()


@pytest.fixture(scope='module', params=sorted(BINARIES))
def world(request, tmp_path_factory):
    server = Server(request.param, tmp_path_factory.mktemp(f'{request.param}-membership'))
    server.provision()
    s = server
    s.api('POST', 'sys/mounts/human', {'type': 'kv', 'options': {'version': '2'}})
    c = va.Client(f'https://{SERVER_NAME}:{s.tls_port}', str(s.ca.file), '127.0.0.1', 'root')
    for project in ('qg', 'other'):
        va.add_project(c, project)
    for kind, ident in (('agents', 'claude-code'), ('agents', 'reader'), ('services', 'backup-job')):
        va.add_principal(c, kind, ident)
    va.add_principal(c, 'agents', 'claude-code')                       # idempotent
    s.api('POST', 'sys/auth/userpass-dashboard', {'type': 'userpass'})
    s.api('POST', 'auth/userpass-dashboard/users/owner-dashboard',
          {'password': 'm' * 24, 'token_policies': ['omnilink-manager']})
    for path, value in (('secret/data/qg/api', 'qg'), ('secret/data/other/api', 'other'),
                        ('human/data/note', 'human'), ('omnilink/data/upstreams/qg/shared', 'gw')):
        s.api('POST', path, {'data': {'token': value}})
    yield World(s, c)
    server.stop()


class World:
    def __init__(self, server, client):
        self.s, self.c = server, client

    def call(self, method, path, body=None, token='root'):
        try:
            return 200 if self.s.api(method, path, body, token=token) is not None else 200
        except urllib.error.HTTPError as exc:
            return exc.code

    def entity(self, name):
        return self.s.api('GET', f'identity/entity/name/{name}')['data']['id']

    def principal_token(self, mount, ident):
        rid = self.s.api('GET', f'auth/{mount}/role/{ident}/role-id')['data']['role_id']
        sid = self.s.api('POST', f'auth/{mount}/role/{ident}/secret-id')['data']['secret_id']
        return self.s.api('POST', f'auth/{mount}/login', {'role_id': rid, 'secret_id': sid}, token=None)['auth'][
            'client_token']

    def manager(self):
        return self.s.api('POST', 'auth/userpass-dashboard/login/owner-dashboard', {'password': 'm' * 24},
                          token=None)['auth']['client_token']

    def gateway(self):
        role_id, secret_id = self.s.approle_files()
        return self.s.api('POST', 'auth/approle-omnilink/login', {
            'role_id': open(role_id).read().strip(), 'secret_id': open(secret_id).read().strip()}, token=None)[
            'auth']['client_token']

    def members(self, group, entities, token):
        return self.call('POST', f'identity/group/name/{group}', {'member_entity_ids': entities}, token=token)


def test_a_principal_reaches_its_project_only(world):
    w = world
    m = w.manager()
    assert w.members('g-qg-rw', [w.entity('principal-claude-code'), w.entity('principal-backup-job')], m) == 200
    assert w.members('g-qg-ro', [w.entity('principal-reader')], m) == 200
    agent, service, reader = (w.principal_token('approle-agents', 'claude-code'),
                              w.principal_token('approle-services', 'backup-job'),
                              w.principal_token('approle-agents', 'reader'))
    for token in (agent, service):
        assert w.call('GET', 'secret/data/qg/api', token=token) == 200
        assert w.call('POST', 'secret/data/qg/new', {'data': {'token': 'v'}}, token=token) == 200
        for method, path in (('GET', 'secret/data/other/api'), ('GET', 'human/data/note'),
                             ('GET', 'omnilink/data/upstreams/qg/shared'), ('GET', 'sys/policies/acl/admin'),
                             ('LIST', 'auth/approle-agents/role'), ('LIST', 'identity/group/name')):
            assert w.call(method, path, token=token) == 403, (method, path)
    # Read-only: list and read metadata and values, never write; nobody destroys or undeletes.
    assert w.call('GET', 'secret/data/qg/api', token=reader) == 200
    assert w.call('LIST', 'secret/metadata/qg', token=reader) == 200
    assert w.call('GET', 'secret/metadata/qg/api', token=reader) == 200
    assert w.call('POST', 'secret/data/qg/api', {'data': {'token': 'x'}}, token=reader) == 403
    for token in (agent, reader):
        for method, path, body in (('PUT', 'secret/destroy/qg/api', {'versions': [1]}),
                                   ('POST', 'secret/undelete/qg/api', {'versions': [1]}),
                                   ('DELETE', 'secret/metadata/qg/api', None),
                                   ('DELETE', 'secret/data/qg/api', None)):
            assert w.call(method, path, body, token=token) == 403, (method, path)


def test_any_other_entity_in_a_project_group_gets_nothing(world):
    """Prevention, not detection: the management session can add a non-principal entity
    to a g-* group, but the project policy does not apply to it."""
    w = world
    m = w.manager()
    gateway = w.gateway()
    gateway_entity = w.s.api('GET', 'auth/token/lookup-self', token=gateway)['data']['entity_id']
    manager_entity = w.s.api('GET', 'auth/token/lookup-self', token=m)['data']['entity_id']
    principal = w.entity('principal-claude-code')
    assert w.members('g-qg-rwd', [principal, gateway_entity, manager_entity], m) == 200
    # (The management identity's own policy already covers every project, for Reveal,
    # so the group gives it nothing either; the gateway's runtime identity is the case.)
    assert w.call('GET', 'secret/data/qg/api', token=w.gateway()) == 403    # in g-qg-rwd, still nothing
    assert w.call('POST', 'secret/data/qg/x', {'data': {'token': 'v'}}, token=w.gateway()) == 403
    assert w.call('LIST', 'secret/metadata/qg', token=w.gateway()) == 403
    w.members('g-qg-rwd', [], m)


def test_the_management_session_can_change_only_group_members(world):
    w = world
    m = w.manager()
    principal = w.entity('principal-claude-code')
    group_id = w.s.api('GET', 'identity/group/name/g-qg-ro')['data']['id']
    for method, path, body in (
            ('POST', 'identity/group/name/g-qg-ro', {'policies': ['p-qg-rwd']}),
            ('POST', 'identity/group/name/g-qg-ro', {'policies': 'p-qg-ro,admin'}),
            ('POST', 'identity/group/name/g-qg-ro', {'member_group_ids': [group_id]}),
            ('POST', 'identity/group/name/admins', {'member_entity_ids': [principal]}),
            ('POST', 'identity/group', {'name': 'g-new', 'policies': ['p-qg-rw']}),
            ('PUT', 'sys/policies/acl/p-qg-ro', {'policy': 'path "*" { capabilities = ["sudo"] }'}),
            ('POST', 'auth/approle-agents/role/claude-code', {'token_policies': ['p-qg-rwd']}),
            ('POST', f'identity/entity/id/{principal}', {'policies': ['p-other-rwd']})):
        assert w.call(method, path, body, token=m) == 403, (method, path, body)
    assert w.s.api('GET', 'identity/group/name/g-qg-ro')['data']['policies'] == ['p-qg-ro']


def test_only_the_administrator_marks_a_principal(world):
    """The marker the project policies require is an alias's custom metadata: neither
    the management session nor a principal can write it or create a marked alias."""
    w = world
    m = w.manager()
    agent = w.principal_token('approle-agents', 'claude-code')
    gateway_entity = w.s.api('GET', 'auth/token/lookup-self', token=w.gateway())['data']['entity_id']
    accessor = va.principal_accessors(w.c)[0]
    alias = w.s.api('GET', f'identity/entity/id/{w.entity("principal-claude-code")}')['data']['aliases'][0]['id']
    for token in (m, agent):
        assert w.call('POST', 'identity/entity-alias', {'name': 'forged', 'canonical_id': gateway_entity,
                                                        'mount_accessor': accessor,
                                                        'custom_metadata': {'omnilink_data': 'data'}},
                      token=token) == 403
        assert w.call('POST', f'identity/entity-alias/id/{alias}', {'custom_metadata': {}}, token=token) == 403
    marked = w.s.api('GET', f'identity/entity-alias/id/{alias}')['data']['custom_metadata']
    assert marked == {'omnilink_data': 'data', 'omnilink_metadata': 'metadata', 'omnilink_delete': 'delete'}


def test_the_project_policies_pass_the_lint(world):
    for project in ('qg', 'other'):
        for level in va.LEVELS:
            text = world.s.api('GET', f'sys/policies/acl/p-{project}-{level}')['data']['policy']
            assert va.lint(f'p-{project}-{level}', text) == []
            assert 'secret/data/' not in text                         # every KV path is principal-only
    assert va.lint('x', 'path "secret/{{identity.entity.id}}/qg/*" { capabilities = ["read"] }')


def test_group_writes_are_counted_one_each_and_cannot_be_conditional(world):
    """What the Access page's membership sync relies on (5c.4 review 2, P2-02): a group
    read carries ``modify_index``, which every write to the group raises by exactly one,
    through the management session too; and the backend offers no compare-and-set (a
    ``cas`` field is ignored, the write happens). So a write by anyone else between the
    sync's read and its write shows as a second write, and is reported."""
    w = world
    token, mine = w.manager(), w.entity('principal-claude-code')
    group = lambda: w.s.api('GET', 'identity/group/name/g-other-ro', token=token)['data']
    first = group()['modify_index']
    assert isinstance(first, int)
    assert w.members('g-other-ro', [mine], token) == 200
    assert group()['modify_index'] == first + 1
    assert w.members('g-other-ro', [mine], token) == 200                  # the same list is still a write
    assert group()['modify_index'] == first + 2
    # The management policy allows member_entity_ids alone: a cas field is refused.
    assert w.call('POST', 'identity/group/name/g-other-ro', {'member_entity_ids': [], 'cas': first},
                  token=token) == 403
    assert group()['modify_index'] == first + 2
    # With every permission, a stale cas is ignored and the write happens anyway.
    assert w.call('POST', 'identity/group/name/g-other-ro', {'member_entity_ids': [], 'cas': first}) == 200
    assert group()['member_entity_ids'] in (None, []) and group()['modify_index'] == first + 3
