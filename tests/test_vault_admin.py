"""How long the AppRole logins that vault_admin.py sets up really last.

Against OpenBao and HashiCorp Vault in development mode. The lifetime is read from what the
backend records for a login, not from the role: a limit of the mount or the system that is
lower wins without an error.
"""
from datetime import datetime

import pytest
from test_vault_backends import BINARIES, SERVER_NAME, Server, _production_module

va = _production_module()
DAY = 86400
ROLES = (('approle-omnilink', 'omnilink'), ('approle-snapshot', 'snapshot'), ('approle-monitor', 'monitor'),
         ('approle-agents', 'demo'), ('approle-services', 'job'))


@pytest.fixture(scope='module', params=sorted(BINARIES))
def configured(request, tmp_path_factory):
    server = Server(request.param, tmp_path_factory.mktemp(f'{request.param}-admin'))
    c = va.Client(f'https://{SERVER_NAME}:{server.tls_port}', str(server.ca.file), '127.0.0.1', 'root')
    server.api('POST', 'identity/mfa/method/totp', {'issuer': 'test', 'period': 30, 'algorithm': 'SHA1', 'digits': 6})
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(va.getpass, 'getpass', lambda prompt='': 'dashboard-test-password')
        va.configure_phase2(c)
    va.add_principal(c, 'agents', 'demo')
    va.add_principal(c, 'services', 'job')
    yield server, c
    server.stop()


def _lifetime(server, mount, role):
    """Of a login issued as the owner issues one."""
    base = f'auth/{mount}/role/{role}/secret-id'
    secret_id = server.api('POST', base)['data']['secret_id']
    found = server.api('POST', f'{base}/lookup', {'secret_id': secret_id})['data']
    created, expires = (datetime.fromisoformat(found[k][:19]) for k in ('creation_time', 'expiration_time'))
    return (expires - created).total_seconds()


@pytest.mark.parametrize('mount, role', ROLES)
def test_every_login_lasts_32_days_whatever_the_mount_allows(configured, mount, role):
    server, _ = configured
    assert _lifetime(server, mount, role) == pytest.approx(32 * DAY, abs=2)
    # A higher limit on the mount does not lengthen it: the role itself says 32 days.
    server.api('POST', f'sys/auth/{mount}/tune', {'max_lease_ttl': '2160h'})
    assert _lifetime(server, mount, role) == pytest.approx(32 * DAY, abs=2)


def test_a_lower_limit_is_reported_and_the_test_login_is_removed(configured, capsys):
    server, c = configured
    va.add_principal(c, 'agents', 'short')
    out = capsys.readouterr().out
    assert 'logins of short on approle-agents/ last 32 days (confirmed by the backend)' in out
    server.api('POST', 'sys/auth/approle-agents/tune', {'max_lease_ttl': '24h'})
    try:
        assert va.check_lifetime(c, 'approle-agents', 'short') == pytest.approx(DAY, abs=2)
        out = capsys.readouterr().out
        assert 'WARNING' in out and 'last 1.0 days, not 32' in out
    finally:
        server.api('POST', 'sys/auth/approle-agents/tune', {'max_lease_ttl': '768h'})
    # No login of this role is left behind.
    status, _ = c.call('LIST', 'auth/approle-agents/role/short/secret-id')
    assert status == 404


@pytest.fixture
def monitor(configured, tmp_path, monkeypatch):
    """monitor.py's full check against this backend, as its own AppRole: the problems it finds."""
    import importlib.util
    import pathlib
    server, _ = configured
    root = pathlib.Path(__file__).resolve().parents[1] / 'deploy/openbao'
    spec = importlib.util.spec_from_file_location('monitor_full_for_tests', root / 'monitor/monitor.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    base = 'auth/approle-monitor/role/monitor'
    for name, value in (('ROLE_ID', server.api('GET', f'{base}/role-id')['data']['role_id']),
                        ('SECRET_ID', server.api('POST', f'{base}/secret-id')['data']['secret_id'])):
        (tmp_path / name).write_text(value)
        monkeypatch.setenv(f'MONITOR_{name}_FILE', str(tmp_path / name))
    for name, value in (('BAO_ADDR', f'https://{SERVER_NAME}:{server.tls_port}'), ('BAO_CACERT', str(server.ca.file)),
                        ('BAO_CONNECT', '127.0.0.1'), ('BAO_SERVER_CERT', str(tmp_path / 'none'))):
        monkeypatch.setenv(name, value)

    def run():
        module.problems.clear()
        module.full(module.client())
        return list(module.problems)
    return run


def test_the_monitor_finds_no_problem_in_a_backend_as_it_is_set_up(configured, monitor):
    """Including the policies the product itself ships, whichever they are; before the
    first project, when no group exists, and after it."""
    server, c = configured
    assert c.call('LIST', 'identity/group/name')[0] == 404
    assert monitor() == []
    va.add_project(c, 'web')
    assert monitor() == []
    for level in va.LEVELS:                                         # as it was, for the other tests
        server.api('DELETE', f'identity/group/name/g-web-{level}')
        server.api('DELETE', f'sys/policies/acl/p-web-{level}')
    va.regenerate_manager(c)


@pytest.mark.parametrize('name', ['default', 'default-ceiling', 'login-agents-demo', 'omnilink-runtime'])
def test_the_monitor_reports_a_policy_in_place_widened_to_the_logins(configured, monitor, name):
    """The product's own policies too: they can be edited, and every login has ``default``."""
    server, _ = configured
    there = name in server.api('LIST', 'sys/policies/acl')['data']['keys']
    # Only HashiCorp Vault ships a default-ceiling; anyone who may write policies can add one to OpenBao.
    assert there or (name == 'default-ceiling' and server.backend == 'openbao')
    was = server.api('GET', f'sys/policies/acl/{name}')['data']['policy'] if there else ''
    server.api('PUT', f'sys/policies/acl/{name}', {
        'policy': was + '\npath "auth/approle-agents/role/demo/secret-id" { capabilities = ["update"] }\n'})
    try:
        (found,) = monitor()
        assert found.startswith(f'{name}: "auth/approle-agents/role/demo/secret-id"')
    finally:
        if there:
            server.api('PUT', f'sys/policies/acl/{name}', {'policy': was})
        else:
            server.api('DELETE', f'sys/policies/acl/{name}')
    assert monitor() == []


ISSUE = 'auth/approle-agents/role/demo/secret-id'
WRITE = '{ capabilities = ["create", "update"] }'
#: Ways to write a policy that give a login the right to issue logins, or to change policies.
SPELLINGS = {
    'plain': f'path "{ISSUE}" {WRITE}',
    'no space': f'path"{ISSUE}"{WRITE}',
    'the word in quotes': f'"path" "{ISSUE}" {WRITE}',
    'a comment between': f'path /* "sys/x" */ "{ISSUE}" {WRITE}',
    'a line comment between': f'path # {{\n"{ISSUE}" {WRITE}',
    'after a comma': f'path "sys/x" {{ capabilities = ["read"] }}, path "{ISSUE}" {WRITE}',
    'after a name': f'name = "x"\npath "{ISSUE}" {WRITE}',
    'a slash first': f'path "/{ISSUE}" {WRITE}',
    'escaped, u': f'path "{ISSUE}" {WRITE}'.replace('auth', '\\u0061uth'),
    'escaped, x': f'path "{ISSUE}" {WRITE}'.replace('auth', '\\x61uth'),
    'escaped, octal': f'path "{ISSUE}" {WRITE}'.replace('auth', '\\141uth'),
    'a glob without a slash': f'path "auth*" {WRITE}',
    'a short glob': f'path "a*" {WRITE}',
    'everything': f'path "*" {WRITE}',
    'any mount type': f'path "+/approle-agents/role/demo/secret-id" {WRITE}',
    'any mount type, glob': f'path "+/approle-agents/*" {WRITE}',
    'any of each': f'path "+/+/role/+/secret-id" {WRITE}',
    'the older way': f'path "{ISSUE}" {{ policy = "write" }}',
    'JSON': '{"path": {"%s": {"capabilities": ["update"]}}}' % ISSUE,
    'JSON, a list': '{"path": [{"%s": {"capabilities": ["update"]}}]}' % ISSUE,
    'JSON, escaped': '{"path": {"\\u0061uth/%s": {"capabilities": ["update"]}}}' % ISSUE.removeprefix('auth/'),
    'JSON, a key twice': '{"path": {"%s": {"capabilities": ["update"]}}, "path": {"sys/x": {"capabilities": ["read"]}}}'
                         % ISSUE,
    'behind a string that ends later': 'path "x${" {} # }" {} path "%s" %s' % (ISSUE, WRITE),
    'JSON, both ways': '{"path": {"sys/policies/acl/*": {"capabilities": ["read"], "policy": "write"}}}',
    'JSON, a comment after': '{"path": {"%s": {"capabilities": ["update"]}}} # x' % ISSUE,
    'policies': f'path "sys/policies/acl/*" {WRITE}',
    'policies, one': f'path "/sys/policies/acl/default" {WRITE}',
    'policies, any': f'path "sys/+/acl/default" {WRITE}',
    'policies, the older way': 'path "sys/policies/acl/*" { policy = "write" }',
    'policies, both ways': 'path "sys/policies/acl/*" { capabilities = ["read"] policy = "write" }',
    'policies, the older path': f'path "sys/policy/default" {WRITE}',
}


@pytest.mark.parametrize('form', SPELLINGS)
def test_a_policy_that_gives_too_much_is_reported_however_it_is_written(configured, form):
    """The backend itself says that the policy gives the right. The check must then report it
    under every name, and the same text is refused before it is written."""
    server, c = configured
    text = SPELLINGS[form]
    server.api('PUT', 'sys/policies/acl/spelling', {'policy': text})
    try:
        token = server.api('POST', 'auth/token/create', {'policies': ['spelling'], 'ttl': '60s'})['auth']['client_token']
        paths = [ISSUE, 'sys/policies/acl/default', 'sys/policy/default']
        given = server.api('POST', 'sys/capabilities', {'token': token, 'paths': paths})['data']
        assert any('update' in given[path] for path in paths), given
        read_back = server.api('GET', 'sys/policies/acl/spelling')['data']['policy']
    finally:
        server.api('DELETE', 'sys/policies/acl/spelling')
    for name in ('default', 'default-ceiling', 'omnilink-runtime', 'omnilink-manager', 'monitor', 'snapshot',
                 'login-agents-demo', 'p-web-ro', 'anything'):
        assert va.lint(name, text) and va.lint(name, read_back), name


@pytest.mark.parametrize('name, form', [('default', 'a glob without a slash'), ('login-agents-demo', 'JSON'),
                                        ('omnilink-runtime', 'policies'), ('snapshot', 'a short glob')])
def test_the_monitor_reports_other_spellings_in_place(configured, monitor, name, form):
    server, _ = configured
    was = server.api('GET', f'sys/policies/acl/{name}')['data']['policy']
    server.api('PUT', f'sys/policies/acl/{name}', {
        'policy': SPELLINGS[form] if form == 'JSON' else f'{was}\n{SPELLINGS[form]}\n'})
    try:
        (found,) = monitor()
        assert found.startswith(f'{name}: ')
    finally:
        server.api('PUT', f'sys/policies/acl/{name}', {'policy': was})
    assert monitor() == []


@pytest.fixture(scope='module')
def templated(configured):
    """A login whose identity has parts of a path in its metadata, and its policy."""
    server, _ = configured
    server.api('POST', 'sys/auth/templated', {'type': 'userpass'})
    accessor = server.api('GET', 'sys/auth')['data']['templated/']['accessor']
    server.api('POST', 'auth/templated/users/one', {'password': 'for-this-test', 'token_policies': ['templated']})
    entity = server.api('POST', 'identity/entity', {'name': 'templated', 'metadata': {
        'mount': 'auth/approle-agents', 'type': 'auth', 'role': 'approle-agents/role/demo', 'policies': 'sys/policies'}})
    server.api('POST', 'identity/entity-alias', {
        'name': 'one', 'canonical_id': entity['data']['id'], 'mount_accessor': accessor,
        'custom_metadata': {'mount': 'auth/approle-agents'}})
    token = server.api('POST', 'auth/templated/login/one', {'password': 'for-this-test'}, token=None)['auth']['client_token']
    yield server, accessor, token
    server.api('DELETE', 'sys/auth/templated')


@pytest.mark.parametrize('path', [
    '{{identity.entity.metadata.mount}}/role/demo/secret-id', '{{identity.entity.metadata.mount}}*',
    '{{identity.entity.metadata.type}}/approle-agents/role/demo/secret-id',
    '{{identity.entity.metadata.type}}/{{identity.entity.metadata.role}}/secret-id',
    'auth/{{identity.entity.metadata.role}}/secret-id', '/{{identity.entity.metadata.mount}}/role/+/secret-id',
    '{{identity.entity.aliases.ACCESSOR.custom_metadata.mount}}/role/demo/secret-id',
    '{{identity.entity.metadata.policies}}/acl/default'])
def test_a_template_that_can_stand_for_such_a_path_is_reported(templated, path):
    """What a template stands for is not in the policy, and it can be more than one segment:
    always on HashiCorp Vault, and on OpenBao for a policy that allows it."""
    server, accessor, token = templated
    text = 'path "%s" { capabilities = ["update"] }' % path.replace('ACCESSOR', accessor)
    allow = {'allow_slashes_in_identity_templates': True} if server.backend == 'openbao' else {}
    server.api('PUT', 'sys/policies/acl/templated', {'policy': text, **allow})
    try:
        given = server.api('POST', 'sys/capabilities', {
            'token': token, 'paths': [ISSUE, 'sys/policies/acl/default']})['data']
        assert ['update'] in (given[ISSUE], given['sys/policies/acl/default']), given
    finally:
        server.api('DELETE', 'sys/policies/acl/templated')
    for name in ('default', 'default-ceiling', 'login-agents-demo', 'p-web-ro', 'anything'):
        assert va.lint(name, text), name


def test_the_principal_marker_is_accepted_only_where_it_belongs():
    marker = va._segment('auth_approle_0123abcd', 'data')
    assert va.lint('p-web-ro', f'path "secret/{marker}/web/*" {{ capabilities = ["read"] }}') == []
    for path in (f'{marker}/web/*', f'{marker}', f'auth/{marker}/role/demo', f'sys/{marker}/acl/x', f'sys/policies/{marker}/x'):
        assert va.lint('p-web-ro', f'path "{path}" {{ capabilities = ["update"] }}'), path


def test_a_login_policy_may_hold_the_plain_lookup_of_its_own_login_and_no_other_form(configured):
    """Also for principals whose names are words that the marker stands for."""
    server, _ = configured
    for kind, ident in (('agents', 'demo'), ('agents', 'data'), ('services', 'metadata'), ('agents', 'delete-job')):
        name, own = f'login-{kind}-{ident}', f'auth/approle-{kind}/role/{ident}/secret-id/lookup'
        assert va.lint(name, va.login_policy(kind, ident)) == []
        for body in ('capabilities = ["update", "sudo"]', 'capabilities = ["update", "create"]', 'capabilities = ["read"]',
                     'policy = "sudo"', 'policy = "write"', 'capabilities = ["update"] policy = "sudo"',
                     'capabilities = ["update"] capabilities = ["sudo"]', ''):
            assert va.lint(name, f'path "{own}" {{ {body} }}'), body
        for word in ('data', 'metadata', 'delete'):
            marker = va._segment('auth_approle_0123abcd', word)
            for path in (own.replace(ident, marker), own.replace(word, marker)):
                if path != own:
                    assert va.lint(name, f'path "{path}" {{ capabilities = ["update"] }}'), path
    gateway = 'auth/approle-omnilink/role/omnilink/secret-id/lookup'
    assert va.lint('omnilink-runtime', f'path "{gateway}" {{ policy = "sudo" }}')
    for path in (f'human/{marker}/*', f'omnilink/{marker}/*', f'identity/{marker}/*', f'secret/x{marker}/web/*'):
        assert va.lint('omnilink-manager', f'path "{path}" {{ capabilities = ["read"] }}'), path


def test_the_marker_in_a_login_policy_reaches_another_login_and_is_reported(configured, monitor):
    """On the real backend: what the marker stands for is another role here."""
    server, c = configured
    for ident in ('data', 'other'):
        va.add_principal(c, 'agents', ident)
    accessor = server.api('GET', 'sys/auth')['data']['approle-agents/']['accessor']
    base = 'auth/approle-agents/role'
    role_id = server.api('GET', f'{base}/data/role-id')['data']['role_id']
    entity = server.api('GET', 'identity/entity/name/principal-data')['data']
    server.api('POST', f'identity/entity-alias/id/{entity["aliases"][0]["id"]}', {
        'name': role_id, 'canonical_id': entity['id'], 'mount_accessor': accessor,
        'custom_metadata': {'omnilink_data': 'other'}})
    was = server.api('GET', 'sys/policies/acl/login-agents-data')['data']['policy']
    server.api('PUT', 'sys/policies/acl/login-agents-data', {
        'policy': va.login_lookup('approle-agents', va._segment(accessor, 'data'))})
    try:
        secret_id = server.api('POST', f'{base}/data/secret-id')['data']['secret_id']
        token = server.api('POST', 'auth/approle-agents/login', {'role_id': role_id, 'secret_id': secret_id},
                           token=None)['auth']['client_token']
        path = f'{base}/other/secret-id/lookup'
        assert server.api('POST', 'sys/capabilities', {'token': token, 'paths': [path]})['data'][path] == ['update']
        (found,) = monitor()
        assert found.startswith('login-agents-data: ')
    finally:
        server.api('PUT', 'sys/policies/acl/login-agents-data', {'policy': was})
        va.add_principal(c, 'agents', 'data')                       # its markers, as they were
    assert monitor() == []


@pytest.mark.parametrize('name', ['monitor?x', 'with space', 'a#b', 'a%41', 'a/b', 'a+b', 'a&b=c', '\u00fcber'])
def test_the_monitor_reads_the_policy_it_names_whatever_the_name(configured, monitor, name):
    import urllib.parse
    server, _ = configured
    path = 'sys/policies/acl/' + urllib.parse.quote(name)
    server.api('PUT', path, {'policy': SPELLINGS['plain']})
    try:
        assert name in server.api('LIST', 'sys/policies/acl')['data']['keys']
        (found,) = monitor()
        assert found.startswith(f'{name}: "{ISSUE}"')
    finally:
        server.api('DELETE', path)
    assert monitor() == []


def test_a_policy_the_monitor_cannot_read_is_reported_and_hides_no_other(configured, monitor, monkeypatch):
    server, _ = configured
    for name in ('aa-first', 'zz-last'):
        server.api('PUT', f'sys/policies/acl/{name}', {'policy': SPELLINGS['plain']})
    real = va.Client.call

    def call(self, method, path, *args, **kwargs):
        if path == 'sys/policies/acl/aa-first':
            return answer
        return real(self, method, path, *args, **kwargs)
    # monitor.py loads its own copy of the tool.
    import sys
    monkeypatch.setattr(sys.modules['vault_admin'].Client, 'call', call)
    try:
        for answer in ((403, {'errors': ['permission denied']}), (200, {'data': {'name': 'other', 'policy': ''}}),
                       (200, {'data': {'name': 'aa-first'}}), (200, {})):
            first, last = monitor()
            assert first == f"policy 'aa-first': could not be read (HTTP {answer[0]})" and last.startswith('zz-last: ')
    finally:
        for name in ('aa-first', 'zz-last'):
            server.api('DELETE', f'sys/policies/acl/{name}')


@pytest.mark.parametrize('text', [
    'path "x/y" { capabilities = ["read"] } foo "z" {}', 'path "x/y" { capabilities = ["read"]', 'path "x/y',
    'path = { "x/y" = {} }', 'Path "x/y" {}', 'path <<X\nx/y\nX\n{}', 'path "x/${"y"}" {}', "path 'x/y' {}", '/* path',
    '{"path": []}', '{"path": {"x/y": []}}', '{"Path": {}}', '{"path": {}', '{' * 100000, '\ufeffpath "x/y" {}'])
def test_a_policy_that_cannot_be_read_in_full_is_reported_and_not_passed_over(text):
    for name in ('default', 'login-agents-demo', 'anything'):
        (found,) = va.lint(name, text)
        assert found.startswith(f'{name}: cannot be checked (')


def test_a_policy_that_gives_nothing_of_the_kind_is_not_reported():
    assert va.lint('default', '') == [] == va.lint('x', '# path "auth/*" { capabilities = ["update"] }\n')
    for path in ('auth/token/lookup-self', 'cubbyhole/*', 'identity/entity/id/{{identity.entity.id}}', 'sys/tools/hash/*',
                 'identity/oidc/provider/+/authorize', 'approle/x', 'au', 'sys/policies/password/x'):
        assert va.lint('default', f'path "{path}" {{ capabilities = ["update"] }}') == [], path
    for name in ('monitor', 'omnilink-manager'):                    # reading policies is not changing them
        assert va.lint(name, 'path "sys/policies/acl/*" { capabilities = ["read", "list"] }') == []
    assert va.lint('x', '{"path": {"sys/health": {"capabilities": ["read"]}}}') == []
