"""Phase 5a-1: built-in guardrail policies.

Through the real dispatcher and synthetic adapters: rate limits, argument
constraints and redaction; targets (capabilities, upstream-wide, principals,
groups); mandatory policies failing closed; that no policy can ever widen a grant;
and both ways to administer them (the configuration file and the management API)."""
import json

import pytest

from omnilink.core import guardrails as g
from omnilink.core.dispatch import Denied
from omnilink.core.guardrails import GuardrailError, Guardrails, RateLimiter, parse_policy

from core_fixtures import World

ECHO = 'fakeunary:uni/echo'
TYPED = 'fakeunary:uni/typed'


@pytest.fixture
def world(tmp_path):
    w = World(tmp_path / 'g.db')
    w.dispatcher.hooks = Guardrails(w.store, w.dispatcher.hooks)
    w.allow('alice', ECHO)
    w.allow('bob', ECHO)
    try:
        yield w
    finally:
        w.close()


def install(w, *entries):
    with w.store.transaction() as conn:
        for entry in entries:
            g.put(conn, w.reg.audit, parse_policy(entry), 'api')


# -- definitions ---------------------------------------------------------------------------------------------

def test_policies_are_strictly_validated():
    base = {'name': 'p', 'capabilities': ['*']}
    for bad, message in (({**base, 'kind': 'shell'}, 'kind must be'),
                         ({**base, 'kind': 'rate_limit', 'limit': 0, 'window_seconds': 1}, 'limit'),
                         ({**base, 'kind': 'rate_limit', 'limit': 1, 'window_seconds': 1, 'per': 'ip'}, 'per must'),
                         ({**base, 'kind': 'argument', 'argument': 'q', 'deny': ['x']}, 'JSON pointer'),
                         ({**base, 'kind': 'argument', 'argument': '/q'}, 'needs deny'),
                         ({**base, 'kind': 'argument', 'argument': '/q', 'regex': '.*'}, 'unknown fields'),
                         ({**base, 'kind': 'redact', 'detectors': ['ssn']}, 'detectors must be'),
                         ({**base, 'kind': 'redact', 'literals': ['short']}, 'at least 8'),
                         ({**base, 'kind': 'redact'}, 'needs detectors'),
                         ({**base, 'kind': 'redact', 'detectors': ['jwt'], 'mandatory': 'yes'}, 'mandatory'),
                         ({'name': 'Bad', 'kind': 'redact', 'capabilities': ['*'], 'detectors': ['jwt']}, 'name'),
                         ({'name': 'p', 'kind': 'redact', 'detectors': ['jwt']}, 'capabilities'),
                         ({'name': 'p', 'kind': 'redact', 'detectors': ['jwt'], 'capabilities': ['nope']},
                          'capabilities must be'),
                         ({**base, 'kind': 'redact', 'detectors': ['jwt'], 'principals': ['Alice']}, 'principals')):
        with pytest.raises(GuardrailError, match=message):
            parse_policy(bad)
    with pytest.raises(GuardrailError, match='unique'):
        g.parse_policies([{**base, 'kind': 'redact', 'detectors': ['jwt']}] * 2)
    policy = parse_policy({**base, 'kind': 'redact', 'detectors': ['jwt']})
    assert policy.mandatory is True and policy.settings['replacement'] == '[redacted]'


# -- the three kinds --------------------------------------------------------------------------------------------

async def test_rate_limits_count_per_principal_and_capability(world):
    install(world, {'name': 'slow', 'kind': 'rate_limit', 'capabilities': [ECHO], 'limit': 2, 'window_seconds': 60})
    for _ in range(2):
        await world.dispatcher.call('alice', ECHO, {'q': 'x'})
    with pytest.raises(Denied, match='policy:slow'):
        await world.dispatcher.call('alice', ECHO, {'q': 'x'})
    await world.dispatcher.call('bob', ECHO, {'q': 'x'})           # a separate counter
    assert len(world.unary.calls) == 3


def test_the_rate_limiter_slides_and_stays_bounded():
    now = [0.0]
    limiter = RateLimiter(clock=lambda: now[0])
    assert [limiter.admit(('k',), 2, 10) for _ in range(3)] == [True, True, False]
    now[0] = 10.5
    assert limiter.admit(('k',), 2, 10)
    for i in range(g.MAX_KEYS + 50):
        limiter.admit(('key', i), 1, 10)
    assert len(limiter._windows) <= g.MAX_KEYS


async def test_argument_constraints_deny_before_anything_is_sent(world):
    install(world, {'name': 'no-etc', 'kind': 'argument', 'capabilities': ['fakeunary:uni/*'], 'argument': '/q',
                    'deny': ['/etc/*', '*..*'], 'max_length': 20},
            {'name': 'docs-only', 'kind': 'argument', 'capabilities': [ECHO], 'argument': '/q',
             'allow': ['docs/*', 'DOCS/*'], 'principals': ['bob']})
    await world.dispatcher.call('alice', ECHO, {'q': 'anything'})
    for q in ('/etc/passwd', 'a/../b', 'x' * 21):
        with pytest.raises(Denied, match='policy:no-etc'):
            await world.dispatcher.call('alice', ECHO, {'q': q})
    # A list of strings is checked element by element.
    policy = parse_policy({'name': 'p', 'kind': 'argument', 'capabilities': ['*'], 'argument': '/q', 'deny': ['/etc/*']})
    assert g.check_argument(policy, {'q': ['ok', '/etc/shadow']}) == 'the argument matches a denied pattern'
    assert g.check_argument(policy, {'q': ['ok', 'fine']}) is None
    await world.dispatcher.call('bob', ECHO, {'q': 'docs/readme'})
    with pytest.raises(Denied, match='policy:docs-only'):
        await world.dispatcher.call('bob', ECHO, {'q': 'src/main.py'})
    allow = parse_policy({'name': 'p', 'kind': 'argument', 'capabilities': ['*'], 'argument': '/q', 'allow': ['*']})
    assert g.check_argument(allow, {'q': 7}) == 'the argument is not text'
    assert [c.arguments['q'] for c in world.unary.calls] == ['anything', 'docs/readme']


async def test_redaction_rewrites_what_callers_see(world):
    install(world, {'name': 'secrets', 'kind': 'redact', 'capabilities': ['*'],
                    'detectors': ['aws_access_key', 'jwt', 'private_key', 'bearer'], 'literals': ['hunter2-internal']})
    key = '-----BEGIN RSA PRIVATE KEY-----\nMIIEow' + 'A' * 64 + '\n-----END RSA PRIVATE KEY-----'
    jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'
    text = f'id AKIAIOSFODNN7EXAMPLE token {jwt} auth Bearer abcdefghijklmnop1234 pw hunter2-internal {key}'
    result = await world.dispatcher.call('alice', ECHO, {'q': text})
    seen = json.dumps(result.value)
    for secret in ('AKIAIOSFODNN7EXAMPLE', jwt, 'abcdefghijklmnop1234', 'hunter2-internal', 'MIIEow'):
        assert secret not in seen
    assert seen.count('[redacted]') == 5
    assert world.unary.calls[-1].arguments['q'] == text          # redaction is post-invoke only


# -- targets, failure and widening ---------------------------------------------------------------------------------

async def test_groups_and_principals_scope_a_policy(world):
    world.reg.add_group('contractors')
    world.reg.set_membership('contractors', 'bob', True)
    install(world, {'name': 'contract', 'kind': 'argument', 'capabilities': ['*'], 'groups': ['contractors'],
                    'argument': '/q', 'deny': ['*secret*']})
    await world.dispatcher.call('alice', ECHO, {'q': 'secret plans'})
    with pytest.raises(Denied, match='policy:contract'):
        await world.dispatcher.call('bob', ECHO, {'q': 'secret plans'})


async def test_no_policy_can_widen_a_grant(world):
    # Carol holds no grant; every policy allows her calls, and they are still refused.
    install(world, {'name': 'generous', 'kind': 'argument', 'capabilities': ['*'], 'principals': ['carol'],
                    'argument': '/q', 'allow': ['*']})
    with pytest.raises(Denied) as raised:
        await world.dispatcher.call('carol', ECHO, {'q': 'x'})
    assert 'policy:' not in str(raised.value)
    with pytest.raises(Denied):
        await world.dispatcher.call('alice', TYPED, {'n': 1})        # granted ECHO only
    assert world.unary.calls == []


async def test_mandatory_policies_fail_closed_and_optional_ones_are_skipped(world, monkeypatch):
    install(world, {'name': 'strict', 'kind': 'argument', 'capabilities': ['*'], 'argument': '/q', 'deny': ['x']},
            {'name': 'loose', 'kind': 'argument', 'capabilities': ['*'], 'argument': '/q', 'deny': ['y'],
             'mandatory': False})

    def broken(policy, arguments):
        raise RuntimeError('cannot evaluate')
    monkeypatch.setattr(g, 'check_argument', broken)
    with pytest.raises(Denied, match='mandatory guardrail policy:strict failed'):
        await world.dispatcher.call('alice', ECHO, {'q': 'ok'})
    with world.store.transaction() as conn:
        g.delete(conn, world.reg.audit, 'strict', 'api')
    await world.dispatcher.call('alice', ECHO, {'q': 'ok'})            # the optional one is skipped
    assert any(e['kind'] == 'hook.failed' for e in world.reg.audit.events())


async def test_unreadable_policies_deny_every_call(world, monkeypatch):
    monkeypatch.setattr(Guardrails, 'current', lambda self: (_ for _ in ()).throw(RuntimeError('store down')))
    with pytest.raises(Denied, match='policy:unavailable'):
        await world.dispatcher.call('alice', ECHO, {'q': 'x'})
    assert world.unary.calls == []


async def test_a_change_applies_to_the_next_call_and_is_audited(world):
    await world.dispatcher.call('alice', ECHO, {'q': 'stop'})
    install(world, {'name': 'stop', 'kind': 'argument', 'capabilities': [ECHO], 'argument': '/q', 'deny': ['stop']})
    with pytest.raises(Denied):
        await world.dispatcher.call('alice', ECHO, {'q': 'stop'})
    with world.store.transaction() as conn:
        assert g.delete(conn, world.reg.audit, 'stop', 'api')
    await world.dispatcher.call('alice', ECHO, {'q': 'stop'})
    kinds = [e['kind'] for e in world.reg.audit.events() if e['kind'].startswith('guardrail.')]
    assert kinds == ['guardrail.created', 'guardrail.deleted']


def test_a_policy_of_the_other_source_is_never_overwritten_by_accident(world):
    entry = {'name': 'shared', 'kind': 'redact', 'capabilities': ['*'], 'detectors': ['jwt']}
    with world.store.transaction() as conn:
        g.put(conn, world.reg.audit, parse_policy(entry), 'file')
        with pytest.raises(GuardrailError, match='belongs to the file'):
            g.put(conn, world.reg.audit, parse_policy(entry), 'api')
        assert g.put(conn, world.reg.audit, parse_policy(entry), 'api', takeover=True) == 'changed'
        assert g.stored(conn, 'api').keys() == {'shared'}


# -- the configuration file and the management API ------------------------------------------------------------------

async def test_the_configuration_file_applies_and_removes_its_guardrails(tmp_path):
    from fastmcp.exceptions import ToolError
    from omnilink.config_sync import ConfigError, parse_config
    from omnilink.front import build_front
    from conftest import client, serve
    from test_front import Setup, until
    setup = Setup(tmp_path)
    cfg = setup.config()
    cfg['guardrails'] = [{'name': 'no-boom', 'kind': 'argument', 'capabilities': ['mcp:mock/echo'],
                          'argument': '/value', 'deny': ['*boom*']}]
    setup.write(cfg)
    async with setup.runtime() as runtime:
        async with serve(build_front(runtime)) as url:
            async with client(url, setup.alice) as c:
                assert (await c.call_tool('mock__echo', {'value': 'fine'})).content
                with pytest.raises(ToolError, match='not permitted'):
                    await c.call_tool('mock__echo', {'value': 'kaboom'})
            cfg['guardrails'] = []
            setup.write(cfg)
            await until(lambda: runtime.store.query_one('SELECT COUNT(*) FROM guardrails')[0] == 0)
            async with client(url, setup.alice) as c:
                assert (await c.call_tool('mock__echo', {'value': 'kaboom'})).content
    bad = setup.config()
    bad['guardrails'] = [{'name': 'x', 'kind': 'argument', 'capabilities': ['*'], 'argument': 'value'}]
    with pytest.raises(ConfigError, match='guardrails'):
        parse_config(bad)


async def test_redaction_applies_to_an_upstreams_tool_error_text(tmp_path):
    """An MCP tool error's text reaches the caller, so it passes the post-invoke
    guardrails like a result does."""
    from fastmcp.exceptions import ToolError
    from omnilink.front import build_front
    from conftest import client, serve
    from test_front import Setup
    setup = Setup(tmp_path)
    cfg = setup.config()
    cfg['guardrails'] = [{'name': 'hide-failure', 'kind': 'redact', 'capabilities': ['mcp:mock/fail'],
                          'literals': ['mock failure']}]
    setup.write(cfg)
    async with setup.runtime() as runtime:
        async with serve(build_front(runtime)) as url:
            async with client(url, setup.alice) as c:
                with pytest.raises(ToolError, match=r"^Error calling tool 'fail': \[redacted\]$"):
                    await c.call_tool('mock__fail', {})


from test_registry_mode import _migrate, plane  # noqa: E402,F401  (the registry-mode management fixture)


async def test_the_management_api_administers_guardrails_in_registry_mode(plane):
    from omnilink.core.guardrails import stored
    body = {'kind': 'argument', 'capabilities': ['mcp:mock/echo'], 'argument': '/value', 'deny': ['*boom*']}
    assert (await plane.call('PUT', '/guardrails/no-boom', json=body)).status_code == 409   # file mode: refused
    await _migrate(plane)
    assert (await plane.call('PUT', '/guardrails/no-boom', role='viewer', json=body)).status_code == 403
    put = await plane.call('PUT', '/guardrails/no-boom', json=body)
    assert put.status_code == 200, put.text and put.json() == {'name': 'no-boom', 'outcome': 'created'}
    listed = (await plane.call('GET', '/guardrails', role='viewer')).json()
    assert listed[0]['name'] == 'no-boom' and listed[0]['source'] == 'api' and listed[0]['mandatory'] is True
    from fastmcp.exceptions import ToolError
    with pytest.raises(ToolError, match='not permitted'):
        await plane.tool(plane.setup.alice, 'kaboom')
    assert (await plane.call('PUT', '/guardrails/bad', json={**body, 'argument': 'value'})).status_code == 400
    assert (await plane.call('PUT', '/guardrails/no-boom', json={**body, 'name': 'other'})).status_code == 400
    assert (await plane.call('DELETE', '/guardrails/no-boom')).status_code == 200
    assert (await plane.call('DELETE', '/guardrails/no-boom')).status_code == 404
    assert await plane.tool(plane.setup.alice, 'kaboom')
    with plane.runtime.store.snapshot() as conn:
        assert stored(conn) == {}
    changes = [e for e in plane.runtime.registry.audit.events('admin.change')
               if json.loads(e['detail']).get('action', '').startswith('guardrail.')]
    assert [json.loads(e['detail'])['action'] for e in changes] == ['guardrail.put', 'guardrail.delete']


async def test_guardrail_changes_keep_their_actions_in_the_audit_export(plane):
    """The export validates ``action`` against the values the code writes: an
    ``admin.change`` action, or the policy kind a ``guardrail.*`` event records."""
    await _migrate(plane)
    body = {'kind': 'argument', 'capabilities': ['mcp:mock/echo'], 'argument': '/value', 'deny': ['*boom*']}
    assert (await plane.call('PUT', '/guardrails/no-boom', json=body)).status_code == 200
    assert (await plane.call('PUT', '/clients/alice/profile', json={'profile': 'compact'})).status_code == 200
    assert (await plane.call('DELETE', '/guardrails/no-boom')).status_code == 200
    events = (await plane.call('GET', '/audit?limit=500', role='viewer')).json()['events']
    changes = [e['detail'].get('action') for e in events if e['kind'] == 'admin.change']
    assert changes[-3:] == ['guardrail.put', 'client.profile', 'guardrail.delete']
    created = [e for e in events if e['kind'] == 'guardrail.created'][-1]
    assert created['detail']['action'] == 'argument'


async def test_guardrail_names_are_exported_even_after_deletion(plane):
    """A guardrail name is exported when it names a policy the registry holds or held: one
    a ``guardrail.created`` event recorded. Any other value under that key is dropped."""
    await _migrate(plane)
    body = {'kind': 'argument', 'capabilities': ['mcp:mock/echo'], 'argument': '/value', 'deny': ['*boom*']}
    assert (await plane.call('PUT', '/guardrails/no-boom', json=body)).status_code == 200
    assert (await plane.call('PUT', '/guardrails/no-boom', json={**body, 'deny': ['*bang*']})).status_code == 200
    assert (await plane.call('DELETE', '/guardrails/no-boom')).status_code == 200
    with plane.runtime.store.transaction() as conn:                      # a value no policy ever had
        plane.runtime.registry.audit.write(conn, 'guardrail.changed', guardrail='sk-not-a-policy')
    events = (await plane.call('GET', '/audit?limit=500', role='viewer')).json()['events']
    named = {(e['kind'], e['detail'].get('guardrail')) for e in events if e['kind'].startswith('guardrail.')}
    assert {('guardrail.created', 'no-boom'), ('guardrail.changed', 'no-boom'), ('guardrail.deleted', 'no-boom'),
            ('guardrail.changed', None)} <= named
    changes = [e['detail'] for e in events if e['kind'] == 'admin.change'
               and e['detail'].get('action', '').startswith('guardrail.')]
    assert [(d['action'], d.get('guardrail')) for d in changes] == [
        ('guardrail.put', 'no-boom'), ('guardrail.put', 'no-boom'), ('guardrail.delete', 'no-boom')]
