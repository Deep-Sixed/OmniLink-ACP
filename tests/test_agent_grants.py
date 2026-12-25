"""Phase 3a-2: explicit A2A agent-level authority (invariant 5) and migration 2."""
import sqlite3

import pytest

from omnilink.core.model import CapabilityDescriptor as D
from omnilink.core.policy import Evaluator
from omnilink.core.registry import Registry, RegistryError
from omnilink.core.store import LATEST, MIGRATIONS, Store, StoreError, _split_sql


@pytest.fixture
def reg(tmp_path):
    store = Store(tmp_path / 'core.db')
    r = Registry(store)
    upstream = r.register_upstream('agents', 'a2a', {'url': 'https://agents.example'})
    r.refresh_catalogue(upstream, [D('summarize'), D('translate')], upstream_revision=1)
    r.add_principal('alice')
    yield r
    store.close()


def allow(reg, kind, target):
    return reg.grant('principal', 'alice', 'allow', kind, target, expect=reg.binding_for(kind, target))


def test_agent_level_authority_needs_its_own_explicit_grant(reg):
    ev = Evaluator(reg)
    assert ev.authorize_agent('alice', 'agents').reason == 'no upstream access'
    allow(reg, 'upstream', 'agents')
    allow(reg, 'capability', 'a2a:agents/summarize')
    allow(reg, 'capability', 'a2a:agents/translate')
    # Holding every skill-level grant is still not agent-level authority.
    assert ev.authorize_agent('alice', 'agents').reason == 'no agent-level grant'
    # "*" is a literal: there is no such capability to grant.
    with pytest.raises(RegistryError, match='current catalogue'):
        reg.binding_for('capability', 'a2a:agents/*')
    allow(reg, 'agent', 'agents')
    decision = ev.authorize_agent('alice', 'agents', request_id='r1')
    assert decision.allowed and decision.binding.upstream_id == reg.active_upstream('agents').id
    event = reg.audit.events('invoke.authorize')[-1]
    assert event['outcome'] == 'allow' and '"target_kind":"agent"' in event['detail']


def test_agent_grants_only_for_a2a_upstreams(reg):
    reg.register_upstream('tools', 'mcp', {'url': 'https://tools.example'})
    with pytest.raises(RegistryError, match='only to A2A'):
        reg.binding_for('agent', 'tools')
    assert not Evaluator(reg).authorize_agent('alice', 'tools').allowed


def test_any_skill_deny_denies_agent_level_calls_and_agent_deny_denies_skills(reg):
    for kind, target in (('upstream', 'agents'), ('agent', 'agents'), ('capability', 'a2a:agents/summarize')):
        allow(reg, kind, target)
    ev = Evaluator(reg)
    assert ev.authorize_agent('alice', 'agents').allowed
    deny = reg.grant('principal', 'alice', 'deny', 'capability', 'a2a:agents/translate')
    assert ev.authorize_agent('alice', 'agents').reason == 'explicit deny'   # the skill cannot be verified
    assert ev.decide('alice', 'a2a:agents/summarize').allowed                 # verifiable skills still work
    reg.revoke(deny)
    reg.grant('principal', 'alice', 'deny', 'agent', 'agents')
    assert ev.authorize_agent('alice', 'agents').reason == 'explicit deny'
    assert ev.decide('alice', 'a2a:agents/summarize').reason == 'explicit deny'


def test_agent_grants_are_suspended_like_any_allow(reg):
    allow(reg, 'upstream', 'agents')
    agent = allow(reg, 'agent', 'agents')
    upstream = reg.active_upstream('agents').id
    reg.update_upstream(upstream, protocol='mcp')
    assert reg.get_grant(agent).state == 'suspended'
    with pytest.raises(RegistryError, match='only to A2A'):
        reg.approve(agent, reg.binding_for('upstream', 'agents'))
    assert not Evaluator(reg).authorize_agent('alice', 'agents').allowed


def test_delegation_applies_to_agent_level_calls(reg):
    allow(reg, 'upstream', 'agents')
    allow(reg, 'agent', 'agents')
    upstream = reg.active_upstream('agents').id
    reg.update_upstream(upstream, flags={'requires_delegation': True})
    reg.refresh_catalogue(upstream, [D('summarize'), D('translate')], upstream_revision=2)
    for grant in reg.grants_for([('principal', 'alice')], state='suspended'):
        reg.approve(grant.id, reg.binding_for(grant.target_kind, grant.target))

    class Contract:
        def __init__(self, answer):
            self.answer, self.asked = answer, []

        def permits(self, principal_id, capability_id):
            self.asked.append(capability_id)
            return self.answer

    assert Evaluator(reg).authorize_agent('alice', 'agents').reason == 'delegation contract unavailable'
    yes = Contract(True)
    assert Evaluator(reg, {(upstream, 2): yes}).authorize_agent('alice', 'agents').allowed and yes.asked == ['a2a:agents']
    assert not Evaluator(reg, {(upstream, 2): Contract(False)}).authorize_agent('alice', 'agents').allowed


def test_migration_2_preserves_existing_grants(tmp_path):
    path = tmp_path / 'v1.db'
    conn = sqlite3.connect(path)
    for statement in _split_sql(MIGRATIONS[0][1]):
        conn.execute(statement)
    conn.execute('PRAGMA user_version = 1')
    conn.execute("INSERT INTO principals (id, created_at) VALUES ('alice', 'now')")
    conn.execute("INSERT INTO grants (subject_kind, subject_id, effect, target_kind, target, state, created_at,"
                 " updated_at) VALUES ('principal', 'alice', 'deny', 'upstream', 'docs', 'active', 'now', 'now')")
    conn.commit()
    conn.close()
    path.chmod(0o600)
    store = Store(path)
    assert store.schema_version == LATEST == 15
    assert [tuple(r) for r in store.query('SELECT subject_id, effect, target FROM grants')] == [('alice', 'deny', 'docs')]
    assert store.query_one("SELECT COUNT(*) FROM sqlite_master WHERE name = 'grants_by_subject'")[0] == 1
    store.close()


# -- review 6064976051, P2-4: agent authority is bound to the reviewed catalogue ----------------------

def test_agent_grants_need_a_current_catalogue(tmp_path):
    store = Store(tmp_path / 'bare.db')
    r = Registry(store)
    r.register_upstream('agents', 'a2a', {'url': 'https://agents.example'})
    with pytest.raises(RegistryError, match='no current catalogue'):
        r.binding_for('agent', 'agents')
    store.close()


@pytest.mark.parametrize('catalogue', [
    [D('summarize'), D('translate'), D('execute_command')],          # a skill added
    [D('summarize'), D('translate', 'now also deletes files')],      # a skill changed
    [D('summarize')],                                                # a skill removed
])
def test_any_catalogue_change_suspends_agent_authority(reg, catalogue):
    allow(reg, 'upstream', 'agents')
    agent = allow(reg, 'agent', 'agents')
    ev = Evaluator(reg)
    assert ev.authorize_agent('alice', 'agents').allowed
    reg.refresh_catalogue(reg.active_upstream('agents').id, catalogue, upstream_revision=1)
    assert reg.get_grant(agent).suspended_reason == 'catalogue_changed'
    assert ev.authorize_agent('alice', 'agents').reason == 'no agent-level grant'
    reg.approve(agent, reg.binding_for('agent', 'agents'))     # the new catalogue is reviewed
    assert ev.authorize_agent('alice', 'agents').allowed


def test_an_unchanged_catalogue_keeps_agent_authority(reg):
    allow(reg, 'upstream', 'agents')
    agent = allow(reg, 'agent', 'agents')
    reg.refresh_catalogue(reg.active_upstream('agents').id, [D('translate'), D('summarize')], upstream_revision=1)
    assert reg.get_grant(agent).state == 'active'
    assert Evaluator(reg).authorize_agent('alice', 'agents').allowed


def test_agent_authority_needs_every_scope_any_skill_requires(reg):
    upstream = reg.active_upstream('agents').id
    reg.refresh_catalogue(upstream, [D('summarize'), D('translate', required_scopes=('docs:write',))],
                          upstream_revision=1)
    reg.grant('principal', 'alice', 'allow', 'upstream', 'agents', expect=reg.binding_for('upstream', 'agents'))
    reg.grant('principal', 'alice', 'allow', 'agent', 'agents', expect=reg.binding_for('agent', 'agents'))
    assert Evaluator(reg).authorize_agent('alice', 'agents').reason == 'missing scopes'
    reg.add_principal('bob')
    reg.grant('principal', 'bob', 'allow', 'upstream', 'agents', expect=reg.binding_for('upstream', 'agents'))
    reg.grant('principal', 'bob', 'allow', 'agent', 'agents', ['docs:write'], expect=reg.binding_for('agent', 'agents'))
    assert Evaluator(reg).authorize_agent('bob', 'agents').allowed


# -- review 6064976051, P3-8: the store contract ---------------------------------------------------------

def test_a_database_missing_a_security_trigger_is_refused(tmp_path):
    store = Store(tmp_path / 'a.db')
    store._conn.execute('DROP TRIGGER audit_events_no_replace')
    store.close()
    with pytest.raises(StoreError, match='missing required triggers'):
        Store(tmp_path / 'a.db')


def test_an_insecure_database_file_is_refused(tmp_path):
    Store(tmp_path / 'a.db').close()
    (tmp_path / 'a.db').chmod(0o644)
    with pytest.raises(StoreError, match='accessible to other users'):
        Store(tmp_path / 'a.db')


def test_restore_refuses_a_backup_without_the_schema_contract(tmp_path):
    store = Store(tmp_path / 'a.db')
    backup = store.backup(tmp_path / 'backup.db')
    store.close()
    conn = sqlite3.connect(backup)
    conn.execute('DROP TRIGGER task_events_no_delete')
    conn.commit()
    conn.close()
    with pytest.raises(StoreError, match='missing required triggers'):
        Store.restore(backup, tmp_path / 'restored.db')
    assert not (tmp_path / 'restored.db').exists()
