"""Mission profiles, individual principal restrictions and permission mirroring (core).

Validation required for the feature: privilege-escalation prevention, profile
inheritance, conflicting permissions, revocation propagation, stale capability
revisions, transactional rollback and independent principal isolation. Every
authorization here goes through the one evaluator (``policy.Evaluator``)."""
import json
import sqlite3

import pytest

from omnilink.core.model import CapabilityDescriptor as D
from omnilink.core.policy import Evaluator
from omnilink.core.profiles import (ProfileConflict, ProfileError, ProfileNotFound, Profiles, ReviewRequired,
                                    device_limit)
from omnilink.core.registry import Registry
from omnilink.core.store import Store

SEARCH = D('search', 'Search documents', {'type': 'object'})
FETCH = D('fetch', 'Fetch a document', {'type': 'object'})
DELETE = D('delete', 'Delete a document', {'type': 'object'}, required_scopes=('docs:write',))
RESTART = D('restart', 'Restart a service', {'type': 'object'})
SKILL = D('summarize', 'Summarize', {'type': 'object'})

S, F, X = 'mcp:docs/search', 'mcp:docs/fetch', 'mcp:docs/delete'
R = 'mcp:ops/restart'
IDENTITY_TABLES = ('provider_accounts', 'client_registrations', 'worker_instances', 'agent_profile_revisions',
                   'identity_migration_runs', 'identity_associations')
VAULT_TABLES = ('vault_identities', 'vault_grants', 'vault_limits', 'vault_names', 'vault_switch', 'vault_held')


class W:
    def __init__(self, path):
        self.store = Store(path)
        self.reg = Registry(self.store)
        self.ids = {'docs': self.reg.register_upstream('docs', 'mcp', {'url': 'https://docs.example/mcp'}),
                    'ops': self.reg.register_upstream('ops', 'mcp', {'url': 'https://ops.example/mcp'}),
                    'helper': self.reg.register_upstream('helper', 'a2a', {'url': 'https://helper.example/a2a'})}
        self.refresh('docs', (SEARCH, FETCH, DELETE))
        self.refresh('ops', (RESTART,))
        self.refresh('helper', (SKILL,))
        for p in ('alice', 'bob', 'carol'):
            self.reg.add_principal(p)
        self.profiles = Profiles(self.reg)
        self.ev = Evaluator(self.reg)

    def refresh(self, namespace, descriptors):
        upstream = self.reg.get_upstream(self.ids[namespace])
        return self.reg.refresh_catalogue(upstream.id, descriptors, upstream_revision=upstream.revision)

    def authority(self, target, kind='capability'):
        return dict(zip(('upstream_id', 'upstream_revision', 'capability_revision', 'activation'),
                        self.reg.binding_for(kind, target).authority()))

    def entry(self, cap, scopes=()):
        kind = 'agent' if cap.startswith('a2a:') else 'capability'
        target = cap[4:] if kind == 'agent' else cap
        return {'capability': cap, 'authority': self.authority(target, kind), 'scopes': list(scopes)}

    def create(self, name, *caps, **extra):
        return self.profiles.create(name, {'allow': [self.entry(c) for c in caps], **extra}, by='root')

    def apply(self, *changes):
        """Preview, then apply with the plan's review token (the reviewed path)."""
        plan = self.profiles.preview(list(changes))
        return self.profiles.apply(list(changes), review=plan['review'], by='root')

    def assign(self, profile, client, **extra):
        return self.apply({'op': 'assign', 'profile': profile, 'client': client, **extra})

    def allowed(self, principal, cap):
        return self.ev.decide(principal, cap).allowed

    def events(self, prefix):
        return [e['kind'] for e in self.reg.audit.events() if e['kind'].startswith(prefix)]

    def rows(self, table):
        order = '1, 2' if table in IDENTITY_TABLES else 'rowid'               # WITHOUT ROWID
        return [tuple(r) for r in self.store.query(f'SELECT * FROM {table} ORDER BY {order}')]

    def close(self):
        self.store.close()


@pytest.fixture
def w(tmp_path):
    world = W(tmp_path / 'profiles.db')
    yield world
    world.close()


def allow_direct(w, principal, cap, scopes=()):
    namespace = cap.split(':', 1)[1].split('/', 1)[0]
    w.reg.grant('principal', principal, 'allow', 'upstream', namespace, expect=w.reg.binding_for('upstream', namespace))
    return w.reg.grant('principal', principal, 'allow', 'capability', cap, scopes,
                       expect=w.reg.binding_for('capability', cap))


# -- definitions: bound to reviewed authority, versioned, immutable ------------------------------------------

def test_a_profile_binds_only_the_authority_an_administrator_reviewed(w):
    stale = w.entry(S)
    stale['authority'] = {**stale['authority'], 'activation': stale['authority']['activation'] + 1}
    with pytest.raises(ProfileConflict, match='not current'):
        w.profiles.create('research', {'allow': [stale]})
    with pytest.raises(ProfileConflict, match='not in a current catalogue'):
        w.profiles.create('research', {'allow': [{'capability': 'mcp:docs/missing',
                                                  'authority': w.authority(S)}]})
    with pytest.raises(ProfileError, match='authority must be'):
        w.profiles.create('research', {'allow': [{'capability': S, 'authority': {'upstream_id': 'x'}}]})
    with pytest.raises(ProfileError, match='unknown profile fields'):
        w.profiles.create('research', {'allow': [], 'grants': []})
    with pytest.raises(ProfileError, match='listed twice'):
        w.profiles.create('research', {'allow': [w.entry(S), w.entry(S)]})
    assert w.profiles.listing() == []
    created = w.create('research', S, description='Read-only research')
    assert created['version'] == 1
    shown = w.profiles.get('research')
    # Upstream access is implied by the capability's reviewed authority, and stored explicitly.
    kinds = [(e['kind'], e['target'], e['current']) for e in shown['definition']['allow']]
    assert kinds == [('capability', S, True), ('upstream', 'docs', True)]
    with pytest.raises(ProfileConflict, match='exists'):
        w.create('research', S)


def test_versions_are_immutable_and_names_are_never_reused(w):
    w.create('research', S)
    w.profiles.update('research', {'allow': [w.entry(S), w.entry(F)]})
    assert [v['version'] for v in w.profiles.get('research')['versions']] == [1, 2]
    with pytest.raises(sqlite3.IntegrityError, match='immutable'):
        with w.store.transaction() as conn:
            conn.execute("UPDATE mission_profile_versions SET definition = '{}'")
    with pytest.raises(sqlite3.IntegrityError, match='immutable'):
        with w.store.transaction() as conn:
            conn.execute('DELETE FROM mission_profile_versions')
    with pytest.raises(ProfileConflict, match='changed'):
        w.profiles.update('research', {'allow': [w.entry(S)]}, expected_version=1)
    w.profiles.retire('research')
    with pytest.raises(sqlite3.IntegrityError, match='stays retired'):
        with w.store.transaction() as conn:
            conn.execute("UPDATE mission_profiles SET state = 'active'")
    with pytest.raises(sqlite3.IntegrityError, match='never deleted'):
        with w.store.transaction() as conn:
            conn.execute('DELETE FROM mission_profiles')
    with pytest.raises(ProfileConflict, match='retired'):
        w.profiles.update('research', {'allow': [w.entry(S)]})
    with pytest.raises(ProfileConflict, match='exists'):
        w.create('research', S)


def test_a_tampered_version_fails_closed(w):
    w.create('research', S)
    w.assign('research', 'alice')
    assert w.allowed('alice', S)
    with w.store.transaction() as conn:                     # what someone writing the file directly could do
        conn.execute('DROP TRIGGER mission_profile_versions_no_update')
        conn.execute("UPDATE mission_profile_versions SET definition = replace(definition, 'Read', 'Rewritten')")
        conn.execute("UPDATE mission_profile_versions SET definition = definition || ' '")
    w.ev._cache.clear()
    with pytest.raises(ProfileError, match='digest'):
        w.ev.decide('alice', S)


def test_duplicate_copies_a_version_into_an_unassigned_profile(w):
    w.create('research', S, F)
    w.profiles.update('research', {'allow': [w.entry(S)]})
    w.assign('research', 'alice')
    copy = w.profiles.duplicate('research', 'research-copy', version=1, by='root')
    assert copy['duplicated_from'] == {'profile': 'research', 'version': 1}
    shown = w.profiles.get('research-copy')
    assert shown['assignments'] == [] and shown['current_version'] == 1
    assert {e['target'] for e in shown['definition']['allow']} == {S, F, 'docs'}
    assert not w.allowed('bob', S)                              # a copy gives no one anything
    w.profiles.retire('research')
    assert w.profiles.duplicate('research', 'revived')['duplicated_from']['profile'] == 'research'
    with pytest.raises(ProfileNotFound):
        w.profiles.duplicate('research', 'x', version=9)
    assert w.events('profile.') == ['profile.created', 'profile.versioned', 'profile.assigned',
                                    'profile.duplicated', 'profile.retired', 'profile.duplicated']


# -- privilege escalation prevention --------------------------------------------------------------------------

def test_an_expansion_commits_only_with_the_review_of_its_exact_plan(w):
    w.create('research', S)
    change = [{'op': 'assign', 'profile': 'research', 'client': 'alice'}]
    revision = w.reg.policy_revision()
    audit = w.rows('audit_events')
    plan = w.profiles.preview(change)
    assert plan['preview'] and plan['expands']
    added = {(a['change'], a['target']) for a in plan['principals']['alice']['additions']}
    assert added == {('allow', S), ('allow', 'docs')}
    assert plan['principals']['alice']['effective']['capabilities'] == [
        {'capability': S, 'allowed': True, 'reason': 'allowed', 'delegation': 'not_required'}]
    # A preview commits nothing, audits nothing and moves no revision.
    assert w.rows('mission_profile_assignments') == [] and w.rows('audit_events') == audit
    assert w.reg.policy_revision() == revision and not w.allowed('alice', S)
    with pytest.raises(ReviewRequired, match='preview it'):
        w.profiles.apply(change)
    with pytest.raises(ReviewRequired, match='differs'):
        w.profiles.apply(change, review='0' * 32)
    with pytest.raises(ProfileConflict, match='approve permission'):
        w.profiles.apply(change, review=plan['review'], may_expand=lambda: False)
    assert w.rows('mission_profile_assignments') == [] and not w.allowed('alice', S)
    applied = w.profiles.apply(change, review=plan['review'], by='root')
    assert applied['review'] == plan['review'] and not applied['preview']
    assert w.allowed('alice', S) and not w.allowed('alice', F)
    assert w.events('profile.assigned') and w.events('permissions.applied')


def test_a_review_is_refused_once_what_it_reviewed_has_changed(w):
    w.create('research', S)
    change = [{'op': 'assign', 'profile': 'research', 'client': 'alice'}]
    plan = w.profiles.preview(change)
    w.profiles.update('research', {'allow': [w.entry(S), w.entry(F)]})        # a new current version
    with pytest.raises(ReviewRequired, match='differs'):
        w.profiles.apply(change, review=plan['review'])
    plan = w.profiles.preview(change)
    w.refresh('docs', (D('search', 'Search (changed)', {'type': 'object'}), FETCH, DELETE))
    with pytest.raises(ReviewRequired, match='differs'):
        w.profiles.apply(change, review=plan['review'])
    assert w.rows('mission_profile_assignments') == []


def test_editing_a_profile_never_expands_an_assigned_principal(w):
    w.create('research', S, deny=[X], devices={'cb': ['laptop']})
    w.assign('research', 'alice')
    allow_direct(w, 'alice', X, scopes=('docs:write',))
    assert not w.allowed('alice', X)                                         # the profile's deny wins
    impact = w.profiles.update('research', {'allow': [w.entry(S), w.entry(F)], 'devices': {'cb': ['laptop', 'desk']}})
    assert impact['principals'] == {'alice': {'restrictions': [], 'stale': []}}
    assert not w.allowed('alice', F)                                         # added: waits for approval
    assert not w.allowed('alice', X)                                         # removed deny: still in force
    with w.store.snapshot() as conn:
        assert device_limit(conn, 'alice', 'cb') == {'laptop'}               # relaxed limit: still the old one
    # Approving the new version for alice is a reviewed expansion, listing exactly that.
    plan = w.profiles.preview([{'op': 'upgrade', 'profile': 'research', 'client': 'alice'}])
    changes = sorted((a['change'], a.get('target', a.get('namespace'))) for a in plan['principals']['alice']['additions'])
    assert changes == [('allow', F), ('deny_removed', X), ('devices', 'cb')]
    with pytest.raises(ReviewRequired):
        w.profiles.apply([{'op': 'upgrade', 'profile': 'research', 'client': 'alice'}])
    w.apply({'op': 'upgrade', 'profile': 'research', 'client': 'alice'})
    assert w.allowed('alice', F) and w.allowed('alice', X)
    with w.store.snapshot() as conn:
        assert device_limit(conn, 'alice', 'cb') == {'laptop', 'desk'}


def test_a_mistaken_restriction_can_be_undone_and_waits_for_approval(w):
    w.reg.register_upstream('cb', 'mcp', {'transport': 'contextbridge', 'url': 'https://cb.example/mcp'})
    w.create('research', S, F, devices={'cb': ['laptop', 'desk']})
    w.assign('research', 'alice')
    first = {'allow': [w.entry(S), w.entry(F)], 'devices': {'cb': ['laptop', 'desk']}}
    w.profiles.update('research', {'allow': [w.entry(S)], 'deny': [X], 'devices': {'cb': ['laptop']}})     # a mistake
    allow_direct(w, 'alice', X, scopes=('docs:write',))
    undone = w.profiles.update('research', first)
    assert undone['version'] == 3 and undone['principals'] == {'alice': {'restrictions': [], 'stale': []}}
    # Undone for new assignments; for alice each part comes back only once version 3 is approved.
    assert not w.allowed('alice', F) and not w.allowed('alice', X)
    with w.store.snapshot() as conn:
        assert device_limit(conn, 'alice', 'cb') == {'laptop'}
    plan = w.profiles.preview([{'op': 'upgrade', 'profile': 'research', 'client': 'alice'}])
    assert sorted((a['change'], a.get('target', a.get('namespace'))) for a in plan['principals']['alice']['additions']) \
        == [('allow', F), ('deny_removed', X), ('devices', 'cb')]
    # Approving version 1 again does not skip the restriction made since.
    w.assign('research', 'bob', version=1)
    assert not w.allowed('bob', F)
    w.apply({'op': 'upgrade', 'profile': 'research', 'client': 'alice'})
    assert w.allowed('alice', F) and w.allowed('alice', X)
    with w.store.snapshot() as conn:
        assert device_limit(conn, 'alice', 'cb') == {'laptop', 'desk'}


def test_an_older_version_never_gives_more_than_the_current_one(w):
    w.create('research', S, F)
    w.profiles.update('research', {'allow': [w.entry(S)]})
    w.assign('research', 'alice', version=1)
    assert w.allowed('alice', S) and not w.allowed('alice', F)
    assert w.profiles.get('research')['assignments'][0]['behind']


def test_lifting_a_deny_or_restriction_is_a_reviewed_expansion(w):
    allow_direct(w, 'alice', F)
    restrict = {'op': 'restrict', 'client': 'alice', 'restrictions': {'deny': [F]}}
    plan = w.profiles.apply([restrict], by='root')                  # a restriction needs no review
    assert not plan['expands'] and not w.allowed('alice', F)
    assert [r['change'] for r in plan['principals']['alice']['restrictions']] == ['deny']
    lift = {'op': 'restrict', 'client': 'alice', 'restrictions': {}}
    with pytest.raises(ReviewRequired):
        w.profiles.apply([lift])
    assert not w.allowed('alice', F)
    w.apply(lift)
    assert w.allowed('alice', F) and w.rows('principal_restrictions') == []
    # Unassigning a profile that carries a deny is an expansion too.
    w.profiles.create('locked', {'deny': [F]})
    w.profiles.apply([{'op': 'assign', 'profile': 'locked', 'client': 'alice'}])          # restriction only
    assert not w.allowed('alice', F)
    with pytest.raises(ReviewRequired):
        w.profiles.apply([{'op': 'unassign', 'profile': 'locked', 'client': 'alice'}])
    w.apply({'op': 'unassign', 'profile': 'locked', 'client': 'alice'})
    assert w.allowed('alice', F)


def test_held_authority_counts_even_while_it_cannot_be_used(w):
    """A capability on a disabled upstream, or for a disabled principal, becomes usable
    again without review, so granting it is an expansion now."""
    w.create('ops', R)
    w.reg.set_upstream_enabled(w.ids['ops'], False)
    w.reg.set_principal_enabled('carol', False)
    plan = w.profiles.preview([{'op': 'assign', 'profile': 'ops', 'client': 'carol'}])
    assert plan['expands']
    effective = plan['principals']['carol']['effective']['capabilities']
    assert effective == [{'capability': R, 'allowed': False, 'reason': 'principal inactive',
                          'delegation': 'not_required'}]


def test_assignment_restrictions_only_narrow_one_principals_assignment(w):
    w.create('research', S, F, R, devices={'cb': ['laptop', 'desk']})
    w.assign('research', 'alice', restrictions={'exclude': [F], 'namespaces': ['docs'],
                                                 'devices': {'cb': ['laptop']}})
    w.assign('research', 'bob')
    assert w.allowed('alice', S) and not w.allowed('alice', F) and not w.allowed('alice', R)
    assert w.allowed('bob', S) and w.allowed('bob', F) and w.allowed('bob', R)
    with w.store.snapshot() as conn:
        assert device_limit(conn, 'alice', 'cb') == {'laptop'}
        assert device_limit(conn, 'bob', 'cb') == {'laptop', 'desk'}
    # Exclusion is not a deny: alice's own grant still applies.
    allow_direct(w, 'alice', F)
    assert w.allowed('alice', F)


# -- inheritance ------------------------------------------------------------------------------------------------

def test_a_principal_holds_the_union_of_its_profiles_through_the_one_evaluator(w):
    w.create('reader', S)
    w.create('fetcher', F)
    w.create('agent', 'a2a:helper')
    w.apply({'op': 'assign', 'profile': 'reader', 'client': 'alice'},
            {'op': 'assign', 'profile': 'fetcher', 'client': 'alice'},
            {'op': 'assign', 'profile': 'agent', 'client': 'alice'})
    assert w.ev.visible('alice') == [F, S]                                       # discovery: the same evaluator
    assert w.allowed('alice', 'a2a:helper')                                      # agent-level authority
    assert not w.allowed('alice', 'a2a:helper/summarize')                        # never a skill grant
    assert w.ev.visible('bob') == []
    permissions = w.profiles.permissions('alice')
    sources = {a['target']: a['sources'] for a in permissions['allows']}
    assert sources[S] == ['profile:reader@1'] and sources[F] == ['profile:fetcher@1']
    assert sources['docs'] == ['profile:fetcher@1', 'profile:reader@1']
    # Removing one profile removes only what it alone gave; a restriction needs no review.
    plan = w.profiles.apply([{'op': 'unassign', 'profile': 'reader', 'client': 'alice'}])
    assert not plan['expands'] and not w.allowed('alice', S) and w.allowed('alice', F)


def test_authority_already_held_is_not_an_addition(w):
    allow_direct(w, 'alice', S)
    w.reg.add_group('analysts')
    w.reg.set_membership('analysts', 'alice', True)
    w.create('research', S)
    plan = w.profiles.preview([{'op': 'assign', 'profile': 'research', 'client': 'alice'}])
    assert not plan['expands'] and plan['principals']['alice']['additions'] == []
    w.profiles.apply([{'op': 'assign', 'profile': 'research', 'client': 'alice'}])
    sources = {a['target']: a['sources'] for a in w.profiles.permissions('alice')['allows']}
    assert sources[S] == ['direct', 'profile:research@1']


def test_scopes_from_profiles_meet_required_scopes_and_narrow_with_versions(w):
    w.profiles.create('writer', {'allow': [w.entry(X, scopes=('docs:write',))]})
    w.assign('writer', 'alice')
    assert w.allowed('alice', X)
    w.profiles.update('writer', {'allow': [w.entry(X)]})                      # scope dropped: at once
    assert w.ev.decide('alice', X).reason == 'missing scopes'


# -- conflicting permissions ---------------------------------------------------------------------------------

def test_an_explicit_deny_wins_over_every_allow_and_is_reported(w):
    w.create('reader', S, F)
    w.profiles.create('no-fetch', {'deny': [F]})
    plan = w.profiles.preview([{'op': 'assign', 'profile': 'reader', 'client': 'alice'},
                               {'op': 'assign', 'profile': 'no-fetch', 'client': 'alice'}])
    conflicts = plan['principals']['alice']['conflicts']
    assert conflicts == [{'conflict': 'explicit_deny', 'kind': 'capability', 'target': F,
                          'allowed_by': ['profile:reader@1'], 'denied_by': ['profile:no-fetch@1']}]
    w.profiles.apply([{'op': 'assign', 'profile': 'reader', 'client': 'alice'},
                      {'op': 'assign', 'profile': 'no-fetch', 'client': 'alice'}], review=plan['review'])
    assert w.allowed('alice', S) and w.ev.decide('alice', F).reason == 'explicit deny'
    # A namespace deny from the principal's own restrictions beats direct grants and profiles.
    allow_direct(w, 'alice', R)
    w.profiles.apply([{'op': 'restrict', 'client': 'alice', 'restrictions': {'deny': ['docs', 'ops']}}])
    for cap in (S, F, R):
        assert w.ev.decide('alice', cap).reason == 'explicit deny'
    # A deny on one skill denies agent-level calls to its agent.
    w.create('agent', 'a2a:helper')
    w.profiles.create('no-skill', {'deny': ['a2a:helper/summarize']})
    w.apply({'op': 'assign', 'profile': 'agent', 'client': 'bob'})
    assert w.allowed('bob', 'a2a:helper')
    w.profiles.apply([{'op': 'assign', 'profile': 'no-skill', 'client': 'bob'}])
    assert w.ev.decide('bob', 'a2a:helper').reason == 'explicit deny'


def test_a_device_limit_that_limits_nothing_is_reported(w):
    # docs is an upstream without devices; cb is not registered (yet), or is mistyped.
    made = w.profiles.create('field', {'devices': {'docs': ['laptop'], 'cb': ['laptop']}})
    assert made['device_limits_not_applied'] == ['cb', 'docs'] == w.profiles.get('field')['device_limits_not_applied']
    change = [{'op': 'restrict', 'client': 'alice', 'restrictions': {'devices': {'cb': ['laptop']}}}]
    warning = {'conflict': 'device_limit_not_applied', 'namespace': 'cb', 'limited_by': ['restrictions']}
    assert w.profiles.preview(change)['principals']['alice']['conflicts'] == [warning]
    assert w.profiles.apply(change)['principals']['alice']['conflicts'] == [warning]        # needs no preview: told here too
    assert w.profiles.permissions('alice')['conflicts'] == [warning]
    w.reg.register_upstream('cb', 'mcp', {'transport': 'contextbridge', 'url': 'https://cb.example/mcp'})
    assert w.profiles.permissions('alice')['conflicts'] == []                               # now it applies
    assert w.profiles.update('field', {'devices': {'cb': ['laptop']}})['device_limits_not_applied'] == []


def test_device_limits_intersect_and_disagreements_are_reported(w):
    w.reg.register_upstream('cb', 'mcp', {'transport': 'contextbridge', 'url': 'https://cb.example/mcp'})
    w.profiles.create('field', {'devices': {'cb': ['laptop', 'desk']}})
    w.profiles.create('travel', {'devices': {'cb': ['laptop']}})
    w.profiles.create('lab', {'devices': {'cb': ['rig']}})
    plan = w.profiles.apply([{'op': 'assign', 'profile': 'field', 'client': 'alice'},
                             {'op': 'assign', 'profile': 'travel', 'client': 'alice'}])
    assert plan['principals']['alice']['conflicts'] == [
        {'conflict': 'device_limits_differ', 'namespace': 'cb', 'devices': ['laptop'],
         'limited_by': ['profile:field@1', 'profile:travel@1']}]
    with w.store.snapshot() as conn:
        assert device_limit(conn, 'alice', 'cb') == {'laptop'} and device_limit(conn, 'alice', 'other') is None
    plan = w.profiles.apply([{'op': 'assign', 'profile': 'lab', 'client': 'alice'}])
    assert {'conflict': 'no_device_permitted', 'namespace': 'cb',
            'limited_by': ['profile:field@1', 'profile:lab@1', 'profile:travel@1']} in plan['principals']['alice']['conflicts']
    with w.store.snapshot() as conn:
        assert device_limit(conn, 'alice', 'cb') == frozenset()


def test_a_scope_template_is_only_a_request_within_the_device_limits(w):
    w.profiles.create('field', {'devices': {'cb': ['laptop', 'desk']},
                                'contextbridge': {'cb': {'scopes': ['computer:read'], 'devices': ['laptop', 'desk']}}})
    with pytest.raises(ProfileError, match='device limits do not permit'):
        w.profiles.create('bad', {'devices': {'cb': ['laptop']},
                                  'contextbridge': {'cb': {'devices': ['desk']}}})
    w.profiles.apply([{'op': 'assign', 'profile': 'field', 'client': 'alice'},
                      {'op': 'restrict', 'client': 'alice', 'restrictions': {'devices': {'cb': ['desk']}}}])
    template = w.profiles.template('alice', 'cb')
    assert template == {'client': 'alice', 'namespace': 'cb', 'profiles': ['field'], 'scopes': ['computer:read'],
                        'devices': ['desk'], 'device_limit': ['desk']}
    with pytest.raises(ProfileConflict, match='not assigned'):
        w.profiles.template('bob', 'cb', 'field')
    # A template creates nothing: no delegation exists for anyone.
    assert w.rows('delegations') == []


# -- revocation propagation ----------------------------------------------------------------------------------

def test_restrictions_in_a_new_version_reach_every_assigned_principal_at_once(w):
    w.create('research', S, F)
    w.apply({'op': 'assign', 'profile': 'research', 'client': 'alice'},
            {'op': 'assign', 'profile': 'research', 'client': 'bob'})
    assert all(w.allowed(p, F) for p in ('alice', 'bob'))
    revision = w.reg.policy_revision()
    impact = w.profiles.update('research', {'allow': [w.entry(S)]}, by='root')
    assert set(impact['principals']) == {'alice', 'bob'}
    assert [r['target'] for r in impact['principals']['alice']['restrictions']] == [F]
    assert w.reg.policy_revision() > revision                                  # cached decisions are invalid
    assert not w.allowed('alice', F) and not w.allowed('bob', F) and w.allowed('alice', S)


def test_retiring_stops_allows_at_once_and_keeps_denies_until_unassigned(w):
    allow_direct(w, 'alice', F)
    w.profiles.create('research', {'allow': [w.entry(S)], 'deny': [F]})
    w.assign('research', 'alice')
    w.profiles.retire('research', by='root')
    assert not w.allowed('alice', S) and not w.allowed('alice', F)
    with pytest.raises(ProfileConflict, match='retired'):
        w.profiles.apply([{'op': 'assign', 'profile': 'research', 'client': 'bob'}])
    with pytest.raises(ProfileConflict, match='retired'):
        w.profiles.retire('research')
    w.apply({'op': 'unassign', 'profile': 'research', 'client': 'alice'})     # lifting its deny: reviewed
    assert w.allowed('alice', F) and not w.allowed('alice', S)


async def test_revocation_reaches_running_work(tmp_path):
    from core_fixtures import World
    from omnilink.core.adapter import Limits
    world = World(tmp_path / 'tasks.db', limits=Limits(cancel_timeout=0.2, task_call_timeout=0.5))
    try:
        profiles = Profiles(world.reg)
        job = 'faketask:job/job'
        binding = world.reg.binding_for('capability', job)
        authority = dict(zip(('upstream_id', 'upstream_revision', 'capability_revision', 'activation'),
                             binding.authority()))
        profiles.create('worker', {'allow': [{'capability': job, 'authority': authority}]})
        change = [{'op': 'assign', 'profile': 'worker', 'client': 'alice'}]
        profiles.apply(change, review=profiles.preview(change)['review'])
        view = await world.ledger.send('alice', job, {})
        profiles.retire('worker')
        assert await world.ledger.enforce_revocations() == [view.id]
        row = world.store.query_one('SELECT state, cancel_state FROM tasks WHERE id = ?', (view.id,))
        assert (row['state'], row['cancel_state']) == ('cancelled', 'confirmed')
    finally:
        world.close()


# -- stale capability revisions -------------------------------------------------------------------------------

def test_a_changed_capability_is_stale_in_every_profile_until_a_version_binds_it_again(w):
    w.create('research', S, F)
    w.assign('research', 'alice')
    w.refresh('docs', (D('search', 'Search, now with instructions', {'type': 'object'}), FETCH, DELETE))
    assert not w.allowed('alice', S) and w.allowed('alice', F)
    stale = w.profiles.permissions('alice')['stale']
    assert [(s['target'], s['source']) for s in stale] == [(S, 'profile:research@1')]
    assert [e['current'] for e in w.profiles.get('research')['definition']['allow'] if e['target'] == S] == [False]
    # Re-binding needs a new version and a reviewed approval for alice.
    w.profiles.update('research', {'allow': [w.entry(S), w.entry(F)]})
    assert not w.allowed('alice', S)
    w.apply({'op': 'upgrade', 'profile': 'research', 'client': 'alice'})
    assert w.allowed('alice', S)


def test_a_capability_that_disappears_and_returns_identically_stays_stale(w):
    w.create('research', S)
    w.assign('research', 'alice')
    w.refresh('docs', (FETCH, DELETE))
    w.refresh('docs', (SEARCH, FETCH, DELETE))                       # identical, but a new activation
    assert not w.allowed('alice', S)
    with pytest.raises(ProfileConflict, match='not current'):
        w.profiles.update('research', {'allow': [{**w.entry(S), 'authority': {
            **w.entry(S)['authority'], 'activation': w.entry(S)['authority']['activation'] - 1}}]})


def test_a_material_upstream_change_makes_its_profile_entries_stale(w):
    w.create('ops', R)
    w.assign('ops', 'alice')
    w.reg.update_upstream(w.ids['ops'], destination={'url': 'https://moved.example/mcp'})
    w.refresh('ops', (RESTART,))
    assert not w.allowed('alice', R)
    targets = {s['target'] for s in w.profiles.permissions('alice')['stale']}
    assert targets == {R, 'ops'}
    # A stale entry is never counted as an addition, nor mirrored.
    plan = w.profiles.preview([{'op': 'assign', 'profile': 'ops', 'client': 'bob'}])
    assert not plan['expands'] and {s['target'] for s in plan['principals']['bob']['stale']} == {R, 'ops'}


# -- transactional rollback ----------------------------------------------------------------------------------

def test_a_batch_is_applied_atomically(w, monkeypatch):
    w.create('reader', S)
    w.create('fetcher', F)
    changes = [{'op': 'assign', 'profile': 'reader', 'client': 'alice'},
               {'op': 'assign', 'profile': 'fetcher', 'client': 'bob'},
               {'op': 'restrict', 'client': 'carol', 'restrictions': {'deny': ['docs']}}]
    review = w.profiles.preview(changes)['review']
    before = {t: w.rows(t) for t in ('mission_profile_assignments', 'principal_restrictions', 'audit_events',
                                     'policy_state')}
    real = Profiles._assign
    calls = []

    def failing(self, *args, **kwargs):
        calls.append(1)
        if len(calls) == 2:
            raise sqlite3.OperationalError('disk I/O error')
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Profiles, '_assign', failing)
    with pytest.raises(sqlite3.OperationalError):
        w.profiles.apply(changes, review=review)
    assert {t: w.rows(t) for t in before} == before                        # nothing at all was committed
    assert not w.allowed('alice', S)
    monkeypatch.setattr(Profiles, '_assign', real)
    w.profiles.apply(changes, review=review)
    assert w.allowed('alice', S) and w.allowed('bob', F) and not w.allowed('carol', S)


def test_invalid_batches_are_refused_whole(w):
    w.create('reader', S)
    bad = [{'op': 'assign', 'profile': 'reader', 'client': 'alice'},
           {'op': 'assign', 'profile': 'reader', 'client': 'mallory'}]
    with pytest.raises(ProfileNotFound, match='no such client'):
        w.profiles.preview(bad)
    with pytest.raises(ProfileError, match='twice'):
        w.profiles.preview([{'op': 'assign', 'profile': 'reader', 'client': 'alice'},
                            {'op': 'unassign', 'profile': 'reader', 'client': 'alice'}])
    with pytest.raises(ProfileError, match='1 to 64'):
        w.profiles.preview([])
    with pytest.raises(ProfileError, match='unknown or missing'):
        w.profiles.preview([{'op': 'assign', 'profile': 'reader', 'client': 'alice', 'role': 'admin'}])
    with pytest.raises(ProfileNotFound, match='not assigned'):
        w.profiles.preview([{'op': 'unassign', 'profile': 'reader', 'client': 'alice'}])
    assert w.rows('mission_profile_assignments') == []


def test_a_preview_never_reaches_the_evaluators_cache(w):
    w.create('reader', S)
    assert not w.allowed('alice', S)                                       # cached at the current revision
    w.profiles.preview([{'op': 'assign', 'profile': 'reader', 'client': 'alice'}])
    revision = w.reg.policy_revision()
    assert all(key[2] <= revision for key in w.ev._cache)
    # A different change that moves the revision as far must not find the preview's answer.
    w.profiles.apply([{'op': 'restrict', 'client': 'bob', 'restrictions': {'deny': ['ops']}}])
    w.profiles.apply([{'op': 'restrict', 'client': 'carol', 'restrictions': {'deny': ['ops']}}])
    assert not w.allowed('alice', S)


# -- mirroring and independent principal isolation ------------------------------------------------------------

def test_mirroring_copies_selected_active_permissions_after_review(w):
    allow_direct(w, 'alice', S)
    allow_direct(w, 'alice', F)
    allow_direct(w, 'alice', R)
    w.create('agent', 'a2a:helper')
    w.assign('agent', 'alice', restrictions={'devices': {'cb': ['laptop']}})
    plan = w.profiles.mirror('alice', 'bob', namespaces=['docs', 'helper'], preview=True)
    mirrored = {(m['mirror'], m.get('target', m.get('profile'))) for m in plan['mirrored']}
    assert mirrored == {('grant', 'docs'), ('grant', S), ('grant', F), ('profile', 'agent')}
    assert plan['expands'] and w.rows('mission_profile_assignments')[-1][2] == 'alice'
    with pytest.raises(ReviewRequired):
        w.profiles.mirror('alice', 'bob', namespaces=['docs', 'helper'])
    w.profiles.mirror('alice', 'bob', namespaces=['docs', 'helper'], review=plan['review'], by='root')
    assert w.allowed('bob', S) and w.allowed('bob', F) and not w.allowed('bob', R)
    assert w.allowed('bob', 'a2a:helper')
    bob = w.profiles.get('agent')['assignments'][1]
    assert bob['client'] == 'bob' and bob['restrictions']['namespaces'] == ['docs', 'helper']
    assert bob['restrictions']['devices'] == {'cb': ['laptop']}
    assert w.events('mirror.applied')
    # One capability, selected: only it and the upstream access it needs.
    plan = w.profiles.mirror('alice', 'carol', capabilities=[R, X], profiles=False, preview=True)
    assert {(m['kind'], m['target']) for m in plan['mirrored']} == {('upstream', 'ops'), ('capability', R)}
    assert plan['skipped'] == [{'kind': 'capability', 'target': X, 'reason': 'not_held_by_source'}]


def test_mirroring_reports_conflicts_and_never_overrides_the_targets_own_state(w):
    allow_direct(w, 'alice', S)
    allow_direct(w, 'alice', F)
    allow_direct(w, 'alice', R)
    # bob denies fetch; bob's ops grant is suspended by a change he has not had reviewed.
    w.profiles.apply([{'op': 'restrict', 'client': 'bob', 'restrictions': {'deny': [F]}}])
    allow_direct(w, 'bob', R)
    w.refresh('ops', (D('restart', 'Restart (changed)', {'type': 'object'}),))
    allow_direct(w, 'alice', R)                                          # alice re-approved for the new revision
    plan = w.profiles.mirror('alice', 'bob', preview=True)
    reasons = {(s['target'], s['reason']) for s in plan['skipped']}
    assert (F, 'denied_for_target') in reasons and (R, 'suspended_for_target') in reasons
    w.profiles.mirror('alice', 'bob', review=plan['review'])
    assert w.allowed('bob', S) and not w.allowed('bob', F) and not w.allowed('bob', R)
    assert w.ev.decide('bob', F).reason == 'explicit deny'
    # Restrictions mirror additively: bob gains alice's limits and keeps his own.
    w.profiles.apply([{'op': 'restrict', 'client': 'alice', 'restrictions': {'deny': ['ops'],
                                                                             'devices': {'cb': ['laptop']}}}])
    plan = w.profiles.mirror('alice', 'bob', grants=False, profiles=False, restrictions=True)
    assert not plan['expands']
    restrictions = json.loads(w.store.query_one("SELECT restrictions FROM principal_restrictions"
                                                " WHERE principal_id = 'bob'")['restrictions'])
    assert restrictions == {'deny': [F, 'ops'], 'devices': {'cb': ['laptop']}}
    with pytest.raises(ProfileError, match='different clients'):
        w.profiles.mirror('alice', 'alice')
    with pytest.raises(ProfileNotFound):
        w.profiles.mirror('alice', 'mallory')


def test_mirrored_permissions_are_independent_of_their_source(w):
    allow_direct(w, 'alice', S)
    w.create('fetcher', F)
    w.assign('fetcher', 'alice')
    plan = w.profiles.mirror('alice', 'bob', preview=True)
    w.profiles.mirror('alice', 'bob', review=plan['review'])
    assert w.allowed('bob', S) and w.allowed('bob', F)
    # Changes to the source after mirroring never reach the target, and the reverse.
    for g in w.reg.grants_for([('principal', 'alice')]):
        w.reg.revoke(g.id)
    w.profiles.apply([{'op': 'unassign', 'profile': 'fetcher', 'client': 'alice'}])
    assert not w.allowed('alice', S) and not w.allowed('alice', F)
    assert w.allowed('bob', S) and w.allowed('bob', F)
    w.profiles.apply([{'op': 'restrict', 'client': 'bob', 'restrictions': {'deny': ['docs']}}])
    assert not w.allowed('bob', S)
    allow_direct(w, 'alice', S)
    assert w.allowed('alice', S)
    assert w.profiles.permissions('alice')['denies'] == []


def test_mirroring_never_copies_credentials_tokens_delegations_or_identities(w, tmp_path):
    from omnilink.auth import hash_token, new_token
    from omnilink.contextbridge import Delegations
    from omnilink.principal_credentials import PrincipalCredentials
    secret_upstream = w.reg.register_upstream(
        'qg', 'mcp', {'transport': 'http', 'url': 'https://qg.example/mcp', 'credential_mode': 'principal',
                      'catalogue': '/qg.json'}, flags={'requires_delegation': True})
    w.ids['qg'] = secret_upstream
    w.refresh('qg', (D('room_list', 'Rooms', {'type': 'object'}),))
    w.reg.update_principal('alice', token_sha256=hash_token(new_token()))
    w.reg.update_principal('bob', token_sha256=hash_token(new_token()))
    allow_direct(w, 'alice', 'mcp:qg/room_list')
    PrincipalCredentials(w.store, w.reg.audit).set('alice', w.reg.get_upstream(secret_upstream), 'alice-secret-token',
                                                   set_by='offline')
    Delegations(w.store, w.reg.audit).create('alice', w.reg.get_upstream(w.ids['docs']), ['local'], 'client-1',
                                             {'access_token': 'alice-access', 'refresh_token': 'alice-refresh',
                                              'expires_at': 0})
    from omnilink import identities
    run, _ = identities.apply(w.store, w.reg.audit, identities.parse_plan(json.dumps({
        'plan_version': 1, 'accounts': {'a': {'provider': 'openai', 'display_name': 'Alice'}},
        'clients': {'c': {'client_type': 'codex', 'evidence_sha256': 'a' * 64}},
        'principals': {'alice': {'account': 'a', 'client': 'c'}}})))
    assert run
    copied = ('principals', 'principal_credentials', 'delegations', 'oauth_clients', 'oauth_grants', 'oauth_tokens',
              'admins', *IDENTITY_TABLES, *VAULT_TABLES)
    # Everything Vault (docs/openbao-secrets-design.md) keeps for alice.
    from omnilink.secrets_api import Access
    from omnilink.vault_approvals import Approvals, review_token
    access, approvals = Access(w.store, w.reg), Approvals(w.store, w.reg.audit)
    access.set_identity('alice', 'approle-agents', 'alice-role-id', 'alice-secret-id', set_by='offline',
                        backend_name='alice-backend')
    access.grant('alice', 'secret/falcon/', ['read', 'write'], approval='writes', created_by='root')
    access.limits('alice', 5, 5)
    access.name('FALCON_KEY', 'secret/falcon/db#password')
    mac = approvals.mac('new-value')
    held = [approvals.hold('alice', 'write', f'secret/falcon/{n}', mac=mac, interface='api', route='private')
            for n in ('approved', 'waiting')]
    entry = w.store.query_one('SELECT * FROM vault_held WHERE id = ?', (held[0],))
    approvals.decide(held[0], 'approve', review_token(entry), admin_id='root')
    referred = w.reg.register_upstream('ref', 'mcp', {'transport': 'http', 'url': 'https://ref.example/mcp',
                                                      'credential_mode': 'principal', 'catalogue': '/ref.json'},
                                       flags={'requires_delegation': True})
    w.ids['ref'] = referred
    w.refresh('ref', (D('list', 'List', {'type': 'object'}),))
    allow_direct(w, 'alice', 'mcp:ref/list')
    with w.store.transaction() as conn:                                    # a credential kept in the vault
        conn.execute("INSERT INTO principal_credentials (id, principal_id, upstream_id, upstream_revision, header,"
                     " scheme, secret_ref, state, created_at, updated_at) VALUES ('vaulted', 'alice', ?, ?,"
                     " 'Authorization', 'Bearer', 'omnilink/upstreams/ref/principals/alice#token', 'active', 'n', 'n')",
                     (referred, w.reg.get_upstream(referred).revision))
    assert all(w.rows(t) for t in VAULT_TABLES)                            # the check below is not vacuous
    files = lambda: {str(p): p.read_bytes() for p in tmp_path.rglob('*')
                     if p.is_file() and not p.name.startswith('profiles.db')}
    files_before = files()
    assert len(files_before) >= 5                       # credential, delegation, role and secret ids, HMAC key
    before = {t: w.rows(t) for t in copied}
    plan = w.profiles.mirror('alice', 'bob', preview=True)
    effective = {c['capability']: c['delegation'] for c in plan['principals']['bob']['effective']['capabilities']}
    assert effective == {'mcp:qg/room_list': 'missing', 'mcp:ref/list': 'missing'}      # bob must link his own
    logged = len(w.rows('audit_events'))
    w.profiles.mirror('alice', 'bob', review=plan['review'])
    written = json.dumps(plan) + json.dumps([list(r) for r in w.rows('audit_events')[logged:]])
    assert not [t for t in ('falcon', 'secret/', 'approle', 'alice-backend', 'omnilink/upstreams', mac) if t in written]
    assert files() == files_before
    for target in ('secret/falcon/approved', 'secret/falcon/waiting'):      # alice's approval is not bob's
        assert approvals.approved('bob', 'write', target, mac=mac) is None
    assert approvals.approved('alice', 'write', 'secret/falcon/approved', mac=mac) == held[0]
    after = {t: w.rows(t) for t in copied}
    for table in copied:                                    # no identity, token, credential or delegation
        assert after[table] == before[table], table
    dump = json.dumps([dict(r) for r in w.store.query('SELECT * FROM audit_events')])
    assert 'alice-secret-token' not in dump and 'alice-access' not in dump
    # Bob holds the grant, but without his own credential nothing is ever sent for him.
    from omnilink.contextbridge import Contracts
    ev = Evaluator(w.reg, delegations=Contracts(w.store))
    assert ev.decide('alice', 'mcp:qg/room_list').allowed
    assert ev.decide('bob', 'mcp:qg/room_list').reason == 'delegation refused'


def test_a_failed_mirror_leaves_the_target_untouched(w, monkeypatch):
    allow_direct(w, 'alice', S)
    allow_direct(w, 'alice', F)
    w.create('ops', R)
    w.assign('ops', 'alice')
    review = w.profiles.mirror('alice', 'bob', preview=True)['review']
    before = {t: w.rows(t) for t in ('grants', 'mission_profile_assignments', 'audit_events', 'policy_state')}
    real = Registry.grant
    calls = []

    def failing(self, *args, **kwargs):
        calls.append(1)
        if len(calls) == 3:
            raise sqlite3.OperationalError('database is locked')
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Registry, 'grant', failing)
    with pytest.raises(sqlite3.OperationalError):
        w.profiles.mirror('alice', 'bob', review=review)
    assert {t: w.rows(t) for t in before} == before
    assert not any(w.allowed('bob', c) for c in (S, F, R))


def test_restrictions_are_per_principal(w):
    w.create('research', S, F)
    w.apply({'op': 'assign', 'profile': 'research', 'client': 'alice'},
            {'op': 'assign', 'profile': 'research', 'client': 'bob'})
    w.profiles.apply([{'op': 'restrict', 'client': 'alice', 'restrictions': {'deny': [F],
                                                                             'devices': {'cb': []}}}])
    assert not w.allowed('alice', F) and w.allowed('bob', F)
    with w.store.snapshot() as conn:
        assert device_limit(conn, 'alice', 'cb') == frozenset() and device_limit(conn, 'bob', 'cb') is None


def test_every_profile_change_is_audited_without_definitions(w):
    w.profiles.create('research', {'description': 'Confidential mission: falcon', 'allow': [w.entry(S)]}, by='root')
    w.assign('research', 'alice')
    w.profiles.update('research', {'allow': []}, by='root')
    w.profiles.apply([{'op': 'restrict', 'client': 'alice', 'restrictions': {'deny': [F]}}], by='root')
    w.profiles.apply([{'op': 'unassign', 'profile': 'research', 'client': 'alice'}], by='root')
    w.profiles.retire('research', by='root')
    kinds = w.events('profile.') + w.events('principal.restricted') + w.events('permissions.')
    assert kinds == ['profile.created', 'profile.assigned', 'profile.versioned', 'profile.unassigned',
                     'profile.retired', 'principal.restricted', 'permissions.applied', 'permissions.applied',
                     'permissions.applied']
    dump = json.dumps([dict(r) for r in w.store.query('SELECT * FROM audit_events')])
    assert 'falcon' not in dump                                                  # metadata only
    assigned = w.reg.audit.events('profile.assigned')[0]
    assert assigned['principal_id'] == 'alice' and json.loads(assigned['detail'])['admin_id'] == 'root'


# -- device limits at the send boundary, against a real ContextBridge --------------------------------------------

async def test_device_limits_narrow_a_delegation_at_send_and_never_widen_it(tmp_path, monkeypatch):
    pytest.importorskip('contextbridge')
    from fastmcp.exceptions import ToolError
    from test_contextbridge import delegate, ignoring_requested_devices, start
    ignoring_requested_devices(monkeypatch)
    w, close = await start(tmp_path, alice=('mcp:cb/read_file', 'mcp:cb/list_devices'))
    try:
        # OmniLink lets alice name local and workstation; the owner approved local in ContextBridge.
        await delegate(w.runtime, w.bridge, 'alice', devices=('local', 'workstation'))
        profiles = Profiles(w.runtime.registry)
        async with w.client() as c:
            assert await c.call_tool('cb__read_file', {'path': 'hello.txt', 'device': 'local'}) is not None
        # Her own restrictions now allow only workstation: local is refused before anything is sent.
        profiles.apply([{'op': 'restrict', 'client': 'alice', 'restrictions': {'devices': {'cb': ['workstation']}}}])
        async with w.client() as c:
            before = len(w.audit())
            with pytest.raises(ToolError):
                await c.call_tool('cb__read_file', {'path': 'hello.txt', 'device': 'local'})
            assert len(w.audit()) == before                                    # never reached ContextBridge
            listed = await c.call_tool('cb__list_devices', {})
            assert listed.structured_content == {'devices': []}                # local is not listed either
        # Recorded as a call that was not sent (local is delegated, so the limit is the cause).
        results = [json.loads(e['detail']) for e in w.runtime.registry.audit.events('invoke.result')
                   if e['principal_id'] == 'alice' and e['capability_id'] == 'mcp:cb/read_file']
        assert results[-1]['reason'] == 'not_sent' and results[0]['status'] == 'completed'
        # A limit naming a device the delegation lacks adds nothing: rig is never sent.
        change = [{'op': 'restrict', 'client': 'alice', 'restrictions': {'devices': {'cb': ['local', 'rig']}}}]
        profiles.apply(change, review=profiles.preview(change)['review'])
        async with w.client() as c:
            assert await c.call_tool('cb__read_file', {'path': 'hello.txt', 'device': 'local'}) is not None
            before = len(w.audit())
            with pytest.raises(ToolError):
                await c.call_tool('cb__read_file', {'path': 'hello.txt', 'device': 'rig'})
            assert len(w.audit()) == before
    finally:
        await close()


async def test_device_limits_cover_both_devices_of_a_copy_and_its_jobs(tmp_path, monkeypatch):
    pytest.importorskip('contextbridge')
    from fastmcp.exceptions import ToolError
    from test_contextbridge import delegate, ignoring_requested_devices, start
    ignoring_requested_devices(monkeypatch)
    scopes = ('computer:read', 'computer:write')
    w, close = await start(tmp_path, alice=('mcp:cb/copy_file', 'mcp:cb/copy_status'),
                           bridge_kwargs={'allow_scopes': scopes, 'writable': True})
    try:
        await delegate(w.runtime, w.bridge, 'alice', devices=('local', 'workstation'), scopes=scopes)
        profiles = Profiles(w.runtime.registry)
        paths = {'source_path': 'hello.txt', 'destination_path': 'copy.txt'}
        async with w.client() as c:
            done = (await c.call_tool('cb__copy_file', paths)).structured_content
            assert done['state'] == 'completed'
        # Both devices stay delegated; her restrictions now allow only workstation.
        profiles.apply([{'op': 'restrict', 'client': 'alice', 'restrictions': {'devices': {'cb': ['workstation']}}}])
        async with w.client() as c:
            before = len(w.audit())
            for named in ('source_device', 'destination_device'):              # the other is ``local``
                with pytest.raises(ToolError):
                    await c.call_tool('cb__copy_file', {**paths, named: 'workstation'})
            assert len(w.audit()) == before                                    # never reached ContextBridge
            assert (await c.call_tool('cb__copy_status', {})).structured_content == {'jobs': []}
    finally:
        await close()


def test_delegate_fills_its_request_from_a_profile_template(w, capsys):
    from types import SimpleNamespace
    from omnilink.admin import AdminError, _delegation_request
    w.profiles.create('field', {'devices': {'cb': ['laptop', 'desk']},
                                'contextbridge': {'cb': {'scopes': ['computer:read', 'computer:write'],
                                                         'devices': ['laptop', 'desk']}}})
    w.profiles.apply([{'op': 'assign', 'profile': 'field', 'client': 'alice'},
                      {'op': 'restrict', 'client': 'alice', 'restrictions': {'devices': {'cb': ['laptop']}}}])
    args = lambda **kw: SimpleNamespace(**{'principal': 'alice', 'namespace': 'cb', 'device': None, 'scope': None,
                                           'profile': 'field', **kw})
    assert _delegation_request(w.reg, args()) == (['laptop'], ['computer:read', 'computer:write'])
    assert _delegation_request(w.reg, args(scope=['computer:read'])) == (['laptop'], ['computer:read'])
    assert _delegation_request(w.reg, args(profile=None)) == (['local'], ['computer:read'])
    assert 'do not let it name local' in capsys.readouterr().err                 # outside its limits: warned
    with pytest.raises(AdminError, match='not assigned'):
        _delegation_request(w.reg, args(principal='bob'))
    assert w.rows('delegations') == []


def test_a_definition_read_back_can_be_sent_again_and_restrictions_are_shown(w):
    w.create('mixed', S, 'a2a:helper', deny=['ops'], devices={'cb': ['laptop']})
    shown = w.profiles.get('mixed')['definition']
    assert 'a2a:helper' in {e['target'] for e in shown['allow']} and all('current' in e for e in shown['allow'])
    result = w.profiles.update('mixed', shown, expected_version=1)                # sent back as read
    assert result['version'] == 2 and result['principals'] == {}
    versions = w.store.query('SELECT digest FROM mission_profile_versions ORDER BY version')
    assert versions[0]['digest'] == versions[1]['digest']                         # the same content exactly
    with pytest.raises(ProfileError):
        w.profiles.update('mixed', {'allow': [{**shown['allow'][0], 'current': 'yes'}]})
    assert w.profiles.permissions('alice')['restrictions'] is None
    w.profiles.apply([{'op': 'restrict', 'client': 'alice', 'restrictions': {'deny': [F], 'devices': {'cb': []}}}])
    assert w.profiles.permissions('alice')['restrictions'] == {'deny': [F], 'devices': {'cb': []}}


@pytest.mark.parametrize('start', [11, 12, 13, 14, 15])
def test_existing_records_survive_the_profiles_migration(tmp_path, start):
    from omnilink.core.store import LATEST, MIGRATIONS, _split_sql
    path = tmp_path / 'old.db'
    conn = sqlite3.connect(path)
    for version, sql in MIGRATIONS:
        if version <= start:
            for statement in _split_sql(sql):
                conn.execute(statement)
    conn.execute(f'PRAGMA user_version = {start}')
    conn.execute("INSERT INTO principals (id, created_at) VALUES ('alice', 'n')")
    conn.execute("INSERT INTO provider_accounts VALUES ('acct-1', 'openai', 'Alice', 'active', NULL, 'n', 'n')")
    conn.execute("INSERT INTO client_registrations VALUES ('client-1', 'codex', 'attested', ?, 'active', NULL, 'n', 'n')",
                 ('a' * 64,))
    conn.execute("INSERT INTO identity_associations (id, principal_id, provider_account_id, client_registration_id,"
                 " state, created_at, updated_at) VALUES ('assoc-1', 'alice', 'acct-1', 'client-1', 'active', 'n', 'n')")
    conn.execute("INSERT INTO upstreams (id, namespace, protocol, destination, created_at, updated_at)"
                 " VALUES ('u', 'qg', 'mcp', '{}', 'n', 'n')")
    conn.execute("INSERT INTO principal_credentials (id, principal_id, upstream_id, upstream_revision, header,"
                 " secret_file, state, created_at, updated_at) VALUES ('c', 'alice', 'u', 1, 'Authorization', '/f',"
                 " 'active', 'n', 'n')")
    tables = [*IDENTITY_TABLES]
    if start >= 14:
        conn.execute("INSERT INTO vault_grants (principal_id, prefix, operations, created_at)"
                     " VALUES ('alice', 'secret/p/', '[\"read\"]', 'n')")
        conn.execute("INSERT INTO vault_limits VALUES ('alice', 5, 5)")
        tables += ['vault_grants', 'vault_limits', 'vault_switch']
    if start >= 15:
        conn.execute("INSERT INTO vault_held VALUES (?, 'alice', 'read', 'secret/p/k', NULL, NULL, 'api', 'private',"
                     " 'approved', 'root', 'n', 'n', 'n')", ('h' * 24,))
        tables += ['vault_held']
    conn.commit()
    read = lambda q: {'credentials': [tuple(r) for r in q('SELECT id, principal_id, secret_file, state FROM'
                                                          ' principal_credentials')],
                      'principals': [tuple(r) for r in q('SELECT id, created_at FROM principals')],
                      **{t: [tuple(r) for r in q(f'SELECT * FROM {t} ORDER BY 1, 2')] for t in tables}}
    before = read(lambda sql: conn.execute(sql).fetchall())
    conn.close()
    path.chmod(0o600)
    store = Store(path)
    try:
        assert store.schema_version == LATEST and store.pre_migration_backup is not None
        assert read(store.query) == before
        for table in ('mission_profiles', 'mission_profile_assignments', 'principal_restrictions'):
            assert store.query(f'SELECT * FROM {table}') == []                 # nobody gains or loses anything
    finally:
        store.close()
