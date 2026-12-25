"""OmniLink Vault, phase 5c.4: the Access page's g-* membership sync under concurrency.

The backend replaces a group's whole member list and offers no compare-and-set. Two
syncs that share a group (two principals in one project, or two administrators) must
not overwrite each other, and a group changed by someone else while OmniLink writes it
is reported, never passed over in silence. A fake backend makes the timing exact."""
import asyncio

import httpx

from omnilink.vault_management import Manager, Session

ENTITY = {'claude-code': 'e-claude', 'reader': 'e-reader'}


class Backend:
    """Groups and entities in memory; a GET yields first, so two syncs interleave."""

    def __init__(self, groups, *, counted=True):
        self.groups = {name: list(members) for name, members in groups.items()}
        self.index = {name: 1 for name in groups}       # modify_index: one per write, as both backends
        self.counted = counted
        self.before_post = None             # called once before a POST: someone else's change
        self.after_post = None              # called once after a POST: someone else's change

    def outside(self, name, change):
        """Another administrator's write to the group (counted like any write)."""
        change(self.groups[name])
        self.index[name] += 1

    async def call(self, method, path, *, token=None, body=None):
        await asyncio.sleep(0.01)
        name = path.rsplit('/', 1)[1]
        if '/identity/entity/name/' in path:
            ident = name.removeprefix('principal-')
            return httpx.Response(200, json={'data': {'id': ENTITY[ident], 'direct_group_ids': []}})
        if name not in self.groups:
            return httpx.Response(404)
        if method == 'GET':
            data = {'id': f'id-{name}', 'member_entity_ids': list(self.groups[name])}
            if self.counted:
                data['modify_index'] = self.index[name]
            return httpx.Response(200, json={'data': data})
        if self.before_post is not None:
            change, self.before_post = self.before_post, None
            change(self)
        self.groups[name] = list(body['member_entity_ids'])
        self.index[name] += 1
        if self.after_post is not None:
            change, self.after_post = self.after_post, None
            change(self)
        return httpx.Response(204)


def manager(backend):
    m = Manager.__new__(Manager)          # only the membership code runs: no connections
    m._group_locks = {}
    m._call = backend.call
    return m


def session():
    return Session(id='s', admin_id='root', binding=('owner', 'x'), token='t', signed_in_at=0.0, started=0.0,
                   expires=1e9, active=0.0)


async def test_two_syncs_sharing_a_group_keep_both_changes():
    backend = Backend({'g-qg-ro': ['e-other'], 'g-qg-rw': [], 'g-qg-rwd': []})
    m, s = manager(backend), session()
    one, two = await asyncio.gather(
        m.sync_memberships(s, 'alice', 'claude-code', ['qg'], {'qg': 'ro'}),
        m.sync_memberships(s, 'bob', 'reader', ['qg'], {'qg': 'ro'}))
    assert sorted(backend.groups['g-qg-ro']) == ['e-claude', 'e-other', 'e-reader']
    assert one['changed'] == two['changed'] == ['g-qg-ro'] and one['conflict'] == two['conflict'] == []


async def test_a_group_changed_by_someone_else_meanwhile_is_reported():
    backend = Backend({'g-qg-ro': ['e-other'], 'g-qg-rw': ['e-claude'], 'g-qg-rwd': []})
    backend.after_post = lambda b: b.outside('g-qg-ro', lambda m: m.remove('e-other'))   # another administrator
    done = await manager(backend).sync_memberships(session(), 'alice', 'claude-code', ['qg'], {'qg': 'ro'})
    assert done['changed'] == ['g-qg-ro', 'g-qg-rw'] and done['conflict'] == ['g-qg-ro']
    assert backend.groups['g-qg-rw'] == []


async def test_only_this_principal_changes_and_missing_groups_are_reported():
    backend = Backend({'g-qg-ro': ['e-other', 'e-claude'], 'g-qg-rw': ['e-reader']})
    done = await manager(backend).sync_memberships(session(), 'alice', 'claude-code', ['qg', 'gone'],
                                                   {'qg': 'rwd'})
    assert backend.groups == {'g-qg-ro': ['e-other'], 'g-qg-rw': ['e-reader']}
    assert done == {'principal': 'alice', 'changed': ['g-qg-ro'], 'no_group': ['g-qg-rwd'], 'conflict': []}


async def test_a_change_between_the_read_and_the_write_is_reported_not_lost_in_silence():
    """Review 2, P2-02: another writer adds a member after OmniLink's read and before its
    write. The backend has no compare-and-set, so OmniLink's full-list write replaces it;
    the read-back then shows two writes since the read, and the group is reported."""
    backend = Backend({'g-qg-ro': ['e-other'], 'g-qg-rw': [], 'g-qg-rwd': []})
    backend.before_post = lambda b: b.outside('g-qg-ro', lambda m: m.append('e-late'))
    done = await manager(backend).sync_memberships(session(), 'alice', 'claude-code', ['qg'], {'qg': 'ro'})
    assert backend.groups['g-qg-ro'] == ['e-other', 'e-claude']       # e-late was overwritten ...
    assert done['changed'] == ['g-qg-ro'] and done['conflict'] == ['g-qg-ro']    # ... and that is reported


async def test_a_group_whose_writes_cannot_be_counted_is_reported():
    backend = Backend({'g-qg-ro': [], 'g-qg-rw': [], 'g-qg-rwd': []}, counted=False)
    done = await manager(backend).sync_memberships(session(), 'alice', 'claude-code', ['qg'], {'qg': 'ro'})
    assert backend.groups['g-qg-ro'] == ['e-claude'] and done['conflict'] == ['g-qg-ro']
