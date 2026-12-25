"""Phase 3a-2: generic task ledger, ownership and operation-specific authorization (invariant 4)."""
import sqlite3
import time

import pytest

from core_fixtures import World
from omnilink.core.adapter import CancelResult, ContractError, Limits, TaskState
from omnilink.core.dispatch import Denied, StreamClosed
from omnilink.core.model import CapabilityDescriptor as D
from omnilink.core.tasks import NOT_PERMITTED, TaskLedger, transition_allowed

JOB = 'faketask:job/job'


@pytest.fixture
def world(tmp_path):
    w = World(tmp_path / 'core.db', limits=Limits(cancel_timeout=0.2, task_call_timeout=0.5))
    w.allow('alice', JOB)
    yield w
    w.close()


def revoke_capability(world, principal):
    grant = [g for g in world.reg.grants_for([('principal', principal)]) if g.target == JOB][0]
    world.reg.revoke(grant.id)


async def test_send_creates_an_owned_task_and_never_stores_payloads(world):
    view = await world.ledger.send('alice', JOB, {'need_input': False}, context_id='ctx-1')
    assert (view.owner_principal_id, view.state, view.context_id) == ('alice', TaskState.WORKING, 'ctx-1')
    assert view.artifact_json == '{"accepted":true}'
    row = world.store.query_one('SELECT * FROM tasks WHERE id = ?', (view.id,))
    assert row['upstream_ref'] == 'up-1' and row['upstream_id'] == world.ids['job']
    assert row['capability_revision'] == world.reg.binding_for('capability', JOB).capability_revision
    assert [e['kind'] for e in world.ledger.events(view.id)] == ['created', 'started']
    assert 'accepted' not in str([dict(e) for e in world.ledger.events(view.id)])


async def test_send_is_an_authorized_invocation(world):
    with pytest.raises(Denied, match='no upstream access'):
        await world.ledger.send('bob', JOB, {})
    assert world.store.query_one('SELECT COUNT(*) FROM tasks')[0] == 0
    with pytest.raises(Denied, match='do not match'):
        await world.ledger.send('alice', JOB, {'need_input': 'yes'})


async def test_contexts_have_owners(world):
    await world.ledger.send('alice', JOB, {}, context_id='ctx-1')
    world.allow('bob', JOB)
    with pytest.raises(Denied, match='context belongs to another principal'):
        await world.ledger.send('bob', JOB, {}, context_id='ctx-1')
    assert world.store.query_one('SELECT COUNT(*) FROM tasks')[0] == 1
    with pytest.raises(ContractError):
        await world.ledger.send('alice', JOB, {}, context_id='')


async def test_only_the_owner_or_a_granted_operator_may_operate(world):
    view = await world.ledger.send('alice', JOB, {})
    world.allow('bob', JOB)
    for operation in ('get', 'cancel'):
        with pytest.raises(Denied, match=NOT_PERMITTED):
            await getattr(world.ledger, operation)('bob', view.id)
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await world.ledger.get('alice', 'no-such-task')          # same message as a foreign task
    world.ledger.grant_operator(view.id, 'bob', ['get'])
    assert (await world.ledger.get('bob', view.id)).state == TaskState.WORKING
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await world.ledger.cancel('bob', view.id)                # get only
    # An operator grant is not enough without policy: carol is granted the operation but not the capability.
    world.ledger.grant_operator(view.id, 'carol', ['get'])
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await world.ledger.get('carol', view.id)
    world.ledger.revoke_operator(view.id, 'bob')
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await world.ledger.get('bob', view.id)
    assert world.reg.audit.events('task.denied')
    with pytest.raises(ValueError):
        world.ledger.grant_operator(view.id, 'bob', ['admin'])


async def test_revocation_applies_to_running_work(world):
    view = await world.ledger.send('alice', JOB, {})
    revoke_capability(world, 'alice')
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await world.ledger.get('alice', view.id)
    assert await world.ledger.enforce_revocations() == [view.id]
    row = world.store.query_one('SELECT state, cancel_state FROM tasks WHERE id = ?', (view.id,))
    assert (row['state'], row['cancel_state']) == ('cancelled', 'confirmed')


@pytest.mark.parametrize('cancel_result', [CancelResult.UNSUPPORTED, CancelResult.SENT, CancelResult.UNCONFIRMED])
async def test_unconfirmed_revocation_cancel_is_recorded_as_abandoned(world, cancel_result):
    view = await world.ledger.send('alice', JOB, {})
    world.tasks_adapter.cancel_result = cancel_result
    revoke_capability(world, 'alice')
    assert await world.ledger.enforce_revocations() == [view.id]
    row = world.store.query_one('SELECT state, cancel_state FROM tasks WHERE id = ?', (view.id,))
    assert (row['state'], row['cancel_state']) == ('abandoned', str(cancel_result))
    assert world.tasks_adapter.cancels == ['up-1']


async def test_revocation_after_an_upstream_change_abandons_without_contacting_the_new_destination(world):
    view = await world.ledger.send('alice', JOB, {})
    world.reg.update_upstream(world.ids['job'], destination={'url': 'https://moved.example'})
    assert await world.ledger.enforce_revocations() == [view.id]
    row = world.store.query_one('SELECT state, cancel_state FROM tasks WHERE id = ?', (view.id,))
    assert (row['state'], row['cancel_state']) == ('abandoned', 'unsupported')
    assert world.tasks_adapter.cancels == []


@pytest.mark.parametrize('cancel_result,state,cancel_state', [
    (CancelResult.CONFIRMED, 'cancelled', 'confirmed'),
    (CancelResult.SENT, 'working', 'sent'),
    (CancelResult.UNCONFIRMED, 'working', 'unconfirmed'),
    (CancelResult.UNSUPPORTED, 'working', 'unsupported'),
])
async def test_cancel_records_only_what_is_known(world, cancel_result, state, cancel_state):
    view = await world.ledger.send('alice', JOB, {})
    world.tasks_adapter.cancel_result = cancel_result
    after = await world.ledger.cancel('alice', view.id)
    assert (after.state, after.cancel_state) == (state, cancel_state)
    kinds = [e['kind'] for e in world.ledger.events(view.id)]
    assert kinds[-2:] == ['cancel_requested', 'cancel']


async def test_continue_requires_input_required_and_valid_arguments(world):
    view = await world.ledger.send('alice', JOB, {'need_input': True})
    assert view.state == TaskState.INPUT_REQUIRED
    with pytest.raises(Denied, match='do not match'):
        await world.ledger.continue_task('alice', view.id, {'need_input': 'no'})
    after = await world.ledger.continue_task('alice', view.id, {'need_input': False})
    assert after.state == TaskState.WORKING and world.tasks_adapter.continued == [('up-1', {'need_input': False})]
    with pytest.raises(Denied, match='not waiting for input'):
        await world.ledger.continue_task('alice', view.id, {})


async def test_capability_change_suspends_operations_on_existing_tasks(world):
    view = await world.ledger.send('alice', JOB, {})
    world.refresh('job', [D('job', 'Long job, now destructive', {'type': 'object'})])
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await world.ledger.get('alice', view.id)
    # Re-approving the changed capability does not restore authority over a task created
    # under the old revision.
    grant = [g for g in world.reg.grants_for([('principal', 'alice')], state='suspended') if g.target == JOB][0]
    world.reg.approve(grant.id, world.reg.binding_for('capability', JOB))
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await world.ledger.get('alice', view.id)


async def test_identical_refresh_keeps_authority_over_existing_tasks(world):
    view = await world.ledger.send('alice', JOB, {})
    world.refresh('job')   # new snapshot, same capability revision
    assert (await world.ledger.get('alice', view.id)).state == TaskState.WORKING


async def test_subscription_follows_updates_until_terminal(world):
    view = await world.ledger.send('alice', JOB, {})
    world.tasks_adapter.subscription = [TaskState.WORKING, TaskState.COMPLETED, TaskState.WORKING]
    updates = [u async for u in await world.ledger.subscribe('alice', view.id)]
    assert [u.state for u in updates] == [TaskState.WORKING, TaskState.COMPLETED]
    assert updates[-1].artifact_json == '{"state":"completed"}'


async def test_subscription_is_closed_when_authority_is_lost(world):
    view = await world.ledger.send('alice', JOB, {})
    world.tasks_adapter.subscription = [TaskState.WORKING, lambda: revoke_capability(world, 'alice'),
                                        TaskState.COMPLETED]
    stream = await world.ledger.subscribe('alice', view.id)
    assert (await anext(stream)).state == TaskState.WORKING
    with pytest.raises(StreamClosed, match='authorization revoked'):
        await anext(stream)
    assert world.store.query_one('SELECT state FROM tasks WHERE id = ?', (view.id,))[0] == 'working'


async def test_operator_subscription_closes_when_the_operator_grant_is_revoked(world):
    view = await world.ledger.send('alice', JOB, {})
    world.allow('bob', JOB)
    world.ledger.grant_operator(view.id, 'bob', ['subscribe'])
    world.tasks_adapter.subscription = [TaskState.WORKING, lambda: world.ledger.revoke_operator(view.id, 'bob'),
                                        TaskState.COMPLETED]
    stream = await world.ledger.subscribe('bob', view.id)
    await anext(stream)
    with pytest.raises(StreamClosed, match='authorization revoked'):
        await anext(stream)


async def test_invalid_transitions_are_recorded_not_applied(world):
    view = await world.ledger.send('alice', JOB, {})
    world.tasks_adapter.subscription = [TaskState.COMPLETED, TaskState.WORKING]
    updates = [u async for u in await world.ledger.subscribe('alice', view.id)]
    assert [u.state for u in updates] == [TaskState.COMPLETED]
    assert not transition_allowed(TaskState.COMPLETED, TaskState.WORKING)
    assert not transition_allowed(TaskState.WORKING, TaskState.SUBMITTED)
    assert transition_allowed(TaskState.UNCERTAIN, TaskState.COMPLETED)


@pytest.mark.parametrize('behaviour,state', [('not_sent', 'failed'), ('error', 'uncertain'), ('hang', 'uncertain')])
async def test_start_outcomes(world, behaviour, state):
    world.tasks_adapter.start_behaviour = behaviour
    # Long enough for the audited authorization on a slow runner (0.1 s was not, once in
    # CI), short enough that the hanging start is abandoned at the deadline.
    view = await world.ledger.send('alice', JOB, {}, deadline=time.monotonic() + 0.5)
    assert view.state == state
    if behaviour == 'hang':
        assert world.tasks_adapter.cancels == [None]   # cancellation attempted; no upstream reference yet


async def test_reconcile_after_restart(world):
    working = await world.ledger.send('alice', JOB, {})
    world.tasks_adapter.start_behaviour = 'error'
    lost = await world.ledger.send('alice', JOB, {})
    world.tasks_adapter.start_behaviour = 'ok'
    # A task whose start was never confirmed (crash between insert and start).
    world.store._conn.execute("UPDATE tasks SET state = 'submitted' WHERE id = ?", (lost.id,))
    world.tasks_adapter.tasks['up-1'] = TaskState.COMPLETED      # finished while we were down
    restarted = TaskLedger(world.dispatcher)
    touched = await restarted.reconcile()
    states = dict(world.store.query('SELECT id, state FROM tasks'))
    assert states[working.id] == 'completed' and states[lost.id] == 'uncertain'
    assert set(touched) == {working.id, lost.id}
    third = await world.ledger.send('alice', JOB, {})
    world.tasks_adapter.status_behaviour = 'error'
    await restarted.reconcile()
    assert world.store.query_one('SELECT state FROM tasks WHERE id = ?', (third.id,))[0] == 'uncertain'


async def test_task_events_are_append_only(world):
    view = await world.ledger.send('alice', JOB, {})
    conn = world.store._conn
    for sql in ("UPDATE task_events SET kind = 'x'", 'DELETE FROM task_events',
                f"INSERT OR REPLACE INTO task_events (id, task_id, at, kind) VALUES (1, '{view.id}', 'now', 'forged')"):
        with pytest.raises(sqlite3.DatabaseError, match='append-only'):
            conn.execute(sql)


# -- review 6064976051 -----------------------------------------------------------------------------

import asyncio  # noqa: E402

from omnilink.core.hooks import HookVerdict, Stage  # noqa: E402
from omnilink.core.tasks import BUSY  # noqa: E402


class _Hook:
    def __init__(self, stage, fn, name='hook'):
        self.name, self.stage, self.fn, self.mandatory = name, stage, fn, True

    async def __call__(self, context):
        result = self.fn(context)
        return result if isinstance(result, HookVerdict) else HookVerdict.allow()


def hooked(tmp_path, *hooks):
    w = World(tmp_path / 'hooked.db', hooks=hooks, limits=Limits(cancel_timeout=0.2, task_call_timeout=0.5))
    w.allow('alice', JOB)
    return w


async def test_operator_revoked_during_continue_guardrails_is_refused_at_send(tmp_path):
    holder = {}

    def revoke(context):
        if context.principal_id == 'bob':
            holder['w'].ledger.revoke_operator(holder['task'], 'bob')
    w = holder['w'] = hooked(tmp_path, _Hook(Stage.PRE_INVOKE, revoke))
    view = await w.ledger.send('alice', JOB, {'need_input': True})
    holder['task'] = view.id
    w.allow('bob', JOB)
    w.ledger.grant_operator(view.id, 'bob', ['continue'])
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await w.ledger.continue_task('bob', view.id, {})
    assert w.tasks_adapter.continued == []
    assert w.store.query_one('SELECT COUNT(*) FROM task_claims')[0] == 0    # claim released
    w.close()


async def test_a_deferred_subscription_is_authorized_when_it_starts(world):
    view = await world.ledger.send('alice', JOB, {})
    world.tasks_adapter.subscription = [TaskState.COMPLETED]
    stream = await world.ledger.subscribe('alice', view.id)
    revoke_capability(world, 'alice')
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await anext(stream)


async def test_nothing_is_released_after_revocation_during_a_network_wait(world):
    view = await world.ledger.send('alice', JOB, {})
    world.tasks_adapter.on_status = lambda: revoke_capability(world, 'alice')
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await world.ledger.get('alice', view.id)


async def test_updates_for_another_reference_are_recorded_and_withheld(world):
    view = await world.ledger.send('alice', JOB, {})
    world.tasks_adapter.status_behaviour = 'other_ref'
    after = await world.ledger.get('alice', view.id)
    assert after.state == TaskState.WORKING and after.artifact_json is None
    assert world.ledger.events(view.id)[-1]['kind'] == 'invalid_reference'


async def test_a_duplicate_upstream_reference_is_refused(world):
    world.tasks_adapter.fixed_ref = 'same'
    first = await world.ledger.send('alice', JOB, {})
    second = await world.ledger.send('alice', JOB, {})
    assert first.state == TaskState.WORKING
    assert second.state == TaskState.UNCERTAIN and second.artifact_json is None
    kinds = [e['kind'] for e in world.ledger.events(second.id)]
    assert 'invalid_reference' in kinds


async def test_concurrent_continuations_send_once(world):
    view = await world.ledger.send('alice', JOB, {'need_input': True})
    world.tasks_adapter.continue_gate = gate = asyncio.Event()
    first = asyncio.create_task(world.ledger.continue_task('alice', view.id, {}))
    while world.store.query_one('SELECT COUNT(*) FROM task_claims')[0] == 0:
        await asyncio.sleep(0.005)
    with pytest.raises(Denied, match=BUSY):
        await world.ledger.continue_task('alice', view.id, {})
    gate.set()
    assert (await first).state == TaskState.WORKING
    assert len(world.tasks_adapter.continued) == 1


@pytest.mark.parametrize('cancel_result,state,fence', [(CancelResult.CONFIRMED, 'cancelled', 0),
                                                       (CancelResult.SENT, 'uncertain', 1)])
async def test_continuation_cancelled_by_the_caller_attempts_an_upstream_cancel(world, cancel_result, state, fence):
    view = await world.ledger.send('alice', JOB, {'need_input': True})
    world.tasks_adapter.continue_gate = asyncio.Event()
    task = asyncio.create_task(world.ledger.continue_task('alice', view.id, {}))
    # Sent: past the claim, the guardrails and the send boundary (the claim row
    # alone appears before those, and a cancel there refuses the continuation).
    await asyncio.wait_for(world.tasks_adapter.continue_entered.wait(), 10)
    world.tasks_adapter.cancel_result = cancel_result
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    row = world.store.query_one('SELECT state, cancel_state FROM tasks WHERE id = ?', (view.id,))
    assert (row['state'], row['cancel_state']) == (state, str(cancel_result))
    assert len(world.tasks_adapter.cancels) == 1          # attempted with the task's reference
    # An unconfirmed outcome keeps the fence (marked uncertain) until reconciliation.
    assert world.store.query_one("SELECT COUNT(*) FROM task_claims")[0] == fence
    if fence:
        assert world.store.query_one("SELECT state FROM task_claims")[0] == 'uncertain'


async def test_task_artifacts_and_status_pass_post_invoke_guardrails(tmp_path):
    w = hooked(tmp_path, _Hook(Stage.POST_INVOKE,
                               lambda c: HookVerdict.deny('no') if c.payload_kind == 'artifact' else None))
    view = await w.ledger.send('alice', JOB, {})
    assert view.state == TaskState.WORKING and view.artifact_json is None
    w.close()


async def test_internal_upstream_actions_are_audited_first(world):
    view = await world.ledger.send('alice', JOB, {})
    revoke_capability(world, 'alice')
    await world.ledger.enforce_revocations()
    intent = world.reg.audit.events('task.cancel_intent')
    assert intent and f'"task_id":"{view.id}"' in intent[-1]['detail']
    other = await _second_owner_task(world)
    await world.ledger.reconcile()
    assert any(f'"task_id":"{other}"' in e['detail'] for e in world.reg.audit.events('task.reconcile_intent'))


async def _second_owner_task(world):
    world.allow('bob', JOB)
    return (await world.ledger.send('bob', JOB, {})).id


async def test_reconcile_never_contacts_an_upstream_without_its_audit_record(world):
    await world.ledger.send('alice', JOB, {})
    world.store._conn.execute(
        "CREATE TEMP TRIGGER no_intent BEFORE INSERT ON main.audit_events WHEN NEW.kind = 'task.reconcile_intent'"
        " BEGIN SELECT RAISE(ABORT, 'disk full'); END")
    await world.ledger.reconcile()
    assert world.tasks_adapter.status_calls == 0


async def test_a_start_that_could_not_be_recorded_is_recovered_by_request_id(world):
    world.store._conn.execute(
        "CREATE TEMP TRIGGER lose_start BEFORE UPDATE OF upstream_ref ON main.tasks WHEN NEW.upstream_ref IS NOT NULL"
        " BEGIN SELECT RAISE(ABORT, 'disk full'); END")
    view = await world.ledger.send('alice', JOB, {})
    assert view.state == TaskState.UNCERTAIN
    row = world.store.query_one('SELECT state, upstream_ref, request_id FROM tasks WHERE id = ?', (view.id,))
    assert (row['state'], row['upstream_ref']) == ('submitted', None) and row['request_id']
    world.store._conn.execute('DROP TRIGGER lose_start')
    await TaskLedger(world.dispatcher).reconcile()
    row = world.store.query_one('SELECT state, upstream_ref FROM tasks WHERE id = ?', (view.id,))
    assert (row['state'], row['upstream_ref']) == ('working', 'up-1')


async def test_uncertain_tasks_without_a_reference_are_cancelled_on_revocation(world):
    world.tasks_adapter.start_behaviour = 'error'
    view = await world.ledger.send('alice', JOB, {})
    assert view.state == TaskState.UNCERTAIN
    revoke_capability(world, 'alice')
    world.tasks_adapter.cancel_result = CancelResult.SENT
    assert await world.ledger.enforce_revocations() == [view.id]
    assert world.tasks_adapter.cancels == [None]            # by request ID: no reference exists
    row = world.store.query_one('SELECT state, cancel_state FROM tasks WHERE id = ?', (view.id,))
    assert (row['state'], row['cancel_state']) == ('abandoned', 'sent')


async def test_reconcile_never_contacts_a_replaced_target(world):
    view = await world.ledger.send('alice', JOB, {})
    world.reg.update_upstream(world.ids['job'], destination={'url': 'https://moved.example'})
    world.refresh('job')
    calls = (world.tasks_adapter.status_calls, list(world.tasks_adapter.cancels))
    await TaskLedger(world.dispatcher).reconcile()
    assert (world.tasks_adapter.status_calls, world.tasks_adapter.cancels) == calls
    row = world.store.query_one('SELECT state, cancel_state FROM tasks WHERE id = ?', (view.id,))
    assert (row['state'], row['cancel_state']) == ('abandoned', 'unsupported')


async def test_reconcile_clears_a_stale_fence_only_when_the_task_is_terminal(world):
    view = await world.ledger.send('alice', JOB, {'need_input': True})
    world.store._conn.execute("INSERT INTO task_claims VALUES (?, 'continue', 'stale', 'dead-instance', 'uncertain', 'then')",
                              (view.id,))
    await TaskLedger(world.dispatcher).reconcile()
    assert world.store.query_one('SELECT COUNT(*) FROM task_claims')[0] == 1      # input_required: kept
    world.tasks_adapter.tasks['up-1'] = TaskState.COMPLETED
    await TaskLedger(world.dispatcher).reconcile()
    assert world.store.query_one('SELECT COUNT(*) FROM task_claims')[0] == 0      # terminal: cleared
    assert 'claim_cleared' in [e['kind'] for e in world.ledger.events(view.id)]

async def test_a_removed_and_reappeared_capability_never_revives_old_tasks(world):
    view = await world.ledger.send('alice', JOB, {})
    world.refresh('job', [])
    world.refresh('job')
    grant = [g for g in world.reg.grants_for([('principal', 'alice')], state='suspended') if g.target == JOB][0]
    world.reg.approve(grant.id, world.reg.binding_for('capability', JOB))
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await world.ledger.get('alice', view.id)


# -- re-review 6065243360 ----------------------------------------------------------------------------

async def test_a_task_artifact_revoked_during_its_guardrail_is_never_released(tmp_path):
    holder = {}

    def revoke_on_artifact(context):
        if context.payload_kind == 'artifact' and holder.get('armed'):
            revoke_capability(holder['w'], 'alice')
    w = holder['w'] = hooked(tmp_path, _Hook(Stage.POST_INVOKE, revoke_on_artifact))
    view = await w.ledger.send('alice', JOB, {})
    holder['armed'] = True
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await w.ledger.get('alice', view.id)
    w.close()


async def test_metadata_only_results_get_the_final_check(world):
    view = await world.ledger.send('alice', JOB, {})
    world.tasks_adapter.status_behaviour = 'error'
    world.tasks_adapter.on_status = lambda: revoke_capability(world, 'alice')
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await world.ledger.get('alice', view.id)


async def test_operator_revoked_during_delegation_gets_nothing(tmp_path):
    from omnilink.core.policy import Evaluator
    w = World(tmp_path / 'deleg.db', limits=Limits(cancel_timeout=0.2, task_call_timeout=0.5))
    upstream = w.ids['job']
    w.reg.update_upstream(upstream, flags={'requires_delegation': True})
    w.refresh('job')
    w.allow('alice', JOB)
    w.allow('bob', JOB)
    holder = {}

    class Contract:
        def permits(self, principal_id, capability_id):
            if principal_id == 'bob' and holder.get('task') and not holder.get('done'):
                holder['done'] = True
                w.ledger.revoke_operator(holder['task'], 'bob')
            return True

    w.dispatcher.evaluator = Evaluator(w.reg, {(upstream, 2): Contract()})
    view = await w.ledger.send('alice', JOB, {})
    w.ledger.grant_operator(view.id, 'bob', ['get'])
    holder['task'] = view.id
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await w.ledger.get('bob', view.id, refresh=False)
    w.close()


async def test_a_subscription_is_bounded_in_total_size(tmp_path):
    w = World(tmp_path / 'sub.db', limits=Limits(max_stream_bytes=40, task_call_timeout=0.5))
    w.allow('alice', JOB)
    view = await w.ledger.send('alice', JOB, {})
    w.tasks_adapter.subscription = [TaskState.WORKING] * 5
    with pytest.raises(StreamClosed, match='subscription limits exceeded'):
        [u async for u in await w.ledger.subscribe('alice', view.id)]
    w.close()


async def test_cancel_takes_over_from_an_in_flight_continuation(world):
    view = await world.ledger.send('alice', JOB, {'need_input': True})
    world.tasks_adapter.continue_gate = gate = asyncio.Event()
    continuing = asyncio.create_task(world.ledger.continue_task('alice', view.id, {}))
    # Sent: past the claim, the guardrails and the send boundary (the claim row
    # alone appears before those, and a cancel there refuses the continuation).
    await asyncio.wait_for(world.tasks_adapter.continue_entered.wait(), 10)
    cancelled = await world.ledger.cancel('alice', view.id)
    assert cancelled.state == TaskState.CANCELLED
    gate.set()
    late = await continuing
    assert late.state == TaskState.CANCELLED                    # the late continuation result is not applied
    kinds = [e['kind'] for e in world.ledger.events(view.id)]
    assert 'claim_superseded' in kinds and 'continue_superseded' in kinds


async def test_revocation_takes_over_from_an_in_flight_continuation(world):
    view = await world.ledger.send('alice', JOB, {'need_input': True})
    world.tasks_adapter.continue_gate = gate = asyncio.Event()
    continuing = asyncio.create_task(world.ledger.continue_task('alice', view.id, {}))
    # Sent: past the claim, the guardrails and the send boundary (the claim row
    # alone appears before those, and a cancel there refuses the continuation).
    await asyncio.wait_for(world.tasks_adapter.continue_entered.wait(), 10)
    revoke_capability(world, 'alice')
    assert await world.ledger.enforce_revocations() == [view.id]
    gate.set()
    with pytest.raises(Denied):
        await continuing                                         # refused at its final check
    assert world.store.query_one('SELECT state FROM tasks WHERE id = ?', (view.id,))[0] == 'cancelled'


async def test_a_second_cancel_is_refused_while_one_is_in_flight(world):
    view = await world.ledger.send('alice', JOB, {})
    world.store._conn.execute(
        "INSERT INTO task_claims VALUES (?, 'cancel', 'live', ?, 'active', 'now')", (view.id, world.ledger.instance_id))
    with pytest.raises(Denied, match=BUSY):
        await world.ledger.cancel('alice', view.id)
    await world.ledger.reconcile()                               # this instance's live fence is kept
    assert world.store.query_one('SELECT COUNT(*) FROM task_claims')[0] == 1


async def test_a_stubborn_continuation_keeps_the_fence(world):
    view = await world.ledger.send('alice', JOB, {'need_input': True})
    world.tasks_adapter.continue_gate = asyncio.Event()
    world.tasks_adapter.continue_stubborn = True
    world.tasks_adapter.cancel_result = CancelResult.SENT
    after = await world.ledger.continue_task('alice', view.id, {}, deadline=time.monotonic() + 0.5)  # authorization runs inside the deadline too; loaded CI runners need the margin
    assert after.state == TaskState.UNCERTAIN and world.dispatcher.abandoned == 1
    assert world.store.query_one('SELECT state FROM task_claims')[0] == 'uncertain'
    world.tasks_adapter.continue_gate.set()
    await asyncio.sleep(0.05)


async def test_duplicate_caller_request_ids_never_confuse_recovery(world):
    world.allow('bob', JOB)
    a = await world.ledger.send('alice', JOB, {}, request_id='same')
    b = await world.ledger.send('bob', JOB, {}, request_id='same')
    ids = [r[0] for r in world.store.query('SELECT request_id FROM tasks')]
    assert len(set(ids)) == 2 and 'same' not in ids
    world.store._conn.execute("UPDATE tasks SET upstream_ref = NULL, state = 'submitted'")
    await TaskLedger(world.dispatcher).reconcile()
    refs = dict(world.store.query('SELECT id, upstream_ref FROM tasks'))
    assert refs == {a.id: 'up-1', b.id: 'up-2'}


async def test_reconcile_rechecks_each_owner_before_contacting_the_upstream(world):
    world.allow('bob', JOB)
    first = await world.ledger.send('alice', JOB, {})
    second = await world.ledger.send('bob', JOB, {})
    world.tasks_adapter.on_status = lambda: revoke_capability(world, 'bob')
    await TaskLedger(world.dispatcher).reconcile()
    assert world.tasks_adapter.status_calls == 1                # bob's task was not queried
    states = dict(world.store.query('SELECT id, state FROM tasks'))
    assert states[first.id] == 'working' and states[second.id] == 'cancelled'


async def test_emergency_cancellation_reaches_the_upstream_during_a_store_outage(world):
    view = await world.ledger.send('alice', JOB, {})
    revoke_capability(world, 'alice')
    for table in ('tasks', 'task_events', 'audit_events', 'task_claims'):
        for event in (('INSERT', ''), ('UPDATE', '')):
            world.store._conn.execute(
                f"CREATE TEMP TRIGGER outage_{table}_{event[0]} BEFORE {event[0]} ON main.{table}"
                " BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END")
    assert await world.ledger.enforce_revocations() == [view.id]
    assert world.tasks_adapter.cancels == ['up-1']               # attempted despite the outage
    assert world.ledger.persistence_failures >= 3
    assert world.store.query_one('SELECT state FROM tasks WHERE id = ?', (view.id,))[0] == 'working'
    for table in ('tasks', 'task_events', 'audit_events', 'task_claims'):
        for event in ('INSERT', 'UPDATE'):
            world.store._conn.execute(f'DROP TRIGGER outage_{table}_{event}')
    await world.ledger.enforce_revocations()                     # the next sweep records it
    assert world.store.query_one('SELECT state FROM tasks WHERE id = ?', (view.id,))[0] == 'cancelled'


async def test_no_new_work_or_queries_during_an_audit_outage(world):
    view = await world.ledger.send('alice', JOB, {'need_input': True})
    world.store._conn.execute("CREATE TEMP TRIGGER no_audit BEFORE INSERT ON main.audit_events"
                              " BEGIN SELECT RAISE(ABORT, 'disk full'); END")
    with pytest.raises(Denied, match='audit unavailable'):
        await world.ledger.send('alice', JOB, {})
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await world.ledger.continue_task('alice', view.id, {})
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await world.ledger.get('alice', view.id)
    await TaskLedger(world.dispatcher).reconcile()
    assert world.tasks_adapter.status_calls == 0 and world.tasks_adapter.continued == []


# -- re-review of 490ada3 -----------------------------------------------------------------------------

@pytest.mark.parametrize('behaviour', ['not_sent', 'error', 'hang'])
async def test_failed_starts_disclose_nothing_after_revocation(world, behaviour):
    world.tasks_adapter.start_behaviour = behaviour
    world.tasks_adapter.on_start = lambda: revoke_capability(world, 'alice')
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await world.ledger.send('alice', JOB, {}, deadline=time.monotonic() + 0.5)  # authorization runs inside the deadline too; loaded CI runners need the margin


async def test_an_unrecorded_start_discloses_nothing_after_revocation(world):
    world.tasks_adapter.on_start = lambda: revoke_capability(world, 'alice')
    world.store._conn.execute(
        "CREATE TEMP TRIGGER lose_start BEFORE UPDATE OF upstream_ref ON main.tasks WHEN NEW.upstream_ref IS NOT NULL"
        " BEGIN SELECT RAISE(ABORT, 'disk full'); END")
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await world.ledger.send('alice', JOB, {})


async def test_an_uncertain_continuation_discloses_nothing_after_revocation(world):
    view = await world.ledger.send('alice', JOB, {'need_input': True})
    world.tasks_adapter.continue_behaviour = 'error'
    world.tasks_adapter.cancel_result = CancelResult.SENT
    world.tasks_adapter.on_continue = lambda: revoke_capability(world, 'alice')
    with pytest.raises(Denied, match=NOT_PERMITTED):
        await world.ledger.continue_task('alice', view.id, {})
    assert world.store.query_one('SELECT state FROM tasks WHERE id = ?', (view.id,))[0] == 'uncertain'


async def test_a_superseded_continuation_that_fails_does_nothing_more(world):
    view = await world.ledger.send('alice', JOB, {'need_input': True})
    world.tasks_adapter.continue_gate = gate = asyncio.Event()
    world.tasks_adapter.continue_behaviour = 'error'
    continuing = asyncio.create_task(world.ledger.continue_task('alice', view.id, {}))
    # Sent: past the claim, the guardrails and the send boundary (the claim row
    # alone appears before those, and a cancel there refuses the continuation).
    await asyncio.wait_for(world.tasks_adapter.continue_entered.wait(), 10)
    assert (await world.ledger.cancel('alice', view.id)).state == TaskState.CANCELLED
    gate.set()
    late = await continuing
    assert late.state == TaskState.CANCELLED
    assert world.tasks_adapter.cancels == ['up-1']             # only the cancellation's own request
    kinds = [e['kind'] for e in world.ledger.events(view.id)]
    assert 'continue_superseded' in kinds and 'continue_uncertain' not in kinds


def _stale_fence(world, task_id, operation='continue', state='uncertain'):
    world.store._conn.execute("INSERT INTO task_claims VALUES (?, ?, 'old', 'dead-instance', ?, 'then')",
                              (task_id, operation, state))


async def test_reconcile_keeps_a_fence_until_the_outcome_is_known(world):
    view = await world.ledger.send('alice', JOB, {'need_input': True})
    world.store._conn.execute("UPDATE tasks SET state = 'uncertain' WHERE id = ?", (view.id,))
    _stale_fence(world, view.id)
    world.tasks_adapter.status_behaviour = 'error'
    await TaskLedger(world.dispatcher).reconcile()
    assert world.store.query_one('SELECT COUNT(*) FROM task_claims')[0] == 1      # still unknown: kept
    world.store._conn.execute("CREATE TEMP TRIGGER no_intent BEFORE INSERT ON main.audit_events"
                              " WHEN NEW.kind = 'task.reconcile_intent' BEGIN SELECT RAISE(ABORT, 'x'); END")
    world.tasks_adapter.status_behaviour = 'ok'
    await TaskLedger(world.dispatcher).reconcile()
    assert world.store.query_one('SELECT COUNT(*) FROM task_claims')[0] == 1      # not queried: kept
    world.store._conn.execute('DROP TRIGGER no_intent')
    ledger = TaskLedger(world.dispatcher)
    await ledger.reconcile()
    # The status (input_required) may be the state from before the interrupted
    # continuation: that proves nothing, so the fence stays and no continuation is sent.
    assert world.store.query_one('SELECT state FROM tasks WHERE id = ?', (view.id,))[0] == 'input_required'
    assert world.store.query_one('SELECT COUNT(*) FROM task_claims')[0] == 1
    with pytest.raises(Denied, match=BUSY):
        await ledger.continue_task('alice', view.id, {})
    assert world.tasks_adapter.continued == []
    # The task can still be cancelled; the cancellation takes the fence over.
    assert (await ledger.cancel('alice', view.id)).state == TaskState.CANCELLED
    assert world.store.query_one('SELECT COUNT(*) FROM task_claims')[0] == 0


async def test_a_stale_fence_never_blocks_a_revocation_cancel(world):
    view = await world.ledger.send('alice', JOB, {})
    _stale_fence(world, view.id, operation='cancel', state='active')
    revoke_capability(world, 'alice')
    assert view.id in await TaskLedger(world.dispatcher).reconcile()   # start-up reconciliation cancels it
    assert world.store.query_one('SELECT state FROM tasks WHERE id = ?', (view.id,))[0] == 'cancelled'
    assert world.store.query_one('SELECT COUNT(*) FROM task_claims')[0] == 0
    assert world.tasks_adapter.cancels == ['up-1']


async def test_subscription_budget_counts_released_payloads(tmp_path):
    w = World(tmp_path / 'sub.db', hooks=[_Hook(Stage.POST_INVOKE, lambda c: HookVerdict.replace('x' * 30)
                                                if c.payload_kind == 'artifact' else None)],
              limits=Limits(max_stream_bytes=70, task_call_timeout=0.5))
    w.allow('alice', JOB)
    view = await w.ledger.send('alice', JOB, {})
    w.tasks_adapter.subscription = [TaskState.WORKING] * 4      # 20-byte artifacts, 32 bytes once released
    stream = await w.ledger.subscribe('alice', view.id)
    received = []
    with pytest.raises(StreamClosed, match='subscription limits exceeded'):
        async for update in stream:
            received.append(update)
    assert len(received) == 2
    w.close()


async def test_subscription_releases_nothing_after_its_budget(tmp_path):
    async def slow(context):
        await asyncio.sleep(0.15)
        return HookVerdict.allow()

    class SlowHook:
        name, stage, mandatory = 'slow', Stage.POST_INVOKE, False

        async def __call__(self, context):
            return await slow(context)

    w = World(tmp_path / 'sub.db', hooks=[SlowHook()],
              limits=Limits(subscription_timeout=0.4, task_call_timeout=0.5, hook_timeout=1))
    w.allow('alice', JOB)
    view = await w.ledger.send('alice', JOB, {})
    w.tasks_adapter.subscription = [TaskState.WORKING] * 10
    stream = await w.ledger.subscribe('alice', view.id)
    started = time.monotonic()
    with pytest.raises(StreamClosed, match='budget'):
        async for _ in stream:
            assert time.monotonic() - started < 0.4
    w.close()


# -- ChatGPT targeted review 6068326502 ----------------------------------------------------------------

from omnilink.core.adapter import ProtocolStatus, TaskUpdate  # noqa: E402


async def test_cleanup_cancellation_is_the_only_cancellation(tmp_path):
    w = World(tmp_path / 'fence.db', limits=Limits(cancel_timeout=2, task_call_timeout=2))
    w.allow('alice', JOB)
    view = await w.ledger.send('alice', JOB, {'need_input': True})
    w.tasks_adapter.continue_behaviour = 'error'
    w.tasks_adapter.cancel_gate = gate = asyncio.Event()
    continuing = asyncio.create_task(w.ledger.continue_task('alice', view.id, {}))
    while not w.tasks_adapter.cancels:                   # the cleanup cancellation is in flight
        await asyncio.sleep(0.005)
    assert w.store.query_one('SELECT operation FROM task_claims')[0] == 'cancel'
    with pytest.raises(Denied, match=BUSY):              # an explicit cancel waits its turn
        await w.ledger.cancel('alice', view.id)
    revoke_capability(w, 'alice')
    assert await w.ledger.enforce_revocations() == []    # the sweep does not send a second one
    gate.set()
    with pytest.raises(Denied, match=NOT_PERMITTED):     # revoked meanwhile: nothing disclosed
        await continuing
    assert w.tasks_adapter.cancels == ['up-1']
    row = w.store.query_one('SELECT state, cancel_state FROM tasks WHERE id = ?', (view.id,))
    assert (row['state'], row['cancel_state']) == ('cancelled', 'confirmed')
    assert [e['kind'] for e in w.ledger.events(view.id)].count('continue_uncertain') == 1
    w.close()


async def test_an_unrecorded_cleanup_keeps_the_fence(world):
    view = await world.ledger.send('alice', JOB, {'need_input': True})
    world.tasks_adapter.continue_behaviour = 'error'
    world.store._conn.execute("CREATE TEMP TRIGGER lose_cleanup BEFORE INSERT ON main.task_events"
                              " WHEN NEW.kind = 'continue_uncertain' BEGIN SELECT RAISE(ABORT, 'disk full'); END")
    await world.ledger.continue_task('alice', view.id, {})
    # The upstream confirmed the cancellation, but the ledger could not record it: the
    # mutation is unresolved for the ledger, so the fence stays, marked uncertain.
    assert world.store.query_one('SELECT state FROM task_claims')[0] == 'uncertain'
    assert world.ledger.persistence_failures >= 1


async def test_an_unconfirmed_cancel_keeps_the_fence_and_can_be_retried(world):
    view = await world.ledger.send('alice', JOB, {'need_input': True})
    world.tasks_adapter.cancel_result = CancelResult.SENT
    after = await world.ledger.cancel('alice', view.id)
    assert (after.state, after.cancel_state) == (TaskState.INPUT_REQUIRED, 'sent')
    assert world.store.query_one('SELECT state FROM task_claims')[0] == 'uncertain'
    with pytest.raises(Denied, match=BUSY):              # no continuation while it may be stopping
        await world.ledger.continue_task('alice', view.id, {})
    world.tasks_adapter.cancel_result = CancelResult.CONFIRMED
    assert (await world.ledger.cancel('alice', view.id)).state == TaskState.CANCELLED
    assert world.store.query_one('SELECT COUNT(*) FROM task_claims')[0] == 0


async def test_status_only_updates_count_toward_the_subscription_budget(tmp_path):
    w = World(tmp_path / 'status.db', limits=Limits(max_stream_bytes=120, task_call_timeout=0.5))
    w.allow('alice', JOB)
    view = await w.ledger.send('alice', JOB, {})
    status = ProtocolStatus('faketask', 'progress', 'x' * 40)
    w.tasks_adapter.subscription = [TaskUpdate(TaskState.WORKING, None, None, status)] * 5
    received = []
    with pytest.raises(StreamClosed, match='subscription limits exceeded'):
        async for update in await w.ledger.subscribe('alice', view.id):
            received.append(update)
    assert len(received) == 2 and received[0].status.message == 'x' * 40
    w.close()
