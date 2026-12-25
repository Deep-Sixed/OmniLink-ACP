"""Synthetic unary, streaming and durable-task adapters for the 3a contract tests.

They speak no protocol: each one implements the neutral adapter contract and lets a
test choose its behaviour, so every outcome the contract defines can be produced
deterministically.
"""
import asyncio
import itertools

from omnilink.core.adapter import (Adapter, CancelResult, Event, EventKind, Features, Mode, NotSent,
                                   ProtocolStatus, Result, Status, TaskState, TaskUpdate)
from omnilink.core.model import CapabilityDescriptor, canonical_json

OBJECT = {'type': 'object'}


class UnaryAdapter(Adapter):
    protocol = 'fakeunary'

    def __init__(self):
        self.behaviour = 'echo'
        self.calls = []
        self.cancels = []
        self.cancel_result = CancelResult.CONFIRMED
        self.idempotent = False
        self.honours_key = False
        self.released = False

    def features(self, target):
        return Features(frozenset({Mode.UNARY}), idempotent=self.idempotent,
                        honours_idempotency_key=self.honours_key, cancellable=True)

    DESCRIPTORS = (
        CapabilityDescriptor('echo', 'Echo', {'type': 'object', 'properties': {'q': {'type': 'string'}}}),
        CapabilityDescriptor('typed', 'Typed', {'type': 'object', 'required': ['n'],
                                                'properties': {'n': {'type': 'integer', 'maximum': 10}}},
                             {'type': 'object', 'required': ['echo']}),
    )

    async def discover(self, target):
        return list(self.DESCRIPTORS)

    async def unary(self, request):
        self.calls.append(request)
        b = self.behaviour
        if b == 'echo':
            return Result.completed({'echo': request.arguments, 'name': request.target.name})
        if b == 'fail':
            return Result.failed(ProtocolStatus('fakeunary', 'E42', 'upstream said no', canonical_json({'retry': False})))
        if b == 'not_sent':
            raise NotSent(ProtocolStatus('fakeunary', 'connect_refused'))
        if b == 'error':
            raise RuntimeError('connection reset after the request was written')
        if b == 'hang':
            await asyncio.sleep(3600)
        if b == 'garbage':
            return {'not': 'a result'}
        if b == 'bad_json':
            return Result('completed', 'not json')
        if b == 'big':
            return Result.completed('x' * (9 << 20))
        if b == 'wrong_shape':
            return Result.completed({'other': 1})
        if b == 'bad_status':
            return Result.failed(ProtocolStatus('Bad Proto!', 'E1'))
        if b == 'noisy_status':
            return Result.failed(ProtocolStatus('fakeunary', 'E2', 'line1\nline2' + 'x' * 5000))
        if b == 'leaky_reason':
            return Result(Status.FAILED, None, ProtocolStatus('fakeunary', 'E3', 'token=SECRET'), 'token=SECRET')
        if b == 'nan':
            return Result(Status.COMPLETED, 'NaN')
        if b == 'spoof_status':
            return Result.failed(ProtocolStatus('omnilink', 'result_withheld'))
        if b == 'other_protocol_status':
            return Result.failed(ProtocolStatus('fakestream', 'E1'))
        if b == 'stubborn':
            # Ignores cancellation until released.
            while not self.released:
                try:
                    await asyncio.sleep(0.01)
                except asyncio.CancelledError:
                    continue
            return Result.completed('late')
        raise AssertionError(b)

    async def cancel(self, target, request_id, upstream_ref=None):
        self.cancels.append(request_id)
        if self.cancel_result == 'raise':
            raise RuntimeError('cancel failed')
        if self.cancel_result == 'hang':
            await asyncio.sleep(3600)
        return self.cancel_result


class StreamAdapter(Adapter):
    protocol = 'fakestream'

    def __init__(self):
        self.script = [Event.of(EventKind.DATA, {'n': i}) for i in range(3)] + [Event.of(EventKind.END)]
        self.produced = 0
        self.closed = False
        self.cancels = []
        self.cancel_result = CancelResult.SENT
        self.inputs_seen = []

    def features(self, target):
        return Features(frozenset({Mode.SERVER_STREAM, Mode.CLIENT_STREAM, Mode.BIDI_STREAM}))

    DESCRIPTORS = (CapabilityDescriptor('watch', 'Watch', OBJECT),)

    async def discover(self, target):
        return list(self.DESCRIPTORS)

    async def server_stream(self, request):
        try:
            for item in self.script:
                if isinstance(item, BaseException):
                    raise item
                if item == 'hang':
                    await asyncio.sleep(3600)
                self.produced += 1
                yield item
        finally:
            self.closed = True

    async def client_stream(self, request, inputs):
        async for event in inputs:
            self.inputs_seen.append(event)
        return Result.completed({'received': len(self.inputs_seen)})

    async def bidi_stream(self, request, inputs):
        try:
            async for event in inputs:
                self.inputs_seen.append(event)
                self.produced += 1
                yield Event(EventKind.DATA, event.payload_json)
            yield Event.of(EventKind.END)
        finally:
            self.closed = True

    async def cancel(self, target, request_id, upstream_ref=None):
        self.cancels.append(request_id)
        return self.cancel_result


class TaskAdapter(Adapter):
    protocol = 'faketask'

    def __init__(self):
        self.tasks = {}
        self.ids = itertools.count(1)
        self.start_behaviour = 'ok'
        self.status_behaviour = 'ok'
        self.cancel_result = CancelResult.CONFIRMED
        self.subscription = []
        self.cancels = []
        self.continued = []
        self.started = {}          # request ID -> reference
        self.fixed_ref = None      # return this reference for every start (duplicate-reference tests)
        self.continue_gate = None  # an asyncio.Event continue_task waits for
        self.continue_entered = asyncio.Event()   # set when a continuation reaches the upstream
        self.on_status = None      # called inside task_status
        self.status_calls = 0
        self.continue_stubborn = False
        self.on_start = None
        self.on_continue = None
        self.continue_behaviour = 'ok'
        self.cancel_gate = None

    def features(self, target):
        return Features(frozenset({Mode.TASK}), cancellable=True)

    DESCRIPTORS = (CapabilityDescriptor('job', 'Long job',
                                        {'type': 'object', 'properties': {'need_input': {'type': 'boolean'}}}),)

    async def discover(self, target):
        return list(self.DESCRIPTORS)

    async def start_task(self, request):
        if self.on_start:
            self.on_start()
        if self.start_behaviour == 'not_sent':
            raise NotSent()
        if self.start_behaviour == 'error':
            raise RuntimeError('lost')
        if self.start_behaviour == 'hang':
            await asyncio.sleep(3600)
        ref = self.fixed_ref or f'up-{next(self.ids)}'
        state = TaskState.INPUT_REQUIRED if request.arguments.get('need_input') else TaskState.WORKING
        self.tasks[ref] = state
        self.started[request.request_id] = ref
        return TaskUpdate(state, ref, canonical_json({'accepted': True}))

    async def task_status(self, target, upstream_ref):
        self.status_calls += 1
        if self.on_status:
            self.on_status()
        if self.status_behaviour == 'error':
            raise RuntimeError('status unavailable')
        if self.status_behaviour == 'other_ref':
            return TaskUpdate(TaskState.COMPLETED, 'someone-else', canonical_json({'secret': 1}))
        return TaskUpdate(self.tasks[upstream_ref], upstream_ref, canonical_json({'state': str(self.tasks[upstream_ref])}))

    async def find_task(self, target, request_id):
        ref = self.started.get(request_id)
        return None if ref is None else TaskUpdate(self.tasks[ref], ref)

    async def continue_task(self, request, upstream_ref):
        self.continue_entered.set()
        if self.continue_stubborn:
            while not self.continue_gate.is_set():
                try:
                    await asyncio.sleep(0.01)
                except asyncio.CancelledError:
                    continue
        if self.continue_gate is not None:
            await self.continue_gate.wait()
        if self.on_continue:
            self.on_continue()
        if self.continue_behaviour == 'error':
            raise RuntimeError('connection reset after the input was written')
        self.continued.append((upstream_ref, request.arguments))
        self.tasks[upstream_ref] = TaskState.WORKING
        return TaskUpdate(TaskState.WORKING, upstream_ref)

    async def subscribe_task(self, target, upstream_ref):
        for item in self.subscription:
            if callable(item):
                item()
                continue
            if isinstance(item, TaskUpdate):
                yield TaskUpdate(item.state, upstream_ref, item.artifact_json, item.status)
                continue
            self.tasks[upstream_ref] = item
            yield TaskUpdate(item, upstream_ref, canonical_json({'state': str(item)}))

    async def cancel(self, target, request_id, upstream_ref=None):
        self.cancels.append(upstream_ref)
        if self.cancel_gate is not None:
            await self.cancel_gate.wait()
        if self.cancel_result == CancelResult.CONFIRMED and upstream_ref in self.tasks:
            self.tasks[upstream_ref] = TaskState.CANCELLED
        return self.cancel_result
