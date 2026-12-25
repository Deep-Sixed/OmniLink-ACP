"""A real A2A agent for the 4b tests, built on the pinned a2a-sdk server.

Behaviours, chosen by the first text part of the message:

- ``echo <text>``: completes at once with an artifact holding ``<text>``;
- ``ask``: asks for input; the continuation's text completes it;
- ``wait``: works until cancelled (it confirms the cancellation);
- ``stubborn``: works and ignores cancellation (the task stays working);
- ``fail``: fails;
- ``hang``: never answers the send (the request is accepted, then nothing);
- ``reply``: answers with a message and creates no task;
- ``progress``: emits three working updates and an artifact, then completes, paced
  by ``Agent.step`` (an asyncio.Event the test sets for each update).

``Agent.card`` is mutable so tests can change the card between discoveries.
``Agent.cancel_mode`` changes how ``CancelTask`` is answered, at the JSON-RPC level
(the SDK server itself always cancels): ``'refuse'`` answers TaskNotCancelable,
``'claim'`` answers that the task is canceled without cancelling it.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import socket

import httpx
import uvicorn
from a2a.helpers.proto_helpers import new_task_from_user_message, new_text_artifact, new_text_message
from a2a.server.agent_execution.agent_executor import AgentExecutor
from a2a.server.request_handlers import DefaultRequestHandlerV2
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks.inmemory_task_store import InMemoryTaskStore
from a2a.server.tasks.task_updater import TaskUpdater
from a2a.types import a2a_pb2 as pb
from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response
from starlette.routing import Route


def skill(skill_id: str, name: str | None = None, **extra) -> pb.AgentSkill:
    fields = {'description': f'{skill_id} things', 'tags': ['test'], **extra}
    return pb.AgentSkill(id=skill_id, name=name or skill_id, **fields)


def card(url: str, skills=None) -> pb.AgentCard:
    return pb.AgentCard(
        name='Test agent', description='An agent for OmniLink tests', version='1.0',
        supported_interfaces=[pb.AgentInterface(url=url, protocol_binding='JSONRPC', protocol_version='1.0')],
        capabilities=pb.AgentCapabilities(streaming=True),
        default_input_modes=['text/plain'], default_output_modes=['text/plain'],
        skills=skills if skills is not None else [skill('summarize'), skill('translate')])


class Executor(AgentExecutor):
    def __init__(self, agent: 'Agent'):
        self.agent = agent

    async def execute(self, context, event_queue) -> None:
        text = context.get_user_input().strip()
        self.agent.received.append(text)
        task = context.current_task
        if text == 'reply' and task is None:
            await event_queue.enqueue_event(new_text_message('a direct reply', context_id=context.context_id))
            return
        if text == 'hang' and task is None:
            await asyncio.sleep(3600)
        if task is None:
            task = new_task_from_user_message(context.message)
            await event_queue.enqueue_event(task)
        updater = TaskUpdater(event_queue, task.id, task.context_id)
        if task.status.state == pb.TASK_STATE_INPUT_REQUIRED:       # a continuation
            await updater.add_artifact([pb.Part(text=f'continued: {text}')], name='answer')
            await updater.complete()
            return
        word, _, rest = text.partition(' ')
        if word == 'echo':
            await updater.add_artifact([pb.Part(text=rest)], name='echo')
            await updater.complete()
        elif word == 'ask':
            await updater.requires_input(new_text_message('what next?', context_id=task.context_id, task_id=task.id))
        elif word == 'fail':
            await updater.failed(new_text_message('it went wrong', context_id=task.context_id, task_id=task.id))
        elif word in ('wait', 'stubborn'):
            await updater.start_work()
            self.agent.working.set()
            try:
                await asyncio.sleep(3600)
            except asyncio.CancelledError:
                if word == 'stubborn':
                    self.agent.ignored_cancels += 1
                raise
        elif word == 'progress':
            await updater.start_work()
            for i in range(3):
                await self.agent.step.wait()
                self.agent.step.clear()
                await updater.update_status(pb.TASK_STATE_WORKING,
                                            new_text_message(f'step {i}', context_id=task.context_id, task_id=task.id))
            await updater.add_artifact([pb.Part(text='done')], name='result')
            await updater.complete()
        else:
            await updater.reject(new_text_message('unknown request', context_id=task.context_id, task_id=task.id))

    async def cancel(self, context, event_queue) -> None:
        self.agent.cancels += 1
        task = context.current_task
        if task is None:
            return
        word = (self.agent.received[-1] if self.agent.received else '').partition(' ')[0]
        if word == 'stubborn':
            return                                           # acknowledges nothing: the task stays working
        await TaskUpdater(event_queue, task.id, task.context_id).cancel()


class Agent:
    """One agent on a loopback port; ``url`` is its JSON-RPC endpoint."""

    def __init__(self, skills=None):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            self.port = sock.getsockname()[1]
        self.url = f'http://127.0.0.1:{self.port}/'
        self.card = card(self.url, skills)
        self.raw_card: bytes | None = None          # served instead of the card when set
        self.received: list[str] = []
        self.cancels = 0
        self.ignored_cancels = 0
        self.working = asyncio.Event()
        self.step = asyncio.Event()
        self.headers: list[dict] = []
        self.cancel_mode: str | None = None
        handler = DefaultRequestHandlerV2(Executor(self), InMemoryTaskStore(), self.card)

        async def agent_card(request):
            self.headers.append(dict(request.headers))
            if self.raw_card is not None:
                return Response(self.raw_card, media_type='application/json')
            from google.protobuf import json_format
            return JSONResponse(json_format.MessageToDict(self.card))

        inner = Starlette(routes=[Route('/.well-known/agent-card.json', agent_card),
                                  *create_jsonrpc_routes(handler, '/')])

        async def app(scope, receive, send):
            if scope['type'] == 'http' and scope['path'] == '/':
                self.headers.append({k.decode(): v.decode() for k, v in scope['headers']})
                if self.cancel_mode is not None:
                    body = b''
                    while True:
                        message = await receive()
                        body += message.get('body', b'')
                        if not message.get('more_body'):
                            break
                    request = json.loads(body)
                    if request.get('method') == 'CancelTask':
                        if self.cancel_mode == 'refuse':
                            answer = {'jsonrpc': '2.0', 'id': request['id'],
                                      'error': {'code': -32002, 'message': 'Task cannot be canceled'}}
                        else:
                            answer = {'jsonrpc': '2.0', 'id': request['id'], 'result': {
                                'id': request['params']['id'], 'contextId': 'c',
                                'status': {'state': 'TASK_STATE_CANCELED'}}}
                        await JSONResponse(answer)(scope, receive, send)
                        return
                    replayed = False

                    async def replay():
                        nonlocal replayed
                        if not replayed:
                            replayed = True
                            return {'type': 'http.request', 'body': body, 'more_body': False}
                        return await receive()

                    await inner(scope, replay, send)
                    return
            await inner(scope, receive, send)

        self.app = app
        self._server = None
        self._task = None

    async def start(self):
        config = uvicorn.Config(self.app, host='127.0.0.1', port=self.port, log_level='warning', lifespan='off')
        self._server = uvicorn.Server(config)
        self._task = asyncio.create_task(self._server.serve())
        async with httpx.AsyncClient() as http:
            for _ in range(200):
                try:
                    await http.get(f'http://127.0.0.1:{self.port}/.well-known/agent-card.json')
                    return self
                except httpx.TransportError:
                    await asyncio.sleep(0.02)
        raise RuntimeError('agent did not start')

    async def stop(self):
        if self._server is not None:
            self._server.should_exit = True
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._task, 5)
            if not self._task.done():
                self._task.cancel()
                await asyncio.gather(self._task, return_exceptions=True)

    async def __aenter__(self):
        return await self.start()

    async def __aexit__(self, *exc):
        await self.stop()
