// A JavaScript-SDK A2A agent (A2A v1.0, JSON-RPC) behind OmniLink (5c-3b).
// Usage: node a2a_agent.mjs <port> <events.jsonl>
//   "echo <text>" completes with <text>; "slow" works until it is cancelled.
import { appendFileSync } from 'node:fs';
import express from 'express';
import { TaskState, Role } from '@a2a-js/sdk';
import { AgentEvent, DefaultRequestHandler, InMemoryTaskStore } from '@a2a-js/sdk/server';
import { agentCardHandler, jsonRpcHandler, UserBuilder } from '@a2a-js/sdk/server/express';

const [port, eventsFile] = process.argv.slice(2);
const record = (event) => appendFileSync(eventsFile, JSON.stringify({ ...event, at: Date.now() }) + '\n');
const url = `http://127.0.0.1:${port}/`;
const text = (value) => ({ content: { $case: 'text', value } });
const agentMessage = (ctx, value) => ({ messageId: `m-${Date.now()}`, contextId: ctx.contextId, taskId: ctx.taskId,
  role: Role.ROLE_AGENT, parts: [text(value)], metadata: undefined, extensions: [], referenceTaskIds: [] });

const card = {
  name: 'JS interop agent', description: 'An A2A agent built with the official JavaScript SDK', version: '1.0.0',
  supportedInterfaces: [{ url, protocolBinding: 'JSONRPC', protocolVersion: '1.0', tenant: '' }],
  capabilities: { streaming: true, pushNotifications: false, extensions: [] },
  defaultInputModes: ['text/plain'], defaultOutputModes: ['text/plain'],
  skills: [{ id: 'echo', name: 'echo', description: 'echo things', tags: ['test'], examples: [], inputModes: [],
             outputModes: [], securityRequirements: [] }],
  securitySchemes: {}, securityRequirements: [], signatures: [],
};

const running = new Map();
const executor = {
  async execute(ctx, bus) {
    const said = ctx.userMessage.parts.map((p) => p.content?.value ?? '').join(' ');
    record({ event: 'received', text: said, task: ctx.taskId });
    const task = (state, message) => ({ id: ctx.taskId, contextId: ctx.contextId, artifacts: [], history: [],
      metadata: undefined, status: { state, message, timestamp: new Date().toISOString() } });
    if (said.startsWith('echo ')) {
      bus.publish(AgentEvent.task(task(TaskState.TASK_STATE_COMPLETED, agentMessage(ctx, said.slice(5)))));
      bus.finished();
      return;
    }
    bus.publish(AgentEvent.task(task(TaskState.TASK_STATE_WORKING, undefined)));
    record({ event: 'working', task: ctx.taskId });
    await new Promise((resolve) => running.set(ctx.taskId, { ctx, bus, resolve }));   // until cancelled
  },
  async cancelTask(taskId, bus) {
    const entry = running.get(taskId);
    record({ event: 'cancel', task: taskId, known: Boolean(entry) });
    running.delete(taskId);
    bus.publish(AgentEvent.statusUpdate({ taskId, contextId: entry?.ctx.contextId ?? '', metadata: undefined,
      status: { state: TaskState.TASK_STATE_CANCELED, message: undefined, timestamp: new Date().toISOString() } }));
    bus.finished();
    entry?.resolve();
  },
};

const handler = new DefaultRequestHandler(card, new InMemoryTaskStore(), executor);
const app = express();
app.use('/.well-known/agent-card.json', agentCardHandler({ agentCardProvider: handler }));
app.use('/', jsonRpcHandler({ requestHandler: handler, userBuilder: UserBuilder.noAuthentication }));
app.listen(Number(port), '127.0.0.1', () => record({ event: 'ready' }));
