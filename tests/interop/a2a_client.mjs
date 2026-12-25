// The JavaScript SDK's A2A client against OmniLink's A2A front end (5c-3b).
// Usage: node a2a_client.mjs <agent URL on OmniLink> <token> <long-running request text>
// Prints one JSON object with what it saw.
import { Role, TaskState } from '@a2a-js/sdk';
import { ClientFactory, DefaultAgentCardResolver, JsonRpcTransportFactory } from '@a2a-js/sdk/client';

const [base, token, longRunning] = process.argv.slice(2);
const authed = (input, init = {}) => {
  const headers = new Headers(init.headers ?? {});
  if (token) headers.set('Authorization', `Bearer ${token}`);
  return fetch(input, { ...init, headers });
};
const factory = new ClientFactory({
  transports: [new JsonRpcTransportFactory({ fetchImpl: authed })],
  cardResolver: new DefaultAgentCardResolver({ fetchImpl: authed }),
});
const message = (text) => ({ messageId: `js-${Math.random()}`, role: Role.ROLE_USER, parts: [{ content: { $case: 'text', value: text } }],
  contextId: '', taskId: '', metadata: undefined, extensions: [], referenceTaskIds: [] });
const state = (task) => TaskState[task.status.state];
const out = {};
try {
  const client = await factory.createFromUrl(base + '/.well-known/agent-card.json', '');
  out.card = (await client.getAgentCard()).name;
  const echo = await client.sendMessage({ message: message('echo from javascript'),
    configuration: { returnImmediately: false, acceptedOutputModes: [], historyLength: undefined, taskPushNotificationConfig: undefined } });
  const echoed = echo.task ?? echo;
  out.echo = { state: state(echoed), text: JSON.stringify(echoed).includes('from javascript') };
  const started = await client.sendMessage({ message: message(longRunning),
    configuration: { returnImmediately: true, acceptedOutputModes: [], historyLength: undefined, taskPushNotificationConfig: undefined } });
  const task = started.task ?? started;
  out.started = state(await client.getTask({ id: task.id, historyLength: undefined, tenant: '' }));
  out.cancelled = state(await client.cancelTask({ id: task.id, tenant: '', metadata: undefined }));
  try {
    await client.getTask({ id: 'no-such-task', historyLength: undefined, tenant: '' });
    out.unknown = 'found';
  } catch (error) {
    out.unknown = error.constructor.name;
  }
} catch (error) {
  out.error = `${error.constructor.name}: ${error.message}`;
}
console.log(JSON.stringify(out));
