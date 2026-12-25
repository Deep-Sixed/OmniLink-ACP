// A TypeScript-SDK MCP upstream for OmniLink's cancellation and session qualification (5c-3b).
// Usage: node mcp_server.mjs <stdio|stateful|stateless> <events.jsonl> [port] [--fail-cancel]
// Every event it sees is appended to the events file as one JSON line.
import { appendFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import express from 'express';
import { z } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';

const [mode, eventsFile, port] = process.argv.slice(2);
const failCancel = process.argv.includes('--fail-cancel');
const record = (event) => appendFileSync(eventsFile, JSON.stringify({ ...event, at: Date.now() }) + '\n');

function build() {
  const server = new McpServer({ name: 'ts-interop', version: '1.0.0' });
  server.registerTool('echo', { description: 'Echo a value.', inputSchema: { value: z.string() } },
    async ({ value }) => ({ content: [{ type: 'text', text: value }] }));
  server.registerTool('wait', { description: 'Wait until cancelled (or 30 s).', inputSchema: { label: z.string() } },
    async ({ label }, extra) => {
      record({ event: 'started', label, requestId: extra.requestId, session: extra.sessionId ?? null });
      return await new Promise((resolve) => {
        const timer = setTimeout(() => { record({ event: 'completed', label }); resolve({ content: [{ type: 'text', text: 'done' }] }); }, 30000);
        extra.signal.addEventListener('abort', () => {
          clearTimeout(timer);
          record({ event: 'cancelled', label, requestId: extra.requestId, session: extra.sessionId ?? null });
          resolve({ content: [{ type: 'text', text: 'cancelled' }] });
        });
      });
    });
  return server;
}

if (mode === 'stdio') {
  await build().connect(new StdioServerTransport());
  record({ event: 'ready', pid: process.pid });
} else {
  const app = express();
  app.use(express.json());
  if (failCancel) {
    app.use((req, res, next) => {
      if (req.method === 'POST' && req.body?.method === 'notifications/cancelled') {
        record({ event: 'refused_cancel' });
        return res.status(500).json({ error: 'refused' });
      }
      next();
    });
  }
  const sessions = new Map();
  app.all('/mcp', async (req, res) => {
    if (mode === 'stateless') {
      // A new server and transport for every request: nothing ties a notification to a call.
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      const server = build();
      res.on('close', () => { transport.close(); server.close(); });
      if (req.body?.method === 'notifications/cancelled') record({ event: 'cancel_received', requestId: req.body.params?.requestId });
      await server.connect(transport);
      return transport.handleRequest(req, res, req.body);
    }
    const id = req.headers['mcp-session-id'];
    let transport = id ? sessions.get(id) : undefined;
    if (!transport) {
      if (id || req.body?.method !== 'initialize') return res.status(404).json({ error: 'unknown session' });
      transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => randomUUID(),
        onsessioninitialized: (sid) => { sessions.set(sid, transport); record({ event: 'session_opened', session: sid, open: sessions.size }); },
        onsessionclosed: (sid) => { sessions.delete(sid); record({ event: 'session_closed', session: sid, open: sessions.size }); },
      });
      await build().connect(transport);
    }
    if (req.body?.method === 'notifications/cancelled') record({ event: 'cancel_received', requestId: req.body.params?.requestId, session: id });
    return transport.handleRequest(req, res, req.body);
  });
  app.get('/open', (req, res) => res.json({ open: sessions.size }));
  app.listen(Number(port), '127.0.0.1', () => record({ event: 'ready', port: Number(port) }));
}
