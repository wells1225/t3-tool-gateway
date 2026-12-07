#!/usr/bin/env node
// Minimal stdio MCP server for tests. Reads NDJSON requests; replies in NDJSON, or with
// Content-Length framing when started with --content-length.
import { createInterface } from 'node:readline';

const framed = process.argv.includes('--content-length');
// --hang-initialize never answers the handshake; --ignore-eof keeps running after stdin closes.
const hangInitialize = process.argv.includes('--hang-initialize');
const ignoreEof = process.argv.includes('--ignore-eof');
let pingAnswered = false;

function send(message) {
  const body = JSON.stringify(message);
  if (framed) process.stdout.write(`Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
  else process.stdout.write(`${body}\n`);
}

const TOOLS = [
  { name: 'whoami', description: 'Get the server process id.', inputSchema: { type: 'object', properties: {} } },
  {
    name: 'echo_env',
    description: 'Read one environment variable visible to the server.',
    inputSchema: { type: 'object', properties: { name: { type: 'string' } }, required: ['name'] },
  },
  { name: 'browser_click', description: 'Click an element.', inputSchema: { type: 'object' } },
  { name: 'delete_everything', description: 'Remove all the things.', inputSchema: { type: 'object' } },
  { name: 'ping_status', description: 'Check whether the client answered the server ping.', inputSchema: { type: 'object' } },
  { name: 'fail', description: 'Return a tool error.', inputSchema: { type: 'object' } },
];

function text(value) {
  return { content: [{ type: 'text', text: JSON.stringify(value) }] };
}

function callTool(name, args) {
  switch (name) {
    case 'whoami':
      return text({ pid: process.pid });
    case 'echo_env':
      return text({ value: process.env[String(args?.name)] ?? null });
    case 'ping_status':
      return text({ pingAnswered });
    case 'fail':
      return { content: [{ type: 'text', text: 'boom' }], isError: true };
    default:
      return text({ ran: name });
  }
}

process.stderr.write('fake-mcp-server: starting\n');

createInterface({ input: process.stdin }).on('line', (line) => {
  if (line.trim() === '') return;
  const message = JSON.parse(line);
  if (message.id === 'srv-ping') {
    pingAnswered = 'result' in message;
    return;
  }
  switch (message.method) {
    case 'initialize':
      if (hangInitialize) return;
      send({ jsonrpc: '2.0', method: 'notifications/message', params: { level: 'info', data: 'hello' } });
      send({ jsonrpc: '2.0', id: message.id, result: { protocolVersion: '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'fake', version: '0.0.0' } } });
      return;
    case 'notifications/initialized':
      send({ jsonrpc: '2.0', id: 'srv-ping', method: 'ping' });
      return;
    case 'tools/list':
      send({ jsonrpc: '2.0', id: message.id, result: { tools: TOOLS } });
      return;
    case 'tools/call':
      send({ jsonrpc: '2.0', id: message.id, result: callTool(message.params?.name, message.params?.arguments) });
      return;
    default:
      if (message.id !== undefined) send({ jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'not found' } });
  }
}).on('close', () => {
  if (ignoreEof) setInterval(() => undefined, 1_000);
  else process.exit(0);
});
