import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, readlinkSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { PassThrough } from 'node:stream';
import { after, before, test } from 'node:test';
import type { TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { BUILTIN_TOOL_DESCRIPTORS, GATEWAY_MCP_TOOLS, GATEWAY_VERSION, MCP_PROTOCOL_VERSION, unsafePackId } from '../src/contracts/index.ts';
import type { ExternalMcpServerConfig, ExternalMcpTransport } from '../src/contracts/index.ts';
import { GatewayEngine } from '../src/gateway/index.ts';
import { McpFrameDecoder } from '../src/runtime/index.ts';
import { McpStdioServer, dispatchViaDaemon, parseT3ThreadId, threadIdFromEnv } from '../src/mcp/index.ts';
import type { FrameFormat } from '../src/mcp/index.ts';
import { startGatewayAppServer } from '../src/app/index.ts';
import { runCli } from '../src/cli.ts';
import { T3_EXPECTED_CONTEXT, T3_THREAD_ID, createT3Home } from './fixtures/t3-home.ts';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURE = join(REPO_ROOT, 'test', 'fixtures', 'fake-mcp-server.mjs');
const CLI = join(REPO_ROOT, 'src', 'cli.ts');
const INSTALLER = join(REPO_ROOT, 'scripts', 'install-t3.mjs');
const GATEWAY_TOOL_NAMES = ['tool_search', 'tool_describe', 'tool_call', 'tool_request', 'tool_status'];
const SLOW = { timeout: 120_000 };

// Isolate from any ambient T3 Code session so tests never read the host's real ~/.t3 or thread ID.
let isolatedT3Home = '';
const savedT3Env: Record<string, string | undefined> = {};
before(() => {
  isolatedT3Home = realpathSync(mkdtempSync(join(tmpdir(), 't3gw-empty-t3-')));
  for (const key of ['T3CODE_HOME', 'T3CODE_THREAD_ID', 'T3_THREAD_ID']) {
    savedT3Env[key] = process.env[key];
    delete process.env[key];
  }
  process.env['T3CODE_HOME'] = isolatedT3Home;
});
after(() => {
  for (const [key, value] of Object.entries(savedT3Env)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  if (isolatedT3Home) rmSync(isolatedT3Home, { recursive: true, force: true });
});

type Json = Record<string, any>;

/** realpath: safe-fs refuses symlinked ancestors such as macOS /var. */
function tempDir(t: TestContext, prefix = 't3gw-mcp-'): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function fakeServer(id: string, transport: Partial<Extract<ExternalMcpTransport, { kind: 'stdio' }>> = {}, extra: Partial<ExternalMcpServerConfig> = {}): ExternalMcpServerConfig {
  return {
    id: unsafePackId(id),
    title: 'Fake MCP',
    description: 'Test fixture server',
    category: 'external-mcp',
    enabled: true,
    transport: { kind: 'stdio', command: process.execPath, args: [FIXTURE], ...transport },
    idleTtlMs: 60_000,
    defaultRisk: 'read-only',
    cachedTools: [],
    ...extra,
  };
}

async function registerFake(stateDir: string, server: ExternalMcpServerConfig): Promise<void> {
  const engine = new GatewayEngine({ stateDir });
  try {
    engine.upsertExternalServer(server);
    assert.equal((await engine.syncExternalServer(server.id)).toolCount, 6);
  } finally {
    await engine.dispose();
  }
}

interface ClientOptions {
  readonly stateDir: string;
  readonly preferDaemon?: boolean;
  readonly threadId?: string;
}

class McpTestClient {
  readonly input = new PassThrough();
  readonly output = new PassThrough();
  readonly server: McpStdioServer;
  readonly unsolicited: unknown[] = [];
  readonly #rawChunks: Buffer[] = [];
  readonly #decoder = new McpFrameDecoder();
  readonly #pending = new Map<number, (message: Json) => void>();
  #nextId = 1;
  readonly format: FrameFormat;

  constructor(format: FrameFormat, options: ClientOptions) {
    this.format = format;
    this.server = new McpStdioServer({
      input: this.input,
      output: this.output,
      stateDir: options.stateDir,
      preferDaemon: options.preferDaemon ?? false,
      ...(options.threadId !== undefined ? { threadId: options.threadId } : {}),
    });
    this.output.on('data', (chunk: Buffer) => {
      this.#rawChunks.push(chunk);
      for (const message of this.#decoder.push(chunk) as Json[]) {
        const resolve = typeof message['id'] === 'number' ? this.#pending.get(message['id']) : undefined;
        if (resolve === undefined) {
          this.unsolicited.push(message);
        } else {
          this.#pending.delete(message['id']);
          resolve(message);
        }
      }
    });
    this.server.start();
  }

  get rawBytes(): Buffer {
    return Buffer.concat(this.#rawChunks);
  }

  write(message: unknown): void {
    const body = JSON.stringify(message);
    this.input.write(this.format === 'content-length' ? `Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}` : `${body}\n`);
  }

  request(method: string, params?: unknown): Promise<Json> {
    const id = this.#nextId++;
    const reply = new Promise<Json>((resolve) => this.#pending.set(id, resolve));
    this.write({ jsonrpc: '2.0', id, method, ...(params !== undefined ? { params } : {}) });
    return reply;
  }

  async initialize(): Promise<Json> {
    const reply = await this.request('initialize', { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: 'gateway-test', version: '1' } });
    this.write({ jsonrpc: '2.0', method: 'notifications/initialized' });
    return reply;
  }

  async callTool(name: string, args: Json): Promise<{ isError: boolean; text: string; payload: Json }> {
    const reply = await this.request('tools/call', { name, arguments: args });
    assert.ok(reply['result'], `tools/call ${name} returned a JSON-RPC error: ${JSON.stringify(reply['error'])}`);
    const text: string = reply['result'].content[0].text;
    let payload: Json;
    try {
      payload = JSON.parse(text);
    } catch {
      payload = { text };
    }
    return { isError: reply['result'].isError === true, text, payload };
  }

  async close(): Promise<void> {
    this.input.end();
    await this.server.closed;
  }
}

function openClient(t: TestContext, format: FrameFormat, options: ClientOptions): McpTestClient {
  const client = new McpTestClient(format, options);
  t.after(() => client.close());
  return client;
}

async function cli(args: readonly string[]): Promise<{ code: number; stdout: string; stderr: string; json: () => any }> {
  let stdout = '';
  let stderr = '';
  const code = await runCli(args, { stdout: (text) => (stdout += text), stderr: (text) => (stderr += text) });
  return { code, stdout, stderr, json: () => JSON.parse(stdout) };
}

// ---------------------------------------------------------------------------
// Stdio protocol
// ---------------------------------------------------------------------------

test('stdio MCP over NDJSON: initialize, exactly 5 tools, ping, and JSON-RPC errors', SLOW, async (t) => {
  const client = openClient(t, 'ndjson', { stateDir: tempDir(t) });

  const init = await client.initialize();
  assert.deepEqual(init['result'], {
    protocolVersion: MCP_PROTOCOL_VERSION,
    capabilities: { tools: {} },
    serverInfo: { name: 't3-tool-gateway', version: GATEWAY_VERSION },
  });
  assert.deepEqual((await client.request('ping'))['result'], {});

  const list = await client.request('tools/list');
  assert.deepEqual(list['result'].tools.map((tool: Json) => tool.name), GATEWAY_TOOL_NAMES);
  assert.deepEqual(list['result'].tools, GATEWAY_MCP_TOOLS);

  assert.equal((await client.request('resources/list'))['error'].code, -32601);
  assert.equal((await client.request('tools/call', { arguments: {} }))['error'].code, -32602);
  const unknownTool = await client.callTool('tool_nope', {});
  assert.equal(unknownTool.isError, true);
  assert.match(unknownTool.text, /Unknown gateway tool/);

  await client.close();
  assert.deepEqual(client.unsolicited, [], 'notifications get no reply');
  for (const line of client.rawBytes.toString('utf8').split('\n').filter((l) => l !== '')) assert.ok(line.startsWith('{"jsonrpc":"2.0"'), line);
});

test('stdio MCP over Content-Length framing answers in the same framing', SLOW, async (t) => {
  const client = openClient(t, 'content-length', { stateDir: tempDir(t) });
  assert.equal((await client.initialize())['result'].protocolVersion, MCP_PROTOCOL_VERSION);
  assert.equal((await client.request('tools/list'))['result'].tools.length, 5);
  await client.close();
  // Every output byte belongs to a Content-Length frame, so no NDJSON is mixed in.
  const raw = client.rawBytes;
  let offset = 0;
  let frames = 0;
  while (offset < raw.length) {
    const headerEnd = raw.indexOf('\r\n\r\n', offset);
    const length = /^Content-Length: (\d+)$/.exec(raw.subarray(offset, Math.max(offset, headerEnd)).toString('ascii'))?.[1];
    assert.ok(headerEnd > offset && length !== undefined, `bad frame header at byte ${offset}`);
    const bodyStart = headerEnd + 4;
    const bodyEnd = bodyStart + Number(length);
    assert.ok(bodyEnd <= raw.length, 'frame body is complete');
    assert.equal(JSON.parse(raw.subarray(bodyStart, bodyEnd).toString('utf8')).jsonrpc, '2.0');
    offset = bodyEnd;
    frames += 1;
  }
  assert.equal(frames, 2);
});

// ---------------------------------------------------------------------------
// The 5 tools on the embedded engine
// ---------------------------------------------------------------------------

test('tool_search finds recording, OCR, click, and window tools', SLOW, async (t) => {
  const client = openClient(t, 'ndjson', { stateDir: tempDir(t) });
  await client.initialize();
  const cases: ReadonlyArray<readonly [string, string]> = [
    ['record the screen to a video', 'screen.record_start'],
    ['ocr extract text from an image', 'ocr.extract'],
    ['click the mouse', 'desktop.click'],
    ['list open windows', 'window.list'],
  ];
  for (const [query, expected] of cases) {
    const result = await client.callTool('tool_search', { query, limit: 10 });
    assert.equal(result.isError, false);
    const ids = result.payload['hits'].map((hit: Json) => hit.id);
    assert.ok(ids.includes(expected), `"${query}" should find ${expected}, got ${ids.join(', ')}`);
  }
  assert.equal((await client.callTool('tool_search', { query: 'ocr', category: 'nonsense' })).isError, true);
  assert.equal((await client.callTool('tool_search', { query: '' })).isError, true);
});

test('tool_describe returns the exact schema and approval hint', SLOW, async (t) => {
  const client = openClient(t, 'ndjson', { stateDir: tempDir(t) });
  await client.initialize();

  const click = await client.callTool('tool_describe', { toolId: 'desktop.click' });
  const descriptor = BUILTIN_TOOL_DESCRIPTORS.find((tool) => tool.id === 'desktop.click');
  assert.equal(click.isError, false);
  assert.deepEqual(click.payload['inputSchema'], descriptor?.inputSchema);
  assert.equal(click.payload['risk'], 'input-control');
  assert.match(click.payload['approvalHint'], /^Requires approval in risk-tiered mode/);

  const status = await client.callTool('tool_describe', { toolId: 'screen.record_status' });
  assert.match(status.payload['approvalHint'], /^Auto-allowed/);

  const unknown = await client.callTool('tool_describe', { toolId: 'nope.nothing' });
  assert.equal(unknown.isError, true);
  assert.match(unknown.text, /Unknown tool/);
});

test('tool_call runs read-only screen.record_status and desktop.capabilities live', SLOW, async (t) => {
  const client = openClient(t, 'ndjson', { stateDir: tempDir(t) });
  await client.initialize();

  const recordings = await client.callTool('tool_call', { toolId: 'screen.record_status' });
  assert.equal(recordings.isError, false, recordings.text);
  assert.equal(recordings.payload['ok'], true);
  assert.deepEqual(recordings.payload['data'], { recordings: [] });

  const capabilities = await client.callTool('tool_call', { toolId: 'desktop.capabilities' });
  assert.equal(capabilities.isError, false, capabilities.text);
  assert.equal(capabilities.payload['ok'], true);
  assert.ok(capabilities.payload['data'] !== undefined);
});

test('gated desktop.click and pack leases fail closed in headless risk-tiered mode', SLOW, async (t) => {
  const client = openClient(t, 'ndjson', { stateDir: tempDir(t) });
  await client.initialize();

  const click = await client.callTool('tool_call', { toolId: 'desktop.click', args: { x: -32000, y: -32000 }, reason: 'test' });
  assert.equal(click.isError, true);
  assert.equal(click.payload['denied'], true);
  assert.equal(click.payload['denyCode'], 'APPROVAL_DENIED');
  assert.equal(click.payload['data'], undefined);

  const lease = await client.callTool('tool_request', { packId: 'desktop', reason: 'test' });
  assert.equal(lease.isError, true);
  assert.equal(lease.payload['granted'], false);
});

test('auto-allow-guarded allows non-guard tools in a live session and still denies private apps and .env paths', SLOW, async (t) => {
  const stateDir = tempDir(t);
  await registerFake(stateDir, fakeServer('fake'));
  const client = openClient(t, 'ndjson', { stateDir });
  await client.initialize();

  // A fixture tool stands in for desktop input, so nothing on the real desktop moves.
  const before = await client.callTool('tool_call', { toolId: 'fake.browser_click', args: {} });
  assert.equal(before.payload['risk'], 'input-control');
  assert.equal(before.payload['denyCode'], 'APPROVAL_DENIED');

  assert.equal((await cli(['policy', '--approval-mode', 'auto-allow-guarded', '--state-dir', stateDir])).code, 0);

  const allowed = await client.callTool('tool_call', { toolId: 'fake.browser_click', args: {}, reason: 'test' });
  assert.equal(allowed.isError, false, allowed.text);
  assert.equal(allowed.payload['denied'], undefined);
  assert.match(allowed.text, /browser_click/);
  assert.match((await client.callTool('tool_describe', { toolId: 'desktop.click' })).payload['approvalHint'], /^Auto-allowed/);
  assert.equal((await client.callTool('tool_request', { packId: 'fake', reason: 'test' })).payload['granted'], true);

  // Hard guards deny before any adapter runs.
  const privateApp = await client.callTool('tool_call', { toolId: 'desktop.click', args: { x: -32000, y: -32000, windowTitle: '1Password 8' } });
  assert.equal(privateApp.payload['denyCode'], 'HARD_GUARD');
  const secretPath = await client.callTool('tool_call', { toolId: 'ocr.extract', args: { imagePath: join(stateDir, 'project', '.env') } });
  assert.equal(secretPath.payload['denyCode'], 'HARD_GUARD');

  // Turning prompting back on reaches the same live session.
  assert.equal((await cli(['policy', '--approval-mode', 'risk-tiered', '--state-dir', stateDir])).code, 0);
  const after = await client.callTool('tool_call', { toolId: 'fake.delete_everything', args: {} });
  assert.equal(after.payload['denyCode'], 'APPROVAL_DENIED');
});

test('tool_call proxies an external stdio MCP server lazily, redacts secrets, and spills large output', SLOW, async (t) => {
  const stateDir = tempDir(t);
  const secret = `ghp_${'A1b2C3d4E5f6G7h8I9j0'}${'K1l2M3n4O5p6Q7r8'}`;
  process.env['T3GW_TEST_SECRET'] = secret;
  process.env['T3GW_TEST_BIG'] = `${'line of fixture output '.repeat(300)}${secret} ${'line of fixture output '.repeat(300)}`;
  t.after(() => {
    delete process.env['T3GW_TEST_SECRET'];
    delete process.env['T3GW_TEST_BIG'];
  });
  await registerFake(stateDir, fakeServer('fake', { envAllowlist: ['T3GW_TEST_SECRET', 'T3GW_TEST_BIG'] }, { riskOverrides: { echo_env: 'read-only' } }));

  const client = openClient(t, 'ndjson', { stateDir });
  await client.initialize();
  const assertServerState = async (expected: string): Promise<void> => {
    const servers = (await client.callTool('tool_status', { includeCapabilities: false })).payload['externalServers'];
    assert.equal(servers[0]?.state, expected, JSON.stringify(servers));
  };
  await assertServerState('lazy-sleeping');

  const hits = (await client.callTool('tool_search', { query: 'environment variable', limit: 10 })).payload['hits'];
  assert.ok(hits.some((hit: Json) => hit.id === 'fake.echo_env'));

  const leaked = await client.callTool('tool_call', { toolId: 'fake.echo_env', args: { name: 'T3GW_TEST_SECRET' } });
  assert.equal(leaked.isError, false, leaked.text);
  assert.ok(!leaked.text.includes(secret), 'the secret never reaches the agent');
  assert.match(leaked.text, /<REDACTED>/);
  await assertServerState('lazy-running');

  const big = await client.callTool('tool_call', { toolId: 'fake.echo_env', args: { name: 'T3GW_TEST_BIG' } });
  assert.equal(big.payload['spilled'], true);
  const artifactPath: string = big.payload['artifactPath'];
  assert.ok(artifactPath.startsWith(join(stateDir, 'artifacts')), artifactPath);
  const artifact = readFileSync(artifactPath, 'utf8');
  assert.match(artifact, /line of fixture output/);
  assert.ok(!artifact.includes(secret), 'the spilled artifact is redacted too');
  assert.ok(!big.text.includes(secret));
  assert.equal(big.payload['data'].truncated, true);
  assert.ok(big.text.length < 8_000, `inline reply stays small (${big.text.length} chars)`);

  const pid: number = JSON.parse(JSON.parse((await client.callTool('tool_call', { toolId: 'fake.whoami', args: {} })).text).data[0].text).pid;
  await client.close();
  const stopped = async (): Promise<boolean> => {
    for (let i = 0; i < 50; i += 1) {
      try {
        process.kill(pid, 0);
      } catch {
        return true;
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    return false;
  };
  assert.ok(await stopped(), 'closing the session stops the external server');
});

// ---------------------------------------------------------------------------
// Daemon bridge
// ---------------------------------------------------------------------------

interface SeenRequest {
  readonly method: string;
  readonly url: string;
  readonly authorization: string | undefined;
  readonly body: string;
}

interface MockReply {
  readonly status: number;
  readonly body: unknown;
}

async function startMockDaemon(t: TestContext, reply: (request: SeenRequest) => MockReply): Promise<{ port: number; seen: SeenRequest[] }> {
  const seen: SeenRequest[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const request = { method: req.method ?? '', url: req.url ?? '', authorization: req.headers.authorization, body: Buffer.concat(chunks).toString('utf8') };
      seen.push(request);
      const answer =
        request.url === '/api/v1/health' ? { status: 200, body: { ok: true, pid: process.pid, version: '0.1.0' } } : reply(request);
      res.writeHead(answer.status, { 'Content-Type': 'application/json' });
      res.end(typeof answer.body === 'string' ? answer.body : JSON.stringify(answer.body));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  return { port: (server.address() as AddressInfo).port, seen };
}

function writeDaemonRecord(stateDir: string, record: { port: number; pid?: number; host?: string }, token: string | null): void {
  mkdirSync(join(stateDir, 'run'), { recursive: true });
  const info = { pid: record.pid ?? process.pid, host: record.host ?? '127.0.0.1', port: record.port, startedAt: new Date().toISOString(), version: GATEWAY_VERSION };
  writeFileSync(join(stateDir, 'run', 'daemon.json'), JSON.stringify(info));
  const tokenPath = join(stateDir, 'auth.token');
  if (token === null) rmSync(tokenPath, { force: true });
  else writeFileSync(tokenPath, `${token}\n`);
}

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return port;
}

test('daemon bridge forwards the bearer token and payload to a live loopback daemon', SLOW, async (t) => {
  const stateDir = tempDir(t);
  const token = randomBytes(32).toString('hex');
  const daemon = await startMockDaemon(t, (request) => ({
    status: 200,
    body: { ok: true, isError: false, result: { via: 'daemon', tool: JSON.parse(request.body).tool } },
  }));
  writeDaemonRecord(stateDir, { port: daemon.port }, token);

  const outcome = await dispatchViaDaemon(stateDir, { tool: 'tool_search', args: { query: 'ocr' }, clientSessionId: 's1', projectPath: 'C:/proj' });
  assert.deepEqual(outcome, { reachable: true, ok: true, isError: false, result: { via: 'daemon', tool: 'tool_search' } });

  const health = daemon.seen.find((request) => request.url === '/api/v1/health');
  assert.equal(health?.authorization, undefined, 'the token is never sent to the health probe');
  const post = daemon.seen.find((request) => request.method === 'POST');
  assert.equal(post?.url, '/api/v1/mcp-dispatch');
  assert.equal(post?.authorization, `Bearer ${token}`);
  assert.deepEqual(JSON.parse(post?.body ?? '{}'), { tool: 'tool_search', args: { query: 'ocr' }, clientSessionId: 's1', projectPath: 'C:/proj' });
});

test('daemon bridge reports unreachable when no daemon answers, without contacting anything else', SLOW, async (t) => {
  const stateDir = tempDir(t);
  const token = randomBytes(32).toString('hex');
  assert.deepEqual(await dispatchViaDaemon(stateDir, { tool: 'tool_status', args: {} }), { reachable: false });

  const daemon = await startMockDaemon(t, () => ({ status: 200, body: { ok: true, isError: false, result: {} } }));
  writeDaemonRecord(stateDir, { port: daemon.port, host: '0.0.0.0' }, token);
  assert.deepEqual(await dispatchViaDaemon(stateDir, { tool: 'tool_status', args: {} }), { reachable: false });
  writeDaemonRecord(stateDir, { port: daemon.port, pid: 2 ** 30 }, token);
  assert.deepEqual(await dispatchViaDaemon(stateDir, { tool: 'tool_status', args: {} }), { reachable: false });
  assert.equal(daemon.seen.length, 0, 'a non-loopback or dead record is never contacted');

  writeDaemonRecord(stateDir, { port: await freePort() }, token);
  assert.deepEqual(await dispatchViaDaemon(stateDir, { tool: 'tool_status', args: {} }), { reachable: false });
});

test('daemon bridge fails closed on HTTP errors, bad replies, and an unreadable token', SLOW, async (t) => {
  const stateDir = tempDir(t);
  const token = randomBytes(32).toString('hex');
  let next: MockReply = { status: 401, body: { error: 'Invalid bearer token' } };
  const daemon = await startMockDaemon(t, () => next);
  writeDaemonRecord(stateDir, { port: daemon.port }, token);
  const call = () => dispatchViaDaemon(stateDir, { tool: 'tool_call', args: { toolId: 'screen.record_status' } });

  const unauthorized = await call();
  assert.equal(unauthorized.reachable, true);
  assert.ok(unauthorized.reachable && unauthorized.isError && !unauthorized.ok);
  assert.match(JSON.stringify(unauthorized), /HTTP 401/);

  next = { status: 500, body: { error: `boom ${token}` } };
  const crashed = await call();
  assert.ok(crashed.reachable && crashed.isError);
  assert.match(JSON.stringify(crashed), /HTTP 500/);
  assert.ok(!JSON.stringify(crashed).includes(token), 'a daemon echoing the token never leaks it');

  next = { status: 200, body: 'not json' };
  const garbled = await call();
  assert.ok(garbled.reachable && garbled.isError);

  writeDaemonRecord(stateDir, { port: daemon.port }, null);
  const posts = daemon.seen.filter((request) => request.method === 'POST').length;
  const noToken = await call();
  assert.ok(noToken.reachable && noToken.isError, 'a live daemon without a readable token is not bypassed');
  assert.equal(daemon.seen.filter((request) => request.method === 'POST').length, posts);
});

test('daemon-bridge refuses to send auth.token to an impostor server whose health lacks matching pid/version', SLOW, async (t) => {
  const stateDir = tempDir(t);
  let sawAuth = false;
  const impostor = createServer((req, res) => {
    if (req.headers.authorization) sawAuth = true;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, pid: process.pid + 99999, version: 'other' }));
  });
  await new Promise<void>((resolve) => impostor.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise<void>((resolve) => impostor.close(() => resolve())));
  const addr = impostor.address() as AddressInfo;
  writeDaemonRecord(stateDir, { port: addr.port }, randomBytes(32).toString('hex'));

  const outcome = await dispatchViaDaemon(stateDir, { tool: 'tool_status', args: {} });
  assert.deepEqual(outcome, { reachable: false });
  assert.equal(sawAuth, false, 'impostor must never receive the bearer token');
});

test('stdio server routes tools/call to the daemon and never re-runs a refused call locally', SLOW, async (t) => {
  const stateDir = tempDir(t);
  let next: MockReply = { status: 200, body: { ok: true, isError: false, result: { via: 'daemon' } } };
  const daemon = await startMockDaemon(t, () => next);
  writeDaemonRecord(stateDir, { port: daemon.port }, randomBytes(32).toString('hex'));

  const client = openClient(t, 'ndjson', { stateDir, preferDaemon: true });
  await client.initialize();
  assert.equal((await client.request('tools/list'))['result'].tools.length, 5);
  const status = await client.callTool('tool_status', {});
  assert.deepEqual(status.payload, { via: 'daemon' });
  const posts = daemon.seen.filter((request) => request.method === 'POST');
  assert.equal(posts.length, 1, 'tools/list is answered locally');
  assert.match(JSON.parse(posts[0]?.body ?? '{}').clientSessionId, /^mcp-gateway-test-/);

  next = { status: 401, body: { error: 'Invalid bearer token' } };
  const refused = await client.callTool('tool_call', { toolId: 'screen.record_status' });
  assert.equal(refused.isError, true);
  assert.match(refused.text, /HTTP 401/);
  assert.equal(existsSync(join(stateDir, 'artifacts')), false, 'no embedded engine was started');
});

test('T3 thread ids are trimmed, capped at 256 characters, and fall back from T3CODE_THREAD_ID to T3_THREAD_ID', () => {
  assert.equal(parseT3ThreadId('  thread-1  '), 'thread-1');
  assert.equal(parseT3ThreadId('   '), undefined);
  assert.equal(parseT3ThreadId(42), undefined);
  assert.equal(parseT3ThreadId('x'.repeat(256)), 'x'.repeat(256));
  assert.equal(parseT3ThreadId('x'.repeat(257)), undefined);
  assert.equal(threadIdFromEnv({ T3CODE_THREAD_ID: 'primary', T3_THREAD_ID: 'fallback' }), 'primary');
  assert.equal(threadIdFromEnv({ T3CODE_THREAD_ID: ' ', T3_THREAD_ID: 'fallback' }), 'fallback');
  assert.equal(threadIdFromEnv({}), undefined);
});

test('stdio server tags gated daemon calls with its T3 Code thread from the option or the environment', SLOW, async (t) => {
  const stateDir = tempDir(t);
  await registerFake(stateDir, fakeServer('fake'));
  const t3 = createT3Home(t);
  const engine = new GatewayEngine({ stateDir, interactiveApprovals: true, t3ContextResolver: t3.resolver });
  const daemon = await startGatewayAppServer({ engine, port: 0 });
  t.after(async () => {
    await daemon.close();
    await engine.dispose();
  });
  const saved = { T3CODE_THREAD_ID: process.env['T3CODE_THREAD_ID'], T3_THREAD_ID: process.env['T3_THREAD_ID'] };
  t.after(() => {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  /** Open a client, make one gated call through the live daemon, deny its card, and return the card's T3 context. */
  const cardContext = async (threadId?: string): Promise<unknown> => {
    const client = openClient(t, 'ndjson', { stateDir, preferDaemon: true, ...(threadId !== undefined ? { threadId } : {}) });
    await client.initialize();
    const reply = client.callTool('tool_call', { toolId: 'fake.browser_click', args: {}, reason: 'test' });
    let card = engine.listPendingApprovals()[0];
    for (let tries = 0; card === undefined && tries < 200; tries++) {
      await new Promise((resolve) => setTimeout(resolve, 25));
      card = engine.listPendingApprovals()[0];
    }
    assert.ok(card, 'the gated call reached the daemon as a pending approval');
    assert.equal(engine.decideApproval(card.id, { action: 'deny', reason: 'test' }).ok, true);
    assert.equal((await reply).payload['denyCode'], 'APPROVAL_DENIED');
    await client.close();
    return card.summaryArgs.t3Context;
  };

  // The constructor option wins over the environment.
  process.env['T3CODE_THREAD_ID'] = 'thread-the-option-overrides';
  delete process.env['T3_THREAD_ID'];
  assert.deepEqual(await cardContext(T3_THREAD_ID), T3_EXPECTED_CONTEXT);

  // Without the option, T3CODE_THREAD_ID is read (and trimmed) when the server is built.
  process.env['T3CODE_THREAD_ID'] = `  ${T3_THREAD_ID}  `;
  assert.deepEqual(await cardContext(), T3_EXPECTED_CONTEXT);

  // T3_THREAD_ID is the fallback name.
  delete process.env['T3CODE_THREAD_ID'];
  process.env['T3_THREAD_ID'] = T3_THREAD_ID;
  assert.deepEqual(await cardContext(), T3_EXPECTED_CONTEXT);
});

test('cli stop reaches the daemon and exits non-zero when it refuses', SLOW, async (t) => {
  const stateDir = tempDir(t);
  const idle = await cli(['stop', '--state-dir', stateDir]);
  assert.equal(idle.code, 0);
  assert.equal(idle.json().daemonRunning, false);

  let next: MockReply = { status: 200, body: { deniedApprovals: 0, revokedLeases: 0, stoppedRecordings: 0, stoppedServers: 0 } };
  const daemon = await startMockDaemon(t, () => next);
  writeDaemonRecord(stateDir, { port: daemon.port }, randomBytes(32).toString('hex'));
  const stopped = await cli(['stop', '--state-dir', stateDir]);
  assert.equal(stopped.code, 0);
  assert.equal(stopped.json().stopped, true);
  assert.equal(daemon.seen.find((request) => request.method === 'POST')?.url, '/api/v1/emergency-stop');

  next = { status: 500, body: { error: 'stop failed' } };
  const refused = await cli(['stop', '--state-dir', stateDir]);
  assert.equal(refused.code, 1);
  assert.equal(refused.json().stopped, false);
});

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

test('cli search, describe, call, and status', SLOW, async (t) => {
  const stateDir = tempDir(t);
  const search = await cli(['search', 'record', 'the', 'screen', '--limit', '10', '--state-dir', stateDir]);
  assert.equal(search.code, 0, search.stderr);
  assert.ok(search.json().hits.some((hit: Json) => hit.id === 'screen.record_start'));

  const describe = await cli(['describe', 'desktop.click', '--state-dir', stateDir]);
  assert.equal(describe.code, 0);
  assert.deepEqual(describe.json().inputSchema, BUILTIN_TOOL_DESCRIPTORS.find((tool) => tool.id === 'desktop.click')?.inputSchema);
  assert.equal((await cli(['describe', 'nope.nothing', '--state-dir', stateDir])).code, 1);

  const call = await cli(['call', 'screen.record_status', '--state-dir', stateDir]);
  assert.equal(call.code, 0, call.stderr);
  assert.deepEqual(call.json().data, { recordings: [] });
  const denied = await cli(['call', 'desktop.click', '--args', '{"x":-32000,"y":-32000}', '--state-dir', stateDir]);
  assert.equal(denied.code, 1);
  assert.equal(denied.json().denyCode, 'APPROVAL_DENIED');
  assert.equal((await cli(['call', 'screen.record_status', '--args', '[1]', '--state-dir', stateDir])).code, 2);

  const status = await cli(['status', '--state-dir', stateDir]);
  assert.equal(status.code, 0, status.stderr);
  assert.equal(status.json().version, GATEWAY_VERSION);
  assert.equal(status.json().approvalMode, 'risk-tiered');
  assert.equal(status.json().stateDir, stateDir);
});

test('cli policy, pack, presets, and the external server lifecycle', SLOW, async (t) => {
  const stateDir = tempDir(t);
  assert.equal((await cli(['policy', '--state-dir', stateDir])).json().approvalMode, 'risk-tiered');
  const set = await cli(['policy', '--approval-mode', 'strict-prompt', '--state-dir', stateDir]);
  assert.equal(set.code, 0);
  assert.equal(set.json().approvalMode, 'strict-prompt');
  assert.match(readFileSync(join(stateDir, 'policy.json'), 'utf8'), /strict-prompt/);
  assert.equal((await cli(['policy', '--approval-mode', 'yolo', '--state-dir', stateDir])).code, 2);

  const clickIds = async (): Promise<string[]> =>
    (await cli(['search', 'click', '--limit', '25', '--state-dir', stateDir])).json().hits.map((hit: Json) => hit.id);
  assert.equal((await cli(['pack', 'desktop', '--disable', '--state-dir', stateDir])).code, 0);
  assert.ok(!(await clickIds()).includes('desktop.click'));
  assert.equal((await cli(['pack', 'desktop', '--enable', '--state-dir', stateDir])).code, 0);
  assert.ok((await clickIds()).includes('desktop.click'));
  assert.equal((await cli(['pack', 'desktop', '--enable', '--disable', '--state-dir', stateDir])).code, 2);
  assert.equal((await cli(['pack', 'desktop', '--state-dir', stateDir])).code, 2);
  assert.equal((await cli(['pack', 'nopack', '--disable', '--state-dir', stateDir])).code, 1);

  const presets = await cli(['presets', '--state-dir', stateDir]);
  assert.equal(presets.code, 0);
  const presetIds = presets.json().map((preset: Json) => preset.id);
  assert.ok(presetIds.includes('repo-warden') && presetIds.includes('playwright'), presetIds.join(', '));
  assert.ok(presets.json().every((preset: Json) => typeof preset.detected === 'boolean' && preset.registered === false));
  assert.equal((await cli(['mcp-add', '--preset', 'playwright', '--id', 'x', '--state-dir', stateDir])).code, 2);
  assert.equal((await cli(['mcp-add', '--preset', 'no-such-preset', '--state-dir', stateDir])).code, 2);

  const add = await cli(['mcp-add', '--id', 'fakecli', '--title', 'Fake CLI', '--command', process.execPath, '--arg', FIXTURE, '--default-risk', 'read-only', '--sync', '--state-dir', stateDir]);
  assert.equal(add.code, 0, add.stderr);
  assert.equal(add.json().toolCount, 6);
  assert.equal((await cli(['mcp-sync', 'fakecli', '--state-dir', stateDir])).json().toolCount, 6);
  assert.ok((await cli(['search', 'whoami', '--state-dir', stateDir])).json().hits.some((hit: Json) => hit.id === 'fakecli.whoami'));
  assert.equal((await cli(['mcp-remove', 'fakecli', '--state-dir', stateDir])).json().removed, true);
  assert.equal((await cli(['mcp-remove', 'fakecli', '--state-dir', stateDir])).code, 1);
  assert.equal((await cli(['mcp-add', '--id', 'both', '--title', 'B', '--command', 'x', '--url', 'http://127.0.0.1:1/', '--state-dir', stateDir])).code, 2);
});

test('cli policy --toggle flips the policy file when no daemon runs, and leaves a corrupt one alone', SLOW, async (t) => {
  const stateDir = tempDir(t);
  const off = await cli(['policy', '--toggle', '--state-dir', stateDir]);
  assert.equal(off.code, 0, off.stderr);
  assert.equal(off.json().approvalMode, 'auto-allow-guarded');
  assert.equal(off.json().previousMode, 'risk-tiered');
  assert.equal(off.json().viaDaemon, undefined);
  const on = await cli(['policy', '--toggle', '--state-dir', stateDir]);
  assert.equal(on.json().approvalMode, 'risk-tiered');
  assert.equal(on.json().previousMode, 'auto-allow-guarded');
  assert.equal((await cli(['policy', '--state-dir', stateDir])).json().approvalMode, 'risk-tiered');

  // Guessing a mode for a corrupt policy could switch approvals off, so the owner picks one explicitly.
  const policyPath = join(stateDir, 'policy.json');
  writeFileSync(policyPath, '{ not json');
  const corrupt = await cli(['policy', '--toggle', '--state-dir', stateDir]);
  assert.equal(corrupt.code, 1);
  assert.equal(corrupt.json().updated, false);
  assert.match(corrupt.json().error, /--approval-mode/);
  assert.equal(readFileSync(policyPath, 'utf8'), '{ not json');
});

test('cli service validates its action and flags, and --dry-run reports a plan without writing anything', SLOW, async (t) => {
  const stateDir = tempDir(t);
  const status = await cli(['service', 'status', '--dry-run', '--state-dir', stateDir]);
  assert.equal(status.code, 0, status.stderr);
  assert.equal(status.json().ok, true);
  assert.equal(status.json().action, 'status');
  assert.equal(status.json().dryRun, true);
  assert.equal(status.json().platform, process.platform);

  const install = await cli(['service', 'install', '--dry-run', '--port', '47920', '--state-dir', stateDir]);
  assert.equal(install.code, 0, install.stderr);
  const plan = install.json();
  assert.equal(plan.ok, true);
  assert.equal(plan.action, 'install');
  assert.equal(plan.dryRun, true);
  assert.deepEqual(plan.filesWritten, []);
  assert.equal(typeof plan.servicePath, 'string');
  assert.ok(Array.isArray(plan.commands) && plan.commands.length > 0);
  assert.deepEqual(readdirSync(stateDir), [], 'a dry run writes nothing');

  for (const bad of [
    ['service', 'bogus'],
    ['service'],
    ['service', 'install', 'extra'],
    ['service', 'install', '--port', '0'],
    ['service', 'install', '--port', '65536'],
    ['service', 'install', '--node-bin', ' '],
  ]) {
    const out = await cli([...bad, '--dry-run', '--state-dir', stateDir]);
    assert.equal(out.code, 2, bad.join(' '));
    assert.equal(out.stdout, '');
  }
});

test('cli rejects unknown flags and --flag=value with exit 2 without echoing values', SLOW, async (t) => {
  const stateDir = tempDir(t);
  const unknown = await cli(['search', 'ocr', '--bogus', '1', '--state-dir', stateDir]);
  assert.equal(unknown.code, 2);
  assert.match(unknown.stderr, /Unknown flag "--bogus"/);

  const secret = 'sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123';
  const inline = await cli(['call', 'screen.record_status', `--args={"key":"${secret}"}`, '--state-dir', stateDir]);
  assert.equal(inline.code, 2);
  assert.ok(!inline.stderr.includes(secret));
  assert.match(inline.stderr, /--flag=value/);
  assert.equal((await cli(['frobnicate'])).code, 2);
  assert.equal((await cli(['describe', '--state-dir', stateDir])).code, 2, 'missing positional');
  assert.equal((await cli(['search', 'ocr', '--limit'])).code, 2, 'missing value');

  // The real entry point: exit codes and a full stdio MCP round trip over process pipes.
  const env = { ...process.env, T3_TOOL_GATEWAY_HOME: stateDir };
  assert.equal(spawnSync(process.execPath, [CLI, 'search', 'ocr', '--nope'], { env, encoding: 'utf8' }).status, 2);
  const help = spawnSync(process.execPath, [CLI, 'help'], { env, encoding: 'utf8' });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /^Usage: t3-tool-gateway/);
  const requests = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: {} } },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
  ];
  const mcp = spawnSync(process.execPath, [CLI, 'mcp', '--standalone', '--state-dir', stateDir], {
    env,
    encoding: 'utf8',
    input: requests.map((request) => `${JSON.stringify(request)}\n`).join(''),
    timeout: 30_000,
  });
  assert.equal(mcp.status, 0, mcp.stderr);
  const replies = mcp.stdout.trim().split('\n').map((line) => JSON.parse(line));
  assert.deepEqual(replies.find((reply) => reply.id === 2).result.tools.map((tool: Json) => tool.name), GATEWAY_TOOL_NAMES);
});

// ---------------------------------------------------------------------------
// Installer
// ---------------------------------------------------------------------------

function runInstaller(home: string, ...extra: string[]): { status: number | null; stdout: string; summary: () => any } {
  // --home always: the installer must never touch the real configs during tests.
  const result = spawnSync(process.execPath, [INSTALLER, '--home', home, ...extra], {
    encoding: 'utf8',
    env: { ...process.env, HOME: home, USERPROFILE: home },
    timeout: 60_000,
  });
  return { status: result.status, stdout: result.stdout, summary: () => JSON.parse(result.stdout) };
}

function statusOf(items: readonly Json[], suffix: string): string | undefined {
  return items.find((item) => String(item.target ?? item.file).endsWith(suffix))?.status;
}

test('install-t3 --home links skills, merges MCP JSON, is idempotent, and leaves foreign config alone', SLOW, async (t) => {
  const home = tempDir(t, 't3gw-home-');
  const secret = `sk-ant-api03-${'q'.repeat(40)}`;
  const original = `${JSON.stringify({ mcpServers: { other: { command: 'x', args: ['y'] } }, apiKeyHelper: secret, numStartups: 7 }, null, 2)}\n`;
  writeFileSync(join(home, '.claude.json'), original);
  mkdirSync(join(home, '.claude'));
  mkdirSync(join(home, '.gemini'));
  const agyConfig = join(home, '.t3', 'userdata', 'providers', 'antigravity', 'prof1', 'config');
  mkdirSync(agyConfig, { recursive: true });
  const foreignSkill = join(home, '.codex', 'skills', 't3-tool-gateway');
  mkdirSync(foreignSkill, { recursive: true });
  writeFileSync(join(foreignSkill, 'notes.txt'), 'mine');

  const first = runInstaller(home);
  assert.equal(first.status, 0, first.stdout);
  assert.ok(!first.stdout.includes(secret), 'config contents are never printed');
  const summary = first.summary();
  const claudeLink = join(home, '.claude', 'skills', 't3-tool-gateway');
  assert.equal(statusOf(summary.skillLinks, join('.claude', 'skills', 't3-tool-gateway')), 'linked');
  assert.ok(lstatSync(claudeLink).isSymbolicLink());
  assert.ok(existsSync(join(claudeLink, 'SKILL.md')));
  assert.ok(existsSync(join(agyConfig, 'skills', 't3-tool-gateway', 'SKILL.md')));
  assert.ok(existsSync(join(home, '.gemini', 'config', 'skills', 't3-tool-gateway', 'SKILL.md')));
  assert.equal(statusOf(summary.skillLinks, join('.codex', 'skills', 't3-tool-gateway')), 'skipped-unmanaged-directory');
  assert.deepEqual(readdirSync(foreignSkill), ['notes.txt']);

  const claude = JSON.parse(readFileSync(join(home, '.claude.json'), 'utf8'));
  assert.deepEqual(claude.mcpServers.other, { command: 'x', args: ['y'] });
  assert.equal(claude.apiKeyHelper, secret);
  assert.equal(claude.numStartups, 7);
  assert.deepEqual(claude.mcpServers['t3-tool-gateway'], { type: 'stdio', command: process.execPath, args: [CLI, 'mcp'] });
  const backups = () => readdirSync(home).filter((name) => name.startsWith('.claude.json.bak-'));
  assert.equal(backups().length, 1);
  assert.equal(readFileSync(join(home, backups()[0] ?? ''), 'utf8'), original);
  for (const file of [join(home, '.gemini', 'config', 'mcp_config.json'), join(agyConfig, 'mcp_config.json')]) {
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')).mcpServers['t3-tool-gateway'], { command: process.execPath, args: [CLI, 'mcp'] });
  }
  assert.match(summary.mcpRegistrations.find((item: Json) => item.provider === 'codex').status, /^skipped/);

  const second = runInstaller(home);
  assert.equal(second.status, 0);
  const statuses = [...second.summary().skillLinks, ...second.summary().mcpRegistrations].map((item: Json) => item.status);
  assert.ok(statuses.every((status: string) => status === 'unchanged' || status.startsWith('skipped')), statuses.join(', '));
  assert.equal(backups().length, 1, 'an unchanged file is not backed up again');

  // A hub store appearing later becomes the canonical copy and the links move to it.
  mkdirSync(join(home, '.t3-agent-hub', 'skills'), { recursive: true });
  const third = runInstaller(home).summary();
  assert.equal(third.hubCopy.status, 'copied');
  assert.equal(statusOf(third.skillLinks, join('.claude', 'skills', 't3-tool-gateway')), 'relinked');
  assert.match(readlinkSync(claudeLink), /\.t3-agent-hub[\\/]skills[\\/]t3-tool-gateway[\\/]?$/);
  assert.equal(runInstaller(home).summary().hubCopy.status, 'unchanged');
  // A hub copy with CRLF endings and a stale edit is still recognised as ours and refreshed.
  const hubSkill = join(home, '.t3-agent-hub', 'skills', 't3-tool-gateway', 'SKILL.md');
  writeFileSync(hubSkill, `${readFileSync(hubSkill, 'utf8').replace(/\r?\n/g, '\r\n')}stale edit\r\n`);
  assert.equal(runInstaller(home).summary().hubCopy.status, 'updated');
  assert.ok(readFileSync(hubSkill).equals(readFileSync(join(REPO_ROOT, 'skills', 't3-tool-gateway', 'SKILL.md'))));

  // The registered command really starts the gateway (pointed at a throwaway state dir).
  const entry = claude.mcpServers['t3-tool-gateway'];
  const launched = spawnSync(entry.command, entry.args, {
    env: { ...process.env, T3_TOOL_GATEWAY_HOME: tempDir(t) },
    encoding: 'utf8',
    input: `${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' })}\n`,
    timeout: 30_000,
  });
  assert.equal(JSON.parse(launched.stdout.trim()).result.tools.length, 5, launched.stderr);
  assert.ok(existsSync(join(REPO_ROOT, 'skills', 't3-tool-gateway', 'SKILL.md')), 'the source skill survives cleanup');
});

test('install-t3 --dry-run writes nothing and corrupt JSON is refused untouched', SLOW, async (t) => {
  const dryHome = tempDir(t, 't3gw-home-');
  mkdirSync(join(dryHome, '.claude'));
  const dry = runInstaller(dryHome, '--dry-run');
  assert.equal(dry.status, 0);
  assert.equal(dry.summary().dryRun, true);
  assert.equal(statusOf(dry.summary().skillLinks, join('.claude', 'skills', 't3-tool-gateway')), 'would-link');
  assert.equal(statusOf(dry.summary().mcpRegistrations, '.claude.json'), 'would-add');
  assert.deepEqual(readdirSync(dryHome), ['.claude']);
  assert.deepEqual(readdirSync(join(dryHome, '.claude')), []);

  const home = tempDir(t, 't3gw-home-');
  const secret = `sk-ant-api03-${'z'.repeat(40)}`;
  const corrupt = `{"mcpServers": {"apiKey": "${secret}", broken`;
  writeFileSync(join(home, '.claude.json'), corrupt);
  const run = runInstaller(home);
  assert.equal(run.status, 1);
  assert.equal(statusOf(run.summary().mcpRegistrations, '.claude.json'), 'error: not valid JSON (left untouched)');
  assert.equal(readFileSync(join(home, '.claude.json'), 'utf8'), corrupt);
  assert.ok(!run.stdout.includes(secret));
  assert.equal(readdirSync(home).filter((name) => name.includes('.bak-')).length, 0);
});
