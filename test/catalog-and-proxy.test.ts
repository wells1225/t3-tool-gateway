import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  BUILTIN_TOOL_DESCRIPTORS,
  MAX_SEARCH_LIMIT,
  compareRisk,
  unsafePackId,
  unsafeToolId,
} from '../src/contracts/index.ts';
import type { ExternalMcpServerConfig, ToolDescriptor } from '../src/contracts/index.ts';
import {
  ToolCatalogRegistry,
  inferRemoteToolRisk,
  listExternalPresets,
  parseRegistryConfig,
  searchCatalog,
  tokenize,
} from '../src/catalog/index.ts';
import {
  AuditLog,
  FrameTooLargeError,
  HttpMcpConnection,
  LazyMcpSupervisor,
  McpFrameDecoder,
  buildScrubbedEnv,
  guardToolOutput,
} from '../src/runtime/index.ts';

const FIXTURE = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'fake-mcp-server.mjs');

function tempDir(t: test.TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 't3-gw-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function topIds(query: string, extra: Partial<Parameters<typeof searchCatalog>[1]> = {}, n = 3): string[] {
  return searchCatalog(BUILTIN_TOOL_DESCRIPTORS, { query, ...extra })
    .slice(0, n)
    .map((hit) => hit.id);
}

function fakeServer(id: string, overrides: Partial<ExternalMcpServerConfig> = {}, flags: string[] = []): ExternalMcpServerConfig {
  return {
    id: unsafePackId(id),
    title: 'Fake MCP',
    description: 'Test fixture server',
    category: 'external-mcp',
    enabled: true,
    transport: { kind: 'stdio', command: process.execPath, args: [FIXTURE, ...flags] },
    idleTtlMs: 60_000,
    defaultRisk: 'write',
    cachedTools: [],
    ...overrides,
  };
}

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function waitUntil(check: () => boolean, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!check()) {
    if (Date.now() > deadline) throw new Error('Timed out waiting for condition');
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}

function parseTextContent(content: unknown): Record<string, unknown> {
  assert.ok(Array.isArray(content));
  const first = content[0] as { text: string };
  return JSON.parse(first.text) as Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Tokenizer and BM25 search
// ---------------------------------------------------------------------------

test('tokenize splits ids and case styles and singularizes plurals', () => {
  assert.deepEqual(tokenize('getWindowList'), ['get', 'window', 'list']);
  assert.deepEqual(tokenize('screen.record_start'), ['screen', 'record', 'start']);
  assert.deepEqual(tokenize('chrome-devtools'), ['chrome', 'devtool']);
  assert.deepEqual(tokenize('recordings screenshots windows clicks'), ['recording', 'screenshot', 'window', 'click']);
  assert.deepEqual(tokenize('status process'), ['status', 'process']);
});

test('search ranks the obvious tool first for natural queries', () => {
  assert.equal(topIds('screenshot')[0], 'screen.screenshot');
  assert.equal(topIds('screen.screenshot')[0], 'screen.screenshot');
  assert.equal(topIds('record screen video')[0], 'screen.record_start');
  assert.ok(topIds('screen record').includes('screen.record_start'));
  assert.equal(topIds('ocr image text')[0], 'ocr.extract');
  assert.deepEqual(new Set(topIds('ocr', {}, 2)), new Set(['ocr.extract', 'ocr.capture_and_read']));
  assert.equal(topIds('click button')[0], 'desktop.click');
  assert.equal(topIds('click window')[0], 'desktop.click');
  assert.deepEqual(new Set(topIds('clipboard', {}, 2)), new Set(['clipboard.read', 'clipboard.write']));
  assert.equal(topIds('window list')[0], 'window.list');
  assert.equal(topIds('list windows')[0], 'window.list');
});

test('search filters by category, risk ceiling, and platform', () => {
  const screen = searchCatalog(BUILTIN_TOOL_DESCRIPTORS, { query: 'capture', category: 'screen' });
  assert.ok(screen.length > 0);
  assert.ok(screen.every((hit) => hit.category === 'screen'));

  const safe = searchCatalog(BUILTIN_TOOL_DESCRIPTORS, { query: 'screen record video', riskMax: 'screen-read', limit: 25 });
  assert.ok(safe.every((hit) => compareRisk(hit.risk, 'screen-read') <= 0));
  assert.ok(!safe.some((hit) => hit.id === 'screen.record_start'));

  const macOnly: ToolDescriptor = { ...BUILTIN_TOOL_DESCRIPTORS[0]!, id: unsafeToolId('screen.mac_only'), platforms: ['darwin'] };
  const tools = [...BUILTIN_TOOL_DESCRIPTORS, macOnly];
  assert.ok(!searchCatalog(tools, { query: 'mac_only', platform: 'win32' }).some((h) => h.id === 'screen.mac_only'));
  assert.equal(searchCatalog(tools, { query: 'screen.mac_only', platform: 'darwin' })[0]?.id, 'screen.mac_only');
});

test('empty and wildcard queries list tools by pack, risk, and name, with clamped limits and state', () => {
  const all = searchCatalog(BUILTIN_TOOL_DESCRIPTORS, { query: '  ', limit: 1000 });
  assert.equal(all.length, Math.min(MAX_SEARCH_LIMIT, BUILTIN_TOOL_DESCRIPTORS.length));
  const packs = all.map((hit) => hit.packId);
  assert.deepEqual(packs, [...packs].sort());
  assert.ok(all.every((hit) => hit.score === 0 && hit.state === 'ready'));

  assert.equal(searchCatalog(BUILTIN_TOOL_DESCRIPTORS, { query: '*', limit: 0 }).length, 1);
  assert.equal(searchCatalog(BUILTIN_TOOL_DESCRIPTORS, { query: '*' }).length, 8);
  const sleeping = searchCatalog(BUILTIN_TOOL_DESCRIPTORS, { query: 'ocr', getState: () => 'lazy-sleeping' });
  assert.ok(sleeping.every((hit) => hit.state === 'lazy-sleeping'));
  assert.deepEqual(searchCatalog(BUILTIN_TOOL_DESCRIPTORS, { query: 'zzqxv nothingmatches' }), []);
  // Overlong queries are capped, not rejected.
  assert.ok(searchCatalog(BUILTIN_TOOL_DESCRIPTORS, { query: `screenshot ${'x'.repeat(5000)}` }).length > 0);
});

// ---------------------------------------------------------------------------
// Risk inference
// ---------------------------------------------------------------------------

test('remote tool risk inference is conservative and token-bounded', () => {
  assert.equal(inferRemoteToolRisk('delete_file', '', 'read-only'), 'destructive');
  assert.equal(inferRemoteToolRisk('run_command', '', 'read-only'), 'destructive');
  assert.equal(inferRemoteToolRisk('browser_evaluate', '', 'read-only'), 'destructive');
  assert.equal(inferRemoteToolRisk('browser_click', '', 'read-only'), 'input-control');
  assert.equal(inferRemoteToolRisk('pressKeyCombo', '', 'read-only'), 'input-control');
  assert.equal(inferRemoteToolRisk('record_start', '', 'read-only'), 'screen-record');
  assert.equal(inferRemoteToolRisk('take_screenshot', '', 'read-only'), 'screen-read');
  assert.equal(inferRemoteToolRisk('clipboard_read', '', 'write'), 'screen-read');
  assert.equal(inferRemoteToolRisk('list_issues', 'Lists issues', 'write'), 'read-only');
  assert.equal(inferRemoteToolRisk('warden_premerge_checks', '', 'write'), 'read-only');
  assert.equal(inferRemoteToolRisk('frobnicate', '', 'write'), 'write');
  // `rm` must not match inside `transform`.
  assert.equal(inferRemoteToolRisk('transform_data', '', 'write'), 'write');
  // A description can escalate but never lower risk.
  assert.equal(inferRemoteToolRisk('get_page', 'Fetches a page and may delete the cache', 'read-only'), 'destructive');
  assert.equal(inferRemoteToolRisk('nuke', 'Only reads and lists things', 'destructive'), 'destructive');
  assert.equal(inferRemoteToolRisk('browser_drag', 'Perform drag and drop between two elements', 'input-control'), 'input-control');
  // Explicit overrides win.
  assert.equal(inferRemoteToolRisk('delete_file', '', 'read-only', { delete_file: 'write' }), 'write');
});

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

test('registry persists pack and tool toggles and external servers through injected IO', () => {
  const files = new Map<string, string>();
  const io = {
    configPath: '/virtual/registry.json',
    readFile: (p: string): string => {
      const data = files.get(p);
      if (data === undefined) throw Object.assign(new Error('missing'), { code: 'ENOENT' });
      return data;
    },
    writeFile: (p: string, data: string): void => {
      files.set(p, data);
    },
  };
  const registry = new ToolCatalogRegistry(io);
  assert.equal(registry.loadError, null);
  const builtinCount = BUILTIN_TOOL_DESCRIPTORS.length;
  assert.equal(registry.listAllTools().length, builtinCount);

  registry.setPackEnabled(unsafePackId('clipboard'), false);
  registry.setToolEnabled(unsafeToolId('screen.screenshot'), false);
  assert.ok(registry.isPackDisabled('clipboard'));
  assert.ok(registry.isToolDisabled('screen.screenshot'));
  assert.ok(!registry.listAllTools().some((t) => t.packId === 'clipboard' || t.id === 'screen.screenshot'));
  assert.equal(registry.listAllTools({ includeDisabled: true }).length, builtinCount);
  assert.ok(registry.getTool(unsafeToolId('screen.screenshot')), 'disabled tools stay describable');
  assert.notEqual(registry.search({ query: 'screenshot' })[0]?.id, 'screen.screenshot');

  const server = fakeServer('fake', {
    cachedTools: [
      { remoteName: 'browser_click', description: 'Click it', inputSchema: { type: 'object' }, inferredRisk: 'input-control' },
      { remoteName: 'weird name!', description: '', inputSchema: { type: 'object' }, inferredRisk: 'write' },
      { remoteName: 'weird name?', description: '', inputSchema: { type: 'object' }, inferredRisk: 'write' },
    ],
  });
  registry.upsertExternalServer(server);
  const external = registry.listAllTools().filter((t) => t.packId === 'fake');
  assert.deepEqual(external.map((t) => t.id), ['fake.browser_click', 'fake.weird_name_', 'fake.weird_name__2']);
  assert.deepEqual(external[1]?.backend, { kind: 'mcp-stdio', serverId: 'fake', remoteToolName: 'weird name!' });
  assert.equal(registry.search({ query: 'fake.browser_click' })[0]?.id, 'fake.browser_click');

  // Reload from the persisted file.
  const reloaded = new ToolCatalogRegistry(io);
  assert.ok(reloaded.isPackDisabled('clipboard'));
  assert.ok(reloaded.isToolDisabled('screen.screenshot'));
  assert.equal(reloaded.listExternalServers().length, 1);

  assert.ok(reloaded.updateCachedTools(unsafePackId('fake'), [], '2026-12-07T00:00:00.000Z'));
  assert.equal(reloaded.getExternalServer(unsafePackId('fake'))?.lastSyncedAt, '2026-12-07T00:00:00.000Z');
  assert.ok(!reloaded.updateCachedTools(unsafePackId('missing'), []));

  reloaded.setPackEnabled(unsafePackId('fake'), false);
  assert.equal(reloaded.getExternalServer(unsafePackId('fake'))?.enabled, false);
  reloaded.setPackEnabled(unsafePackId('clipboard'), true);
  assert.ok(!reloaded.isPackDisabled('clipboard'));

  assert.ok(reloaded.removeExternalServer(unsafePackId('fake')));
  assert.ok(!reloaded.removeExternalServer(unsafePackId('fake')));
  assert.equal(parseRegistryConfig(files.get(io.configPath) ?? null).externalServers.length, 0);
});

test('registry rejects shadowing built-in packs and refuses to overwrite a corrupt config', () => {
  const registry = new ToolCatalogRegistry();
  assert.throws(() => registry.upsertExternalServer(fakeServer('screen')), /reserved for a built-in pack/);

  assert.deepEqual(parseRegistryConfig(null).externalServers, []);
  assert.throws(() => parseRegistryConfig('{not json'), /not valid JSON/);
  assert.throws(() => parseRegistryConfig('{"version":2}'), /version/);
  assert.throws(
    () => parseRegistryConfig(JSON.stringify({ version: 1, disabledPacks: [], disabledTools: [], externalServers: [{ id: 'x' }] })),
    /externalServers\[0\]/,
  );

  let writes = 0;
  const corrupt = new ToolCatalogRegistry({
    configPath: '/virtual/registry.json',
    readFile: () => '{corrupt',
    writeFile: () => {
      writes += 1;
    },
  });
  assert.match(corrupt.loadError ?? '', /not valid JSON/);
  assert.equal(corrupt.listAllTools().length, BUILTIN_TOOL_DESCRIPTORS.length);
  assert.throws(() => corrupt.setPackEnabled(unsafePackId('screen'), false), /Refusing to overwrite/);
  assert.equal(writes, 0);
});

// ---------------------------------------------------------------------------
// Presets
// ---------------------------------------------------------------------------

test('external presets cover the curated servers and detect local installs', (t) => {
  const home = tempDir(t);
  const known = new Set([join(home, '.t3', 'projects', 'repo-warden', 'src', 'cli.ts'), join('/bin', 'npx')]);
  const presets = listExternalPresets({ homeDir: home, platform: 'linux', nodeBin: '/usr/bin/node', pathEnv: '/bin', fileExists: (p) => known.has(p) });
  assert.deepEqual(
    presets.map((p) => p.preset.id),
    ['repo-warden', 't3-agent-hub', 'cua-driver', 'playwright', 'chrome-devtools', 'peekaboo', 'terminator', 'cap'],
  );
  const byId = new Map(presets.map((p) => [p.preset.id as string, p]));
  assert.equal(byId.get('repo-warden')?.detected, true);
  assert.equal(byId.get('repo-warden')?.preset.defaultRisk, 'write');
  assert.deepEqual(byId.get('repo-warden')?.preset.transport, {
    kind: 'stdio',
    command: '/usr/bin/node',
    args: [join(home, '.t3', 'projects', 'repo-warden', 'src', 'cli.ts'), 'mcp'],
  });
  assert.equal(byId.get('t3-agent-hub')?.detected, false);
  assert.equal(byId.get('playwright')?.detected, true);
  assert.equal(byId.get('cua-driver')?.detected, false);
  assert.equal(byId.get('peekaboo')?.recommendedForPlatform, false);
  assert.equal(byId.get('terminator')?.recommendedForPlatform, false);

  const win = listExternalPresets({ homeDir: home, platform: 'win32', pathEnv: '', fileExists: () => false });
  const playwright = win.find((p) => p.preset.id === 'playwright')?.preset.transport;
  assert.deepEqual(playwright, { kind: 'stdio', command: 'cmd.exe', args: ['/d', '/s', '/c', 'npx', '-y', '@playwright/mcp@latest'] });
  assert.equal(win.find((p) => p.preset.id === 't3-agent-hub')?.recommendedForPlatform, false);
  assert.equal(win.find((p) => p.preset.id === 'terminator')?.recommendedForPlatform, true);
  // A .cmd shim counts for npx (run through cmd.exe) but not for directly spawned binaries.
  const shims = new Set([join('C:\\tools', 'npx.cmd'), join('C:\\tools', 'cap.cmd')]);
  const winShims = listExternalPresets({ homeDir: home, platform: 'win32', pathEnv: 'C:\\tools', fileExists: (p) => shims.has(p) });
  assert.equal(winShims.find((p) => p.preset.id === 'playwright')?.detected, true);
  assert.equal(winShims.find((p) => p.preset.id === 'cap')?.detected, false);

  // Every preset is a valid registry entry once tools are attached.
  const registry = new ToolCatalogRegistry();
  for (const info of presets) registry.upsertExternalServer({ ...info.preset, cachedTools: [] });
  assert.equal(registry.listExternalServers().length, presets.length);
});

// ---------------------------------------------------------------------------
// Output guard and audit log
// ---------------------------------------------------------------------------

test('output guard keeps small payloads inline and spills large ones to a redacted artifact', (t) => {
  const dir = tempDir(t);
  const small = { ok: true, items: [1, 2, 3] };
  const inline = guardToolOutput(small, { artifactsDir: dir, toolId: 'screen.displays' });
  assert.equal(inline.spilled, false);
  assert.equal(inline.inlinePayload, small);
  assert.equal(inline.redacted, false);

  const redactCalls: number[] = [];
  const redact = (text: string): string => {
    redactCalls.push(text.length);
    return text.replaceAll('sk-SECRET', '[REDACTED]');
  };
  const smallSecret = guardToolOutput({ token: 'sk-SECRET' }, { artifactsDir: dir, toolId: 'x.y', redact });
  assert.deepEqual(smallSecret.inlinePayload, { token: '[REDACTED]' });
  assert.equal(smallSecret.redacted, true);

  const big = { log: `${'line of output\n'.repeat(1700)}sk-SECRET` };
  const spilled = guardToolOutput(big, { artifactsDir: dir, toolId: '../evil/tool.id', redact });
  assert.equal(spilled.spilled, true);
  assert.ok(spilled.totalChars > 25_000);
  assert.equal(redactCalls.length, 2);
  const path = spilled.artifactPath ?? '';
  assert.equal(dirname(path), dir, 'artifact stays inside artifactsDir');
  assert.match(path, /evil_tool_id-[0-9a-f]{8}\.json$/);
  const saved = readFileSync(path, 'utf8');
  assert.ok(saved.includes('[REDACTED]') && !saved.includes('sk-SECRET'));
  const preview = spilled.inlinePayload as { truncated: boolean; preview: string; artifactPath: string; totalChars: number };
  assert.equal(preview.truncated, true);
  assert.equal(preview.preview.length, 2000);
  assert.equal(preview.artifactPath, path);
  assert.equal(preview.totalChars, spilled.totalChars);
  assert.equal(readdirSync(dir).length, 1);

  // A payload that cannot be JSON-serialized is returned as the (redacted) text the redactor saw.
  const circular: Record<string, unknown> = { secret: 'sk-SECRET' };
  circular['self'] = circular;
  assert.equal(guardToolOutput(circular, { artifactsDir: dir, toolId: 'x.y' }).inlinePayload, '[object Object]');

  const text = guardToolOutput('a'.repeat(50), { artifactsDir: dir, toolId: 'x.y', maxInlineChars: 10 });
  assert.match(text.artifactPath ?? '', /\.txt$/);
  assert.equal((text.inlinePayload as { preview: string }).preview.length, 10);
});

test('audit log keeps a bounded ring, notifies subscribers, and appends NDJSON', (t) => {
  const dir = tempDir(t);
  const log = new AuditLog({ stateDir: dir, maxEvents: 3 });
  const seen: string[] = [];
  const unsubscribe = log.subscribe((event) => seen.push(event.id));
  log.subscribe(() => {
    throw new Error('broken subscriber');
  });
  for (let i = 0; i < 5; i += 1) {
    log.record({ eventType: 'tool_call', status: 'ok', toolId: `screen.t${i}`, note: 'n'.repeat(1000) });
  }
  const events = log.list();
  assert.deepEqual(events.map((e) => e.toolId), ['screen.t2', 'screen.t3', 'screen.t4']);
  assert.deepEqual(log.list(1).map((e) => e.toolId), ['screen.t4']);
  assert.equal(seen.length, 5);
  assert.ok((events[0]?.note?.length ?? 0) <= 300);
  unsubscribe();
  const smuggled = { eventType: 'tool_call', status: 'ok', args: { password: 'hunter2' } } as unknown as Parameters<AuditLog['record']>[0];
  const recorded = log.record(smuggled);
  assert.equal(seen.length, 5);
  assert.ok(!('args' in recorded));
  const lines = readFileSync(join(dir, 'logs', 'audit.ndjson'), 'utf8').trim().split('\n');
  assert.equal(lines.length, 6);
  assert.ok(!lines.join('').includes('hunter2'));
  assert.equal(new AuditLog().list().length, 0);
});

// ---------------------------------------------------------------------------
// Framing, env scrubbing, HTTP transport
// ---------------------------------------------------------------------------

test('frame decoder handles split NDJSON, Content-Length frames, junk lines, and oversize frames', () => {
  const decoder = new McpFrameDecoder(1024);
  const body = JSON.stringify({ id: 2, text: 'héllo' });
  const framed = Buffer.from(`Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
  const stream = Buffer.concat([Buffer.from('{"id":1}\nnot json\n'), framed, Buffer.from('\n{"id":3}\n')]);
  const out: unknown[] = [];
  for (let i = 0; i < stream.length; i += 3) out.push(...decoder.push(stream.subarray(i, i + 3)));
  assert.deepEqual(out, [{ id: 1 }, { id: 2, text: 'héllo' }, { id: 3 }]);
  assert.equal(decoder.skippedLines, 1);

  assert.throws(() => new McpFrameDecoder(1024).push(Buffer.from('Content-Length: 5000\r\n\r\n')), FrameTooLargeError);
  assert.throws(() => new McpFrameDecoder(16).push(Buffer.from('x'.repeat(64))), FrameTooLargeError);
});

test('scrubbed env keeps only the OS baseline and allowlisted names', () => {
  const source = { Path: 'C:\\bin', SYSTEMROOT: 'C:\\Windows', TEST_SECRET_TOKEN: 'shh', OPENAI_API_KEY: 'k', MY_VAR: 'v' };
  assert.deepEqual(buildScrubbedEnv([], source, 'win32'), { Path: 'C:\\bin', SYSTEMROOT: 'C:\\Windows' });
  assert.deepEqual(buildScrubbedEnv(['my_var', 'bad name'], source, 'win32'), { Path: 'C:\\bin', SYSTEMROOT: 'C:\\Windows', MY_VAR: 'v' });
  assert.deepEqual(buildScrubbedEnv(['my_var'], source, 'linux'), { Path: 'C:\\bin', SYSTEMROOT: 'C:\\Windows' });
});

test('HTTP transport handles JSON and SSE replies, session ids, and env-sourced auth', async (t) => {
  const seen: Array<{ method: string | undefined; session: string | undefined; auth: string | undefined }> = [];
  const server = createServer((req, res) => {
    let raw = '';
    req.on('data', (chunk: Buffer) => (raw += chunk.toString('utf8')));
    req.on('end', () => {
      const message = raw === '' ? {} : (JSON.parse(raw) as { id?: number; method?: string });
      seen.push({ method: message.method ?? req.method, session: req.headers['mcp-session-id'] as string | undefined, auth: req.headers.authorization });
      if (req.method === 'DELETE' || message.id === undefined) {
        res.writeHead(202).end();
        return;
      }
      if (message.method === 'initialize') {
        res.writeHead(200, { 'content-type': 'application/json', 'mcp-session-id': 'sess-1' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: message.id, result: { protocolVersion: '2024-11-05' } }));
        return;
      }
      const result =
        message.method === 'tools/list'
          ? { tools: [{ name: 'remote_read', description: 'Read', inputSchema: { type: 'object' } }] }
          : { content: [{ type: 'text', text: 'hi' }] };
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.end(`: keep-alive\n\nevent: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: message.id, result })}\n\n`);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const { port } = server.address() as AddressInfo;

  const connection = new HttpMcpConnection({ url: `http://127.0.0.1:${port}/mcp`, authEnvVar: 'GW_TEST_TOKEN', env: { GW_TEST_TOKEN: 'tok-123' } });
  await connection.initialize(5_000);
  const tools = await connection.listTools(5_000);
  assert.deepEqual(tools.map((tool) => tool.name), ['remote_read']);
  const outcome = await connection.callTool('remote_read', {}, 5_000);
  assert.deepEqual(outcome, { content: [{ type: 'text', text: 'hi' }], isError: false });
  await connection.close();
  assert.equal(connection.isAlive(), false);

  assert.equal(seen[0]?.session, undefined);
  assert.ok(seen.slice(1).every((s) => s.session === 'sess-1'));
  assert.ok(seen.every((s) => s.auth === 'Bearer tok-123'));
  assert.equal(seen.at(-1)?.method, 'DELETE');

  const refused = new HttpMcpConnection({ url: `http://127.0.0.1:${port}/mcp`, authEnvVar: 'GW_TEST_TOKEN', env: { GW_TEST_TOKEN: 'tok-123' } });
  server.close();
  await assert.rejects(refused.initialize(2_000), (error: Error) => !error.message.includes('tok-123'));
});

// ---------------------------------------------------------------------------
// End-to-end lazy stdio proxy
// ---------------------------------------------------------------------------

test('lazy supervisor syncs, spawns on demand, reuses, scrubs env, reaps idle, and stops all', async (t) => {
  process.env['TEST_SECRET_TOKEN'] = 'dummy-secret';
  const events: string[] = [];
  const supervisor = new LazyMcpSupervisor({ onEvent: (e) => events.push(`${e.kind}:${e.id}`) });
  t.after(async () => {
    await supervisor.stopAll();
    delete process.env['TEST_SECRET_TOKEN'];
  });

  const config = fakeServer('fake');
  const tools = await supervisor.syncServerTools(config, 10_000);
  assert.deepEqual(
    tools.map((tool) => [tool.remoteName, tool.inferredRisk]),
    [
      // No keyword in the name, and a description cannot lower risk: falls back to the server default.
      ['whoami', 'write'],
      ['echo_env', 'write'],
      ['browser_click', 'input-control'],
      ['delete_everything', 'destructive'],
      ['ping_status', 'read-only'],
      ['fail', 'write'],
    ],
  );
  assert.equal(supervisor.getServerState(config), 'lazy-sleeping', 'sync leaves no server running');
  assert.equal(supervisor.getServerState({ ...config, enabled: false }), 'disabled');

  const first = await supervisor.callRemoteTool(config, 'whoami', {}, 10_000);
  assert.equal(first.ok, true);
  assert.equal(supervisor.getServerState(config), 'lazy-running');
  const pid = parseTextContent(first.content)['pid'] as number;
  assert.equal(supervisor.getServerPid(config.id), pid);
  const second = await supervisor.callRemoteTool(config, 'whoami', {});
  assert.equal(parseTextContent(second.content)['pid'], pid, 'warm call reuses the same process');

  const ping = await supervisor.callRemoteTool(config, 'ping_status', {});
  assert.equal(parseTextContent(ping.content)['pingAnswered'], true);
  const failed = await supervisor.callRemoteTool(config, 'fail', {});
  assert.deepEqual([failed.ok, failed.isError], [false, true]);

  const leaked = await supervisor.callRemoteTool(config, 'echo_env', { name: 'TEST_SECRET_TOKEN' });
  assert.equal(parseTextContent(leaked.content)['value'], null, 'secret is not forwarded by default');

  // Changing the allowlist restarts the server with the new environment.
  const allowed = fakeServer('fake', { transport: { kind: 'stdio', command: process.execPath, args: [FIXTURE], envAllowlist: ['TEST_SECRET_TOKEN'] } });
  const visible = await supervisor.callRemoteTool(allowed, 'echo_env', { name: 'TEST_SECRET_TOKEN' });
  assert.equal(parseTextContent(visible.content)['value'], 'dummy-secret');
  assert.notEqual(supervisor.getServerPid(allowed.id), pid);
  await waitUntil(() => !isProcessAlive(pid), 5_000);

  // Idle TTL reaps the process back to sleeping.
  const quick = fakeServer('quick', { idleTtlMs: 150 }, ['--content-length']);
  const quickCall = await supervisor.callRemoteTool(quick, 'whoami', {});
  assert.equal(quickCall.ok, true, 'Content-Length framed servers work too');
  const quickPid = parseTextContent(quickCall.content)['pid'] as number;
  await waitUntil(() => supervisor.getServerState(quick) === 'lazy-sleeping', 5_000);
  await waitUntil(() => !isProcessAlive(quickPid), 5_000);

  // A dead process is replaced on the next call.
  const allowedPid = supervisor.getServerPid(allowed.id) ?? 0;
  process.kill(allowedPid);
  await waitUntil(() => supervisor.getServerState(allowed) === 'lazy-sleeping', 5_000);
  const revived = await supervisor.callRemoteTool(allowed, 'whoami', {});
  assert.equal(revived.ok, true);
  const revivedPid = parseTextContent(revived.content)['pid'] as number;
  assert.notEqual(revivedPid, allowedPid);

  const missing = await supervisor.callRemoteTool(fakeServer('broken', { transport: { kind: 'stdio', command: join(FIXTURE, 'nope'), args: [] } }), 'x', {}, 2_000);
  assert.equal(missing.ok, false);
  assert.match(missing.error ?? '', /Failed to start MCP server broken/);

  assert.equal(await supervisor.stopAll(), 1);
  assert.ok(!isProcessAlive(revivedPid));
  assert.equal(supervisor.getServerState(allowed), 'lazy-sleeping');
  assert.ok(events.includes('stopped:quick') && events.includes('started:fake'));
});

test('a stuck handshake honors the call timeout and never stalls stopAll', async (t) => {
  const supervisor = new LazyMcpSupervisor();
  t.after(() => supervisor.stopAll());
  const hung = fakeServer('hung', {}, ['--hang-initialize']);

  const timedOut = await supervisor.callRemoteTool(hung, 'whoami', {}, 300);
  assert.equal(timedOut.ok, false);
  assert.match(timedOut.error ?? '', /timed out after 300ms/);

  const pending = supervisor.callRemoteTool(hung, 'whoami', {}, 60_000);
  await waitUntil(() => supervisor.getServerState(hung) === 'lazy-running', 5_000);
  const started = Date.now();
  assert.equal(await supervisor.stopAll(), 1);
  assert.ok(Date.now() - started < 5_000, 'stopAll returned without waiting for the handshake timeout');
  const result = await pending;
  assert.equal(result.ok, false);
  assert.equal(supervisor.getServerState(hung), 'lazy-sleeping');
});

test('stopping a server launched through cmd.exe kills the whole process tree', { skip: process.platform !== 'win32' }, async (t) => {
  const supervisor = new LazyMcpSupervisor();
  t.after(() => supervisor.stopAll());
  const viaShell = fakeServer('shell-wrapped', {
    // Group the command so cmd /s leaves quotes around paths such as Program Files intact.
    transport: { kind: 'stdio', command: 'cmd.exe', args: ['/d', '/s', '/c', '(', process.execPath, FIXTURE, '--ignore-eof', ')'] },
  });
  const call = await supervisor.callRemoteTool(viaShell, 'whoami', {}, 10_000);
  assert.equal(call.ok, true);
  const serverPid = parseTextContent(call.content)['pid'] as number;
  assert.notEqual(serverPid, supervisor.getServerPid(viaShell.id), 'the server is a grandchild of cmd.exe');
  assert.equal(await supervisor.stopAll(), 1);
  await waitUntil(() => !isProcessAlive(serverPid), 5_000);
});
