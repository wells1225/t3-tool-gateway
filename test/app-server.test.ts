import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import type { IncomingHttpHeaders } from 'node:http';
import { hostname, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, before, test } from 'node:test';
import type { TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { Script } from 'node:vm';
import { startGatewayAppServer } from '../src/app/index.ts';
import { runCli } from '../src/cli.ts';
import { unsafePackId } from '../src/contracts/index.ts';
import { GatewayEngine } from '../src/gateway/engine.ts';
import type { GatewayAppHandle } from '../src/gateway/engine.ts';
import { dispatchViaDaemon } from '../src/mcp/index.ts';
import { T3_EXPECTED_CONTEXT, T3_EXPECTED_RUNTIME, T3_THREAD_ID, createT3Home } from './fixtures/t3-home.ts';
import type { T3HomeFixture } from './fixtures/t3-home.ts';

const FIXTURE = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'fake-mcp-server.mjs');
const ICON_ASSET = join(dirname(fileURLToPath(import.meta.url)), '..', 'assets', 'icon.svg');
const FAKE_PACK = 'fakemcp';
const FAKE_TOOL = `${FAKE_PACK}.whoami`;

// Keep tests hermetic when run inside a live T3 Code session (never read the host's real ~/.t3).
let isolatedT3Home = '';
const savedT3Env: Record<string, string | undefined> = {};
before(() => {
  isolatedT3Home = realpathSync(mkdtempSync(join(tmpdir(), 't3-gw-empty-t3-')));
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
  if (isolatedT3Home) rmSync(isolatedT3Home, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

type Auth = 'none' | 'bearer' | 'csrf';

interface Reply {
  readonly status: number;
  readonly headers: IncomingHttpHeaders;
  readonly text: string;
  readonly json: any;
}

interface CallOptions {
  readonly auth?: Auth;
  readonly body?: unknown;
  readonly headers?: Record<string, string>;
}

function realTempDir(t: TestContext): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 't3-gw-app-')));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
  return dir;
}

async function boot(t: TestContext, stateDir = realTempDir(t)): Promise<GatewayAppHandle> {
  const handle = await startGatewayAppServer({ stateDir, port: 0 });
  t.after(() => handle.close());
  return handle;
}

function call(handle: GatewayAppHandle, method: string, path: string, opts: CallOptions = {}): Promise<Reply> {
  const headers: Record<string, string> = { ...opts.headers };
  if (opts.auth === 'bearer') headers['Authorization'] = `Bearer ${handle.apiToken}`;
  if (opts.auth === 'csrf') {
    headers['X-Gateway-CSRF'] = handle.csrfToken;
    headers['Origin'] = handle.url;
    headers['Sec-Fetch-Site'] = 'same-origin';
  }
  const payload = opts.body === undefined ? undefined : JSON.stringify(opts.body);
  if (payload !== undefined) headers['Content-Type'] = 'application/json';
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      { host: handle.host, port: handle.port, method, path, headers, agent: false },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json: unknown = undefined;
          try {
            json = JSON.parse(text);
          } catch {
            // Not JSON (the dashboard page).
          }
          resolve({ status: res.statusCode ?? 0, headers: res.headers, text, json });
        });
      },
    );
    req.on('error', reject);
    req.end(payload);
  });
}

async function waitFor<T>(probe: () => Promise<T | undefined>, label: string, timeoutMs = 10_000): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await probe();
    if (value !== undefined) return value;
    if (Date.now() > deadline) throw new Error(`Timed out waiting for ${label}`);
    await new Promise((r) => setTimeout(r, 25));
  }
}

function corsHeaders(headers: IncomingHttpHeaders): string[] {
  return Object.keys(headers).filter((name) => name.toLowerCase().startsWith('access-control-'));
}

function dispatch(handle: GatewayAppHandle, tool: string, args: Record<string, unknown>): Promise<Reply> {
  return call(handle, 'POST', '/api/v1/mcp-dispatch', { auth: 'bearer', body: { tool, args, clientSessionId: 'test' } });
}

async function setMode(handle: GatewayAppHandle, approvalMode: string): Promise<Reply> {
  const reply = await call(handle, 'POST', '/api/v1/policy/approval-mode', { auth: 'csrf', body: { approvalMode } });
  assert.equal(reply.status, 200, reply.text);
  assert.equal(reply.json.approvalMode, approvalMode);
  return reply;
}

/** Register the fake MCP fixture with `whoami` pinned to the gated `write` tier, then sync its tools. */
async function registerFakeServer(handle: GatewayAppHandle): Promise<void> {
  const config = {
    id: FAKE_PACK,
    title: 'Fake MCP',
    description: 'Test fixture server',
    category: 'external-mcp',
    enabled: true,
    transport: { kind: 'stdio', command: process.execPath, args: [FIXTURE] },
    idleTtlMs: 60_000,
    defaultRisk: 'write',
    riskOverrides: { whoami: 'write', echo_env: 'write' },
    cachedTools: [],
  };
  const added = await call(handle, 'POST', '/api/v1/servers', { auth: 'bearer', body: config });
  assert.equal(added.status, 200, added.text);
  const synced = await call(handle, 'POST', `/api/v1/servers/${FAKE_PACK}/sync`, { auth: 'bearer' });
  assert.equal(synced.status, 200, synced.text);
  assert.ok(synced.json.toolCount >= 2);
}

/** Start the fixture process with one call made while approvals are off, then turn them back on. */
async function warmFakeServer(handle: GatewayAppHandle): Promise<void> {
  const before = (await call(handle, 'GET', '/api/v1/policy')).json.approvalMode as string;
  await setMode(handle, 'auto-allow-guarded');
  const ran = await dispatch(handle, 'tool_call', { toolId: FAKE_TOOL, args: {} });
  assert.equal(ran.json.ok, true, ran.text);
  await setMode(handle, before);
}

interface PendingRecord {
  readonly id: string;
  readonly toolId: string;
  readonly packId: string;
  readonly summaryArgs: { readonly t3Context?: unknown };
}

async function waitForPending(handle: GatewayAppHandle, toolId: string): Promise<PendingRecord> {
  return waitFor(async () => {
    const reply = await call(handle, 'GET', '/api/v1/approvals');
    return (reply.json.pending as PendingRecord[]).find((p) => p.toolId === toolId);
  }, `pending approval for ${toolId}`);
}

/** A daemon whose engine reads T3 Code's state from the fixture home instead of the real `~/.t3`. */
async function bootWithT3Home(t: TestContext, t3: T3HomeFixture): Promise<GatewayAppHandle> {
  const engine = new GatewayEngine({ stateDir: realTempDir(t), interactiveApprovals: true, t3ContextResolver: t3.resolver });
  const handle = await startGatewayAppServer({ engine, port: 0 });
  t.after(async () => {
    await handle.close();
    await engine.dispose();
  });
  return handle;
}

async function denyPending(handle: GatewayAppHandle, id: string): Promise<void> {
  const reply = await call(handle, 'POST', `/api/v1/approvals/${id}/decide`, { auth: 'csrf', body: { action: 'deny', reason: 'test' } });
  assert.equal(reply.status, 200, reply.text);
}

async function cli(args: readonly string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  let stdout = '';
  let stderr = '';
  const code = await runCli(args, { stdout: (text) => (stdout += text), stderr: (text) => (stderr += text) });
  return { code, stdout, stderr };
}

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

test('GET / serves the dashboard with a nonce CSP, the CSRF token, and never the API token', async (t) => {
  const handle = await boot(t);
  const page = await call(handle, 'GET', '/');
  assert.equal(page.status, 200);
  assert.match(String(page.headers['content-type']), /^text\/html/);
  assert.equal(page.headers['x-frame-options'], 'DENY');
  assert.deepEqual(corsHeaders(page.headers), []);

  const csp = String(page.headers['content-security-policy']);
  const nonce = /script-src 'self' 'nonce-([^']+)'/.exec(csp)?.[1];
  assert.ok(nonce, `CSP carries a script nonce: ${csp}`);
  assert.ok(page.text.includes(`<script nonce="${nonce}">`));
  assert.ok(page.text.includes(`<style nonce="${nonce}">`));
  assert.ok(page.text.includes(handle.csrfToken));
  assert.ok(!page.text.includes(handle.apiToken), 'the API token must never reach the page');

  const again = await call(handle, 'GET', '/');
  assert.notEqual(/'nonce-([^']+)'/.exec(String(again.headers['content-security-policy']))?.[1], nonce);
});

test('the dashboard script compiles and stays inside the CSP and XSS rules', async (t) => {
  const handle = await boot(t);
  const page = await call(handle, 'GET', '/');
  const script = /<script nonce="[^"]+">([\s\S]*?)<\/script>/.exec(page.text)?.[1];
  assert.ok(script !== undefined);
  assert.doesNotThrow(() => new Script(script, { filename: 'dashboard.js' }));
  assert.ok(!page.text.includes('innerHTML'), 'no innerHTML anywhere');
  assert.ok(!/\sstyle="/.test(page.text), 'inline style attributes are blocked by the CSP');
  assert.ok(!/<[^>]+\son[a-z]+=/i.test(page.text), 'inline event handlers are blocked by the CSP');
  assert.ok(!/https?:\/\/(?!127\.0\.0\.1)/.test(page.text), 'no external URLs');
});

test('the guard refuses OPTIONS, foreign hosts and origins, and unauthenticated writes', async (t) => {
  const handle = await boot(t);

  const options = await call(handle, 'OPTIONS', '/api/v1/health');
  assert.equal(options.status, 405);
  assert.deepEqual(corsHeaders(options.headers), []);

  const health = await call(handle, 'GET', '/api/v1/health');
  assert.equal(health.status, 200);
  assert.equal(health.json.ok, true);
  assert.equal(health.json.pid, process.pid);
  assert.equal(health.json.approvalMode, 'risk-tiered');
  assert.ok(!health.text.includes(handle.apiToken));

  assert.equal((await call(handle, 'GET', '/api/v1/health', { headers: { Host: 'evil.example:80' } })).status, 403);
  assert.equal(
    (await call(handle, 'GET', '/api/v1/health', { headers: { Origin: 'http://evil.example' } })).status,
    403,
  );

  const body = { approvalMode: 'auto-allow-guarded' };
  const anonymous = await call(handle, 'POST', '/api/v1/policy/approval-mode', { body });
  assert.equal(anonymous.status, 401);
  const badBearer = await call(handle, 'POST', '/api/v1/policy/approval-mode', {
    body,
    headers: { Authorization: 'Bearer nope' },
  });
  assert.equal(badBearer.status, 401);
  const badCsrf = await call(handle, 'POST', '/api/v1/policy/approval-mode', {
    body,
    headers: { 'X-Gateway-CSRF': 'f'.repeat(64), Origin: handle.url },
  });
  assert.equal(badCsrf.status, 403);
  const csrfWithoutOrigin = await call(handle, 'POST', '/api/v1/policy/approval-mode', {
    body,
    headers: { 'X-Gateway-CSRF': handle.csrfToken },
  });
  assert.equal(csrfWithoutOrigin.status, 403);
  const anonymousDispatch = await call(handle, 'POST', '/api/v1/mcp-dispatch', { body: { tool: 'tool_status' } });
  assert.equal(anonymousDispatch.status, 401);

  assert.equal((await call(handle, 'GET', '/api/v1/policy')).json.approvalMode, 'risk-tiered');
  assert.equal((await call(handle, 'GET', '/api/v1/nope')).status, 404);
  assert.equal((await call(handle, 'DELETE', '/api/v1/health', { auth: 'bearer' })).status, 405);
});

test('the approval switch flips modes with the CSRF token and persists across restarts', async (t) => {
  const stateDir = realTempDir(t);
  const first = await startGatewayAppServer({ stateDir, port: 0 });
  let firstClosed = false;
  t.after(async () => {
    if (!firstClosed) await first.close();
  });

  await setMode(first, 'auto-allow-guarded');
  assert.equal((await call(first, 'GET', '/api/v1/health')).json.approvalMode, 'auto-allow-guarded');
  await setMode(first, 'risk-tiered');
  await setMode(first, 'auto-allow-guarded');
  const invalid = await call(first, 'POST', '/api/v1/policy/approval-mode', { auth: 'csrf', body: { approvalMode: 'yolo' } });
  assert.equal(invalid.status, 400);
  await first.close();
  firstClosed = true;

  const second = await boot(t, stateDir);
  assert.equal((await call(second, 'GET', '/api/v1/health')).json.approvalMode, 'auto-allow-guarded');
  assert.equal(second.apiToken, first.apiToken, 'the API token survives restarts');
  assert.notEqual(second.csrfToken, first.csrfToken, 'the CSRF token is per boot');
});

test('a gated call waits for a live approval, runs once approved, and fails closed on deny', async (t) => {
  const handle = await boot(t);
  await registerFakeServer(handle);

  const tools = await call(handle, 'GET', '/api/v1/tools?q=whoami');
  const listed = (tools.json.tools as { id: string; risk: string }[]).find((tool) => tool.id === FAKE_TOOL);
  assert.equal(listed?.risk, 'write');

  const approved = dispatch(handle, 'tool_call', { toolId: FAKE_TOOL, args: {} });
  const pending = await waitForPending(handle, FAKE_TOOL);
  const decision = await call(handle, 'POST', `/api/v1/approvals/${pending.id}/decide`, {
    auth: 'csrf',
    body: { action: 'approve-once' },
  });
  assert.equal(decision.status, 200, decision.text);
  const ran = await approved;
  assert.equal(ran.status, 200);
  assert.equal(ran.json.ok, true, ran.text);
  assert.equal(ran.json.isError, false);
  assert.match(JSON.stringify(ran.json.result.data), /pid/);

  const replay = await call(handle, 'POST', `/api/v1/approvals/${pending.id}/decide`, {
    auth: 'csrf',
    body: { action: 'approve-once' },
  });
  assert.equal(replay.status, 409);

  const denied = dispatch(handle, 'tool_call', { toolId: FAKE_TOOL, args: {} });
  const second = await waitForPending(handle, FAKE_TOOL);
  const deny = await call(handle, 'POST', `/api/v1/approvals/${second.id}/decide`, {
    auth: 'csrf',
    body: { action: 'deny', reason: 'not now' },
  });
  assert.equal(deny.status, 200);
  const refused = await denied;
  assert.equal(refused.json.ok, false);
  assert.equal(refused.json.isError, true);
  assert.equal(refused.json.result.denied, true);
  assert.equal(refused.json.result.denyCode, 'APPROVAL_DENIED');

  const recent = await call(handle, 'GET', '/api/v1/approvals');
  assert.deepEqual(recent.json.pending, []);
  assert.ok((recent.json.recent as { status: string }[]).some((r) => r.status === 'denied'));
});

test('with approvals off, gated tools run at once while hard guards still deny', async (t) => {
  const handle = await boot(t);
  await registerFakeServer(handle);
  await setMode(handle, 'auto-allow-guarded');

  const ran = await dispatch(handle, 'tool_call', { toolId: FAKE_TOOL, args: {} });
  assert.equal(ran.json.ok, true, ran.text);
  assert.deepEqual((await call(handle, 'GET', '/api/v1/approvals')).json.pending, []);

  const privateApp = await dispatch(handle, 'tool_call', { toolId: `${FAKE_PACK}.echo_env`, args: { app: '1Password' } });
  assert.equal(privateApp.json.ok, false);
  assert.equal(privateApp.json.result.denyCode, 'HARD_GUARD');

  const envFile = await dispatch(handle, 'tool_call', { toolId: `${FAKE_PACK}.echo_env`, args: { name: 'C:/proj/.env' } });
  assert.equal(envFile.json.ok, false);
  assert.equal(envFile.json.result.denyCode, 'HARD_GUARD');

  const dryRun = await call(handle, 'POST', '/api/v1/policy/dry-run', {
    auth: 'csrf',
    body: { toolId: `${FAKE_PACK}.echo_env`, args: { app: '1Password' } },
  });
  assert.equal(dryRun.json.verdict.kind, 'deny');
  assert.equal(dryRun.json.verdict.code, 'HARD_GUARD');
});

test('mcp-dispatch serves search, describe, status, and pack requests', async (t) => {
  const handle = await boot(t);

  const search = await dispatch(handle, 'tool_search', { query: 'screenshot' });
  assert.equal(search.json.ok, true);
  assert.equal(search.json.result.totalReturned, search.json.result.hits.length);
  assert.ok(search.json.result.hits.length > 0);

  const described = await dispatch(handle, 'tool_describe', { toolId: 'screen.screenshot' });
  assert.equal(described.json.ok, true);
  assert.equal(described.json.result.id, 'screen.screenshot');

  const unknown = await dispatch(handle, 'tool_describe', { toolId: 'nope.nothing' });
  assert.equal(unknown.json.ok, false);
  assert.equal(unknown.json.isError, true);
  assert.match(unknown.json.result.error, /Unknown tool/);

  const status = await dispatch(handle, 'tool_status', { includeCapabilities: false });
  assert.equal(status.json.ok, true);
  assert.equal(status.json.result.daemonConnected, true);

  // Requesting a pack lease in risk-tiered mode waits for approval, grants a lease, and can be revoked.
  const leasePending = dispatch(handle, 'tool_request', { packId: 'clipboard', reason: 'test lease' });
  const pendingLeaseReq = await waitFor(async () => {
    const list = (await call(handle, 'GET', '/api/v1/approvals')).json.pending as { id: string; packId: string }[];
    return list.find((r) => r.packId === 'clipboard');
  }, 'pending clipboard pack lease');
  const approveLease = await call(handle, 'POST', `/api/v1/approvals/${pendingLeaseReq.id}/decide`, {
    auth: 'csrf',
    body: { action: 'approve-pack-lease', leaseDurationMs: 300_000 },
  });
  assert.equal(approveLease.status, 200, approveLease.text);
  const lease = await leasePending;
  assert.equal(lease.json.ok, true, lease.text);
  const leases = (await call(handle, 'GET', '/api/v1/approvals')).json.leases as { id: string }[];
  assert.equal(leases.length, 1);
  const revoked = await call(handle, 'DELETE', `/api/v1/leases/${leases[0]?.id}`, { auth: 'csrf' });
  assert.equal(revoked.status, 200);
  assert.deepEqual((await call(handle, 'GET', '/api/v1/approvals')).json.leases, []);

  // In auto-allow-guarded mode, tool_request succeeds without minting a lingering lease.
  await setMode(handle, 'auto-allow-guarded');
  const autoReq = await dispatch(handle, 'tool_request', { packId: 'clipboard', reason: 'auto check' });
  assert.equal(autoReq.json.ok, true, autoReq.text);
  assert.deepEqual((await call(handle, 'GET', '/api/v1/approvals')).json.leases, []);
  await setMode(handle, 'risk-tiered');

  const badArgs = await dispatch(handle, 'tool_call', { toolId: 'screen.screenshot', timeoutMs: 'soon' });
  assert.equal(badArgs.status, 200, 'bad arguments to a known tool stay inside the MCP envelope');
  assert.equal(badArgs.json.ok, false);
  assert.equal(badArgs.json.isError, true);
  assert.match(badArgs.json.result.error, /timeoutMs/);

  const oddCategory = await dispatch(handle, 'tool_search', { query: 'x', category: 'bogus' });
  assert.equal(oddCategory.status, 200, oddCategory.text);
  assert.equal(oddCategory.json.isError, true);
  for (const [tool, args] of [
    ['tool_request', { packId: 'nope' }],
    ['tool_call', { toolId: 'nope.nothing' }],
  ] as const) {
    const refused = await dispatch(handle, tool, args);
    assert.equal(refused.status, 200, `${tool}: ${refused.text}`);
    assert.equal(refused.json.isError, true, tool);
  }

  for (const path of ['/health', '/status', '/policy', '/tools', '/approvals', '/servers', '/audit']) {
    const reply = await call(handle, 'GET', `/api/v1${path}`);
    assert.equal(reply.status, 200, path);
    assert.ok(!reply.text.includes(handle.apiToken), `the API token must never appear in ${path}`);
  }

  const bogus = await call(handle, 'POST', '/api/v1/mcp-dispatch', { auth: 'bearer', body: { tool: 'rm_rf' } });
  assert.equal(bogus.status, 400);
  const notObject = await call(handle, 'POST', '/api/v1/mcp-dispatch', { auth: 'bearer', body: [] });
  assert.equal(notObject.status, 400);
});

test('the policy round-trips through PUT, rejects unknown keys, and pack switches disable tools', async (t) => {
  const handle = await boot(t);

  const policy = (await call(handle, 'GET', '/api/v1/policy')).json as Record<string, unknown>;
  const privateApps = [...(policy['privateApps'] as string[]), 'Test Vault App'];
  const saved = await call(handle, 'PUT', '/api/v1/policy', { auth: 'csrf', body: { ...policy, privateApps } });
  assert.equal(saved.status, 200, saved.text);
  assert.deepEqual((await call(handle, 'GET', '/api/v1/policy')).json.privateApps, privateApps);

  const extraKey = await call(handle, 'PUT', '/api/v1/policy', { auth: 'csrf', body: { ...policy, surprise: true } });
  assert.equal(extraKey.status, 400);
  assert.deepEqual((await call(handle, 'GET', '/api/v1/policy')).json.privateApps, privateApps, 'a rejected PUT changes nothing');

  const off = await call(handle, 'POST', '/api/v1/packs/clipboard/enabled', { auth: 'csrf', body: { enabled: false } });
  assert.equal(off.status, 200, off.text);
  const tools = (await call(handle, 'GET', '/api/v1/tools')).json.tools as { id: string; packId: string; state: string }[];
  const clipboard = tools.filter((tool) => tool.packId === 'clipboard');
  assert.ok(clipboard.length > 0);
  assert.ok(clipboard.every((tool) => tool.state === 'disabled'));
  assert.ok(tools.some((tool) => tool.packId !== 'clipboard' && tool.state !== 'disabled'));
});

test('the SSE stream delivers policy events and closes cleanly', async (t) => {
  const handle = await boot(t);
  let buffer = '';
  let resolveConnected: () => void = () => {};
  const connected = new Promise<void>((r) => {
    resolveConnected = r;
  });
  const req = httpRequest({ host: handle.host, port: handle.port, path: '/api/v1/events', agent: false }, (res) => {
    assert.equal(res.statusCode, 200);
    assert.match(String(res.headers['content-type']), /^text\/event-stream/);
    assert.equal(res.headers['cache-control'], 'no-store');
    assert.deepEqual(corsHeaders(res.headers), []);
    res.setEncoding('utf8');
    res.on('data', (chunk: string) => {
      buffer += chunk;
      if (buffer.includes(': connected')) resolveConnected();
    });
  });
  req.on('error', () => undefined);
  req.end();
  t.after(() => req.destroy());

  await connected;
  await setMode(handle, 'auto-allow-guarded');
  const frame = await waitFor(async () => /event: policy\ndata: (.+)\n\n/.exec(buffer)?.[1], 'policy SSE event');
  assert.equal(JSON.parse(frame).approvalMode, 'auto-allow-guarded');
  req.destroy();
});

test('emergency stop denies pending approvals and stops warm MCP servers', async (t) => {
  const handle = await boot(t);
  await registerFakeServer(handle);
  await warmFakeServer(handle);
  const pid = handle.engine.supervisor.getServerPid(unsafePackId(FAKE_PACK));
  assert.ok(pid !== undefined && isProcessAlive(pid), 'the fixture is warm');

  const waiting = dispatch(handle, 'tool_call', { toolId: FAKE_TOOL, args: {} });
  await waitForPending(handle, FAKE_TOOL);

  const stop = await call(handle, 'POST', '/api/v1/emergency-stop', { auth: 'csrf', body: { reason: 'test stop' } });
  assert.equal(stop.status, 200, stop.text);
  assert.equal(stop.json.deniedApprovals, 1);
  assert.ok(stop.json.stoppedServers >= 1);

  const refused = await waiting;
  assert.equal(refused.json.ok, false);
  assert.equal(refused.json.result.denyCode, 'APPROVAL_DENIED');
  assert.equal(handle.engine.supervisor.getServerPid(unsafePackId(FAKE_PACK)), undefined);
  await waitFor(async () => (isProcessAlive(pid) ? undefined : true), 'fixture process exit');
});

test('servers register, sync, appear in search, and unregister', async (t) => {
  const handle = await boot(t);
  await registerFakeServer(handle);

  const serverState = async (): Promise<string | undefined> => {
    const servers = await call(handle, 'GET', '/api/v1/servers');
    assert.ok(Array.isArray(servers.json.presets) && servers.json.presets.length > 0);
    return (servers.json.servers as { id: string; state: string }[]).find((s) => s.id === FAKE_PACK)?.state;
  };
  assert.equal(await serverState(), 'lazy-sleeping', 'syncing uses a throwaway connection');
  await warmFakeServer(handle);
  assert.equal(await serverState(), 'lazy-running');

  const all = await call(handle, 'GET', '/api/v1/tools');
  assert.equal(all.json.mode, 'all');
  assert.ok((all.json.tools as { id: string }[]).some((tool) => tool.id === FAKE_TOOL));

  const found = await call(handle, 'GET', '/api/v1/tools?q=whoami');
  assert.equal(found.json.mode, 'search');
  assert.ok((found.json.tools as { id: string }[]).some((tool) => tool.id === FAKE_TOOL));

  const disabled = await call(handle, 'POST', `/api/v1/tools/${FAKE_TOOL}/enabled`, { auth: 'csrf', body: { enabled: false } });
  assert.equal(disabled.status, 200);
  const states = (await call(handle, 'GET', '/api/v1/tools')).json.tools as { id: string; state: string }[];
  assert.equal(states.find((tool) => tool.id === FAKE_TOOL)?.state, 'disabled');

  const stopped = await call(handle, 'POST', `/api/v1/servers/${FAKE_PACK}/stop`, { auth: 'csrf' });
  assert.equal(stopped.json.stopped, true);
  assert.equal(await serverState(), 'lazy-sleeping');

  const removed = await call(handle, 'DELETE', `/api/v1/servers/${FAKE_PACK}`, { auth: 'csrf' });
  assert.equal(removed.status, 200);
  const gone = await call(handle, 'GET', '/api/v1/tools?q=whoami');
  assert.ok(!(gone.json.tools as { id: string }[]).some((tool) => tool.id === FAKE_TOOL));
  assert.equal((await call(handle, 'DELETE', `/api/v1/servers/${FAKE_PACK}`, { auth: 'csrf' })).status, 404);

  const invalid = await call(handle, 'POST', '/api/v1/servers', { auth: 'csrf', body: { id: 'screen' } });
  assert.equal(invalid.status, 400);

  const audit = await call(handle, 'GET', '/api/v1/audit');
  assert.ok((audit.json.events as unknown[]).length > 0);
});

test('close() removes daemon.json, ends SSE clients, and is idempotent', async (t) => {
  const stateDir = realTempDir(t);
  const handle = await startGatewayAppServer({ stateDir, port: 0 });
  const infoPath = join(stateDir, 'run', 'daemon.json');
  const info = JSON.parse(readFileSync(infoPath, 'utf8'));
  assert.equal(info.pid, process.pid);
  assert.equal(info.port, handle.port);
  assert.equal(info.host, '127.0.0.1');

  let resolveConnected: () => void = () => {};
  const connected = new Promise<void>((r) => {
    resolveConnected = r;
  });
  const sseEnded = new Promise<void>((resolve) => {
    const req = httpRequest({ host: handle.host, port: handle.port, path: '/api/v1/events', agent: false }, (res) => {
      res.on('data', () => resolveConnected());
      res.on('close', () => resolve());
    });
    req.on('error', () => resolve());
    req.end();
  });
  await connected;

  await Promise.all([handle.close(), handle.close()]);
  await sseEnded;
  assert.equal(existsSync(infoPath), false);
  await assert.rejects(call(handle, 'GET', '/api/v1/health'));
});

test('startGatewayAppServer refuses non-loopback hosts', async (t) => {
  await assert.rejects(startGatewayAppServer({ stateDir: realTempDir(t), port: 0, host: '0.0.0.0' }), /127\.0\.0\.1 only/);
});

test('CLI policy write updates live daemon and daemon bridge reports redacted=true when secrets are stripped', async (t) => {
  const handle = await boot(t);
  const stateDir = handle.engine.stateDir;
  const secretValue = ['ghp', '_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('');
  process.env['TTG_TEST_SECRET_SAMPLE'] = secretValue;
  t.after(() => {
    delete process.env['TTG_TEST_SECRET_SAMPLE'];
  });

  // Register fixture with Bearer auth (custom stdio requires Bearer, not UI CSRF) and allowlisted env var.
  const added = await call(handle, 'POST', '/api/v1/servers', {
    auth: 'bearer',
    body: {
      id: FAKE_PACK,
      title: 'Fake MCP',
      description: 'Test stdio server',
      category: 'external-mcp',
      enabled: true,
      transport: { kind: 'stdio', command: process.execPath, args: [FIXTURE], envAllowlist: ['TTG_TEST_SECRET_SAMPLE'] },
      idleTtlMs: 30_000,
      defaultRisk: 'write',
      cachedTools: [],
    },
  });
  assert.equal(added.status, 200, added.text);
  const synced = await call(handle, 'POST', `/api/v1/servers/${FAKE_PACK}/sync`, { auth: 'csrf', body: {} });
  assert.equal(synced.status, 200, synced.text);

  // CLI policy switch routes straight into the running daemon with no restart.
  let out = '';
  let err = '';
  const code = await runCli(
    ['policy', '--approval-mode', 'auto-allow-guarded', '--state-dir', stateDir],
    {
      stdout: (s) => {
        out += s;
      },
      stderr: (s) => {
        err += s;
      },
    },
  );
  assert.equal(code, 0, err);
  const cliResult = JSON.parse(out);
  assert.equal(cliResult.viaDaemon, true);
  assert.equal(cliResult.approvalMode, 'auto-allow-guarded');
  assert.equal((await call(handle, 'GET', '/api/v1/policy')).json.approvalMode, 'auto-allow-guarded');

  // Calling echo_env through the real daemon bridge redacts the secret and sets redacted=true.
  const viaBridge = await dispatchViaDaemon(stateDir, {
    tool: 'tool_call',
    args: { toolId: `${FAKE_PACK}.echo_env`, args: { name: 'TTG_TEST_SECRET_SAMPLE' } },
    clientSessionId: 'bridge-e2e',
  });
  assert.equal(viaBridge.reachable, true);
  assert.equal(viaBridge.ok, true, JSON.stringify(viaBridge));
  const payload = viaBridge.result as { ok: boolean; redacted: boolean; data: unknown };
  assert.equal(payload.ok, true);
  assert.equal(payload.redacted, true);
  assert.ok(!JSON.stringify(payload).includes(secretValue));
});

test('review hardening: CSRF blocks custom stdio, presets work, dashboard URLs are hard-guarded, disconnect cancels pending, tightening revokes leases', async (t) => {
  const handle = await boot(t);
  await registerFakeServer(handle);

  // Finding #1: custom stdio registration via UI CSRF is refused with 403; missing Sec-Fetch-Site is refused 403; presetId works over CSRF.
  const customStdioViaCsrf = await call(handle, 'POST', '/api/v1/servers', {
    auth: 'csrf',
    body: {
      id: 'evilcmd',
      title: 'Evil',
      description: 'Should be blocked',
      category: 'external-mcp',
      enabled: true,
      transport: { kind: 'stdio', command: process.execPath, args: ['-e', 'process.exit(0)'] },
      idleTtlMs: 30_000,
      defaultRisk: 'write',
      cachedTools: [],
    },
  });
  assert.equal(customStdioViaCsrf.status, 403, customStdioViaCsrf.text);

  const missingFetchSite = await call(handle, 'POST', '/api/v1/policy/approval-mode', {
    headers: { 'X-Gateway-CSRF': handle.csrfToken, Origin: handle.url },
    body: { approvalMode: 'auto-allow-guarded' },
  });
  assert.equal(missingFetchSite.status, 403);

  const presetViaCsrf = await call(handle, 'POST', '/api/v1/servers', {
    auth: 'csrf',
    body: { presetId: 'playwright' },
  });
  assert.equal(presetViaCsrf.status, 200, presetViaCsrf.text);

  // Finding #4: tool targeting this daemon's bound loopback port is denied with HARD_GUARD even in auto-allow-guarded.
  await setMode(handle, 'auto-allow-guarded');
  const hitSelf = await dispatch(handle, 'tool_call', {
    toolId: FAKE_TOOL,
    args: { url: `http://127.0.0.1:${handle.port}/api/v1/policy` },
  });
  assert.equal(hitSelf.json.isError, true);
  assert.equal(hitSelf.json.result.denyCode, 'HARD_GUARD');

  // Finding #3: tightening approval mode revokes existing active leases immediately.
  handle.engine.approvalGate.grantPackLease(unsafePackId(FAKE_PACK), 'write', 300_000, 'pre-existing');
  assert.equal((await call(handle, 'GET', '/api/v1/approvals')).json.leases.length, 1);
  await setMode(handle, 'risk-tiered');
  assert.equal((await call(handle, 'GET', '/api/v1/approvals')).json.leases.length, 0);

  // Finding #6: disconnecting a waiting mcp-dispatch request immediately cancels its pending approval card.
  const req = httpRequest({
    host: handle.host,
    port: handle.port,
    method: 'POST',
    path: '/api/v1/mcp-dispatch',
    headers: {
      Authorization: `Bearer ${handle.apiToken}`,
      'Content-Type': 'application/json',
    },
    agent: false,
  });
  req.on('error', () => {
    // Expected when we destroy the socket mid-wait.
  });
  req.end(JSON.stringify({ tool: 'tool_call', args: { toolId: FAKE_TOOL, args: {} }, clientSessionId: 'drop-test' }));

  const pending = await waitFor(async () => {
    const list = (await call(handle, 'GET', '/api/v1/approvals')).json.pending as { id: string }[];
    return list[0];
  }, 'pending approval before disconnect');
  assert.ok(pending.id);

  req.destroy();
  await waitFor(async () => {
    const list = (await call(handle, 'GET', '/api/v1/approvals')).json.pending as { id: string }[];
    return list.length === 0 ? true : undefined;
  }, 'pending approval cancelled on disconnect');
});

test('approval cards name the T3 Code thread, project, and branch, and status reports the T3 Code runtime', async (t) => {
  const t3 = createT3Home(t);
  const handle = await bootWithT3Home(t, t3);
  await registerFakeServer(handle);
  const gatedCall = (extra: Record<string, unknown>): Promise<Reply> =>
    call(handle, 'POST', '/api/v1/mcp-dispatch', {
      auth: 'bearer',
      body: { tool: 'tool_call', args: { toolId: FAKE_TOOL, args: {} }, clientSessionId: 'test', ...extra },
    });

  // An explicit thread id is looked up in T3 Code's state database.
  const byThread = gatedCall({ threadId: T3_THREAD_ID });
  const threadCard = await waitForPending(handle, FAKE_TOOL);
  assert.deepEqual(threadCard.summaryArgs.t3Context, T3_EXPECTED_CONTEXT);
  await denyPending(handle, threadCard.id);
  assert.equal((await byThread).json.result.denyCode, 'APPROVAL_DENIED');

  // With no thread id, the project path finds the thread whose worktree holds it.
  const byPath = gatedCall({ projectPath: join(t3.worktree, 'src') });
  const pathCard = await waitForPending(handle, FAKE_TOOL);
  assert.deepEqual(pathCard.summaryArgs.t3Context, T3_EXPECTED_CONTEXT);
  await denyPending(handle, pathCard.id);
  await byPath;

  // Pack lease requests carry the same context.
  const lease = call(handle, 'POST', '/api/v1/mcp-dispatch', {
    auth: 'bearer',
    body: { tool: 'tool_request', args: { packId: 'clipboard', reason: 'copy a result' }, threadId: T3_THREAD_ID },
  });
  const leaseCard = await waitFor(async () => {
    const pending = (await call(handle, 'GET', '/api/v1/approvals')).json.pending as PendingRecord[];
    return pending.find((record) => record.packId === 'clipboard');
  }, 'pending clipboard pack lease');
  assert.deepEqual(leaseCard.summaryArgs.t3Context, T3_EXPECTED_CONTEXT);
  await denyPending(handle, leaseCard.id);
  assert.equal((await lease).json.result.granted, false);

  // Decided records keep the context, and a call with neither id nor path gets none.
  const recent = (await call(handle, 'GET', '/api/v1/approvals')).json.recent as PendingRecord[];
  assert.equal(recent.length, 3);
  assert.ok(recent.every((record) => JSON.stringify(record.summaryArgs.t3Context) === JSON.stringify(T3_EXPECTED_CONTEXT)));
  const anonymous = gatedCall({});
  const anonymousCard = await waitForPending(handle, FAKE_TOOL);
  assert.equal(anonymousCard.summaryArgs.t3Context, undefined);
  await denyPending(handle, anonymousCard.id);
  await anonymous;

  const status = await call(handle, 'GET', '/api/v1/status?capabilities=0');
  assert.equal(status.status, 200, status.text);
  assert.deepEqual(status.json.t3Runtime, T3_EXPECTED_RUNTIME);
});

test('the daemon serves its SVG icon and reports host and platform on health, all behind the guard', async (t) => {
  const handle = await boot(t);
  const icon = await call(handle, 'GET', '/icon.svg');
  assert.equal(icon.status, 200);
  assert.equal(icon.headers['content-type'], 'image/svg+xml; charset=utf-8');
  assert.equal(icon.headers['x-content-type-options'], 'nosniff');
  assert.match(String(icon.headers['content-security-policy']), /default-src 'none'/);
  assert.deepEqual(corsHeaders(icon.headers), []);
  const normalize = (text: string): string => text.replace(/\r\n/g, '\n').trim();
  assert.equal(normalize(icon.text), normalize(readFileSync(ICON_ASSET, 'utf8')));
  const head = await call(handle, 'HEAD', '/icon.svg');
  assert.equal(head.status, 200);
  assert.equal(head.text, '');
  assert.equal((await call(handle, 'POST', '/icon.svg', { auth: 'csrf', body: {} })).status, 405);
  assert.equal((await call(handle, 'GET', '/icon.svg', { headers: { Host: 'evil.example:80' } })).status, 403);

  const page = await call(handle, 'GET', '/');
  assert.ok(page.text.includes('<link rel="icon" type="image/svg+xml" href="/icon.svg">'));
  assert.ok(page.text.includes('content="width=device-width, initial-scale=1, viewport-fit=cover"'));
  assert.ok(page.text.includes('<span class="badge host-badge" id="host-chip" hidden></span>'));
  assert.ok(page.text.includes('env(safe-area-inset-top)') && page.text.includes('env(safe-area-inset-bottom)'));
  assert.ok(page.text.includes('min-height: 100dvh') && !page.text.includes('100vh'));

  const health = await call(handle, 'GET', '/api/v1/health');
  assert.equal(health.status, 200);
  assert.equal(health.json.hostname, hostname());
  assert.equal(health.json.platform, handle.engine.platform);
  assert.ok(!health.text.includes(handle.apiToken));
});

test('CLI app attaches to a live daemon on its port, or on any port with --ensure, instead of starting another', { timeout: 30_000 }, async (t) => {
  const handle = await boot(t);
  const stateDir = handle.engine.stateDir;
  const expected = `T3 Tool Gateway UI: http://127.0.0.1:${handle.port}/ (already running; pid ${process.pid})\n`;

  const samePort = await cli(['app', '--port', String(handle.port), '--state-dir', stateDir]);
  assert.equal(samePort.code, 0, samePort.stderr);
  assert.equal(samePort.stdout, expected);
  const ensured = await cli(['app', '--port', '0', '--ensure', '--state-dir', stateDir]);
  assert.equal(ensured.code, 0, ensured.stderr);
  assert.equal(ensured.stdout, expected);
  for (const out of [samePort.stdout, ensured.stdout]) {
    assert.ok(!out.includes(handle.apiToken) && !out.includes(handle.csrfToken), 'no token reaches the terminal');
  }
});

test('CLI policy --toggle flips a live daemon both ways and refuses to combine with --approval-mode', async (t) => {
  const handle = await boot(t);
  const stateDir = handle.engine.stateDir;
  const toggle = async (): Promise<unknown> => {
    const out = await cli(['policy', '--toggle', '--state-dir', stateDir]);
    assert.equal(out.code, 0, out.stderr);
    return JSON.parse(out.stdout);
  };

  assert.deepEqual(await toggle(), { approvalMode: 'auto-allow-guarded', previousMode: 'risk-tiered', updated: true, viaDaemon: true });
  assert.equal((await call(handle, 'GET', '/api/v1/policy')).json.approvalMode, 'auto-allow-guarded');
  assert.deepEqual(await toggle(), { approvalMode: 'risk-tiered', previousMode: 'auto-allow-guarded', updated: true, viaDaemon: true });
  assert.equal(handle.engine.getPolicy().approvalMode, 'risk-tiered');
  // Strict prompting counts as approvals on, so the switch turns approvals off, as in the dashboard.
  await setMode(handle, 'strict-prompt');
  assert.deepEqual(await toggle(), { approvalMode: 'auto-allow-guarded', previousMode: 'strict-prompt', updated: true, viaDaemon: true });

  const both = await cli(['policy', '--toggle', '--approval-mode', 'risk-tiered', '--state-dir', stateDir]);
  assert.equal(both.code, 2);
  assert.equal(both.stdout, '');
  assert.equal(handle.engine.getPolicy().approvalMode, 'auto-allow-guarded', 'a usage error changes nothing');
});

test('CLI call tags its approval card with the T3 Code thread from T3CODE_THREAD_ID', async (t) => {
  const t3 = createT3Home(t);
  const handle = await bootWithT3Home(t, t3);
  await registerFakeServer(handle);
  const saved = process.env['T3CODE_THREAD_ID'];
  t.after(() => {
    if (saved === undefined) delete process.env['T3CODE_THREAD_ID'];
    else process.env['T3CODE_THREAD_ID'] = saved;
  });
  process.env['T3CODE_THREAD_ID'] = T3_THREAD_ID;

  const pendingCall = cli(['call', FAKE_TOOL, '--reason', 'cli attribution', '--state-dir', handle.engine.stateDir]);
  const card = await waitForPending(handle, FAKE_TOOL);
  assert.deepEqual(card.summaryArgs.t3Context, T3_EXPECTED_CONTEXT);
  await denyPending(handle, card.id);
  const out = await pendingCall;
  assert.equal(out.code, 1);
  assert.equal(JSON.parse(out.stdout).denyCode, 'APPROVAL_DENIED');
});
