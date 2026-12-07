/**
 * Zero-dependency MCP JSON-RPC 2.0 clients for downstream servers over stdio and streamable HTTP.
 */
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import {
  DEFAULT_TOOL_TIMEOUT_MS,
  GATEWAY_VERSION,
  MAX_MCP_FRAME_BYTES,
  MCP_PROTOCOL_VERSION,
} from '../contracts/limits.ts';
import type { ExternalMcpTransport } from '../contracts/types.ts';
import { McpFrameDecoder } from './frame-decoder.ts';

export interface McpRemoteTool {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
}

export interface McpCallOutcome {
  readonly content: unknown;
  readonly isError: boolean;
}

export interface McpConnection {
  /** Starts the transport (spawning a process for stdio) and performs the MCP handshake. */
  initialize(timeoutMs?: number): Promise<void>;
  listTools(timeoutMs?: number): Promise<readonly McpRemoteTool[]>;
  callTool(name: string, args: Readonly<Record<string, unknown>>, timeoutMs?: number): Promise<McpCallOutcome>;
  close(): Promise<void>;
  isAlive(): boolean;
  readonly pid: number | undefined;
}

/** The connection was gone. `beforeSend` means the request never reached the server, so a retry is safe. */
export class McpConnectionClosedError extends Error {
  readonly beforeSend: boolean;
  constructor(message: string, beforeSend: boolean) {
    super(message);
    this.name = 'McpConnectionClosedError';
    this.beforeSend = beforeSend;
  }
}

export class McpRemoteError extends Error {
  readonly code: number | undefined;
  constructor(message: string, code: number | undefined) {
    super(message);
    this.name = 'McpRemoteError';
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// Shared JSON-RPC helpers
// ---------------------------------------------------------------------------

const MAX_TOOL_LIST_PAGES = 50;
const CLOSE_GRACE_MS = 1_500;
const STDERR_TAIL_BYTES = 4 * 1024;

type JsonRpcMessage = Record<string, unknown>;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function initializeParams(): Record<string, unknown> {
  return {
    protocolVersion: MCP_PROTOCOL_VERSION,
    capabilities: {},
    clientInfo: { name: 't3-tool-gateway', version: GATEWAY_VERSION },
  };
}

function resultOrThrow(message: JsonRpcMessage): unknown {
  const error = message['error'];
  if (isRecord(error)) {
    const text = typeof error['message'] === 'string' ? error['message'] : 'Remote MCP error';
    throw new McpRemoteError(text.slice(0, 500), typeof error['code'] === 'number' ? error['code'] : undefined);
  }
  return message['result'];
}

function parseTools(result: unknown): { tools: McpRemoteTool[]; nextCursor: string | undefined } {
  if (!isRecord(result) || !Array.isArray(result['tools'])) throw new Error('Malformed tools/list result');
  const tools: McpRemoteTool[] = [];
  for (const raw of result['tools']) {
    if (!isRecord(raw) || typeof raw['name'] !== 'string' || raw['name'] === '') continue;
    tools.push({
      name: raw['name'],
      description: typeof raw['description'] === 'string' ? raw['description'] : '',
      inputSchema: isRecord(raw['inputSchema']) ? raw['inputSchema'] : { type: 'object' },
    });
  }
  const cursor = result['nextCursor'];
  return { tools, nextCursor: typeof cursor === 'string' && cursor !== '' ? cursor : undefined };
}

function parseCallResult(result: unknown): McpCallOutcome {
  if (!isRecord(result)) return { content: result, isError: false };
  return { content: result['content'] ?? result, isError: result['isError'] === true };
}

async function listAllTools(
  request: (method: string, params: Record<string, unknown>, timeoutMs: number) => Promise<unknown>,
  timeoutMs: number,
): Promise<McpRemoteTool[]> {
  const all: McpRemoteTool[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < MAX_TOOL_LIST_PAGES; page += 1) {
    const { tools, nextCursor } = parseTools(await request('tools/list', cursor === undefined ? {} : { cursor }, timeoutMs));
    all.push(...tools);
    if (nextCursor === undefined) break;
    cursor = nextCursor;
  }
  return all;
}

// ---------------------------------------------------------------------------
// Scrubbed environment
// ---------------------------------------------------------------------------

/** Non-secret OS baseline a child process needs to start. Everything else must be allowlisted by name. */
const BASELINE_ENV_NAMES: readonly string[] = [
  'PATH', 'PATHEXT', 'HOME', 'USERPROFILE', 'SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC',
  'TEMP', 'TMP', 'TMPDIR', 'LANG', 'TERM', 'APPDATA', 'LOCALAPPDATA', 'NODE_ENV',
];
const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

export function buildScrubbedEnv(
  envAllowlist: readonly string[] = [],
  source: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): Record<string, string> {
  const caseInsensitive = platform === 'win32';
  const norm = (name: string): string => (caseInsensitive ? name.toUpperCase() : name);
  const baseline = new Set(BASELINE_ENV_NAMES.map((n) => n.toUpperCase()));
  const allowed = new Set(envAllowlist.filter((n) => ENV_NAME_RE.test(n)).map(norm));
  const env: Record<string, string> = {};
  for (const [name, value] of Object.entries(source)) {
    if (value === undefined) continue;
    if (baseline.has(name.toUpperCase()) || allowed.has(norm(name))) env[name] = value;
  }
  return env;
}

// ---------------------------------------------------------------------------
// Stdio
// ---------------------------------------------------------------------------

export interface StdioMcpOptions {
  readonly command: string;
  readonly args: readonly string[];
  readonly cwd?: string;
  readonly envAllowlist?: readonly string[];
  readonly baseEnv?: NodeJS.ProcessEnv;
  readonly maxFrameBytes?: number;
}

interface Pending {
  readonly resolve: (message: JsonRpcMessage) => void;
  readonly reject: (error: Error) => void;
  readonly timer: NodeJS.Timeout;
}

export class StdioMcpConnection implements McpConnection {
  readonly #options: StdioMcpOptions;
  readonly #pending = new Map<number, Pending>();
  #child: ChildProcess | null = null;
  #exited: Promise<void> = Promise.resolve();
  #alive = false;
  #hasExited = false;
  #nextId = 1;
  #stderrTail = '';

  constructor(options: StdioMcpOptions) {
    this.#options = options;
  }

  get pid(): number | undefined {
    return this.#child?.pid;
  }

  /** Last few KB of the server's stderr, for diagnostics only. Never put this in tool output. */
  get stderrTail(): string {
    return this.#stderrTail;
  }

  isAlive(): boolean {
    return this.#alive;
  }

  async initialize(timeoutMs: number = DEFAULT_TOOL_TIMEOUT_MS): Promise<void> {
    if (this.#child === null) this.#start();
    resultOrThrow(await this.#request('initialize', initializeParams(), timeoutMs));
    this.#write({ jsonrpc: '2.0', method: 'notifications/initialized' });
  }

  async listTools(timeoutMs: number = DEFAULT_TOOL_TIMEOUT_MS): Promise<readonly McpRemoteTool[]> {
    return listAllTools(async (method, params, t) => resultOrThrow(await this.#request(method, params, t)), timeoutMs);
  }

  async callTool(name: string, args: Readonly<Record<string, unknown>>, timeoutMs: number = DEFAULT_TOOL_TIMEOUT_MS): Promise<McpCallOutcome> {
    return parseCallResult(resultOrThrow(await this.#request('tools/call', { name, arguments: args }, timeoutMs)));
  }

  async close(): Promise<void> {
    const child = this.#child;
    if (child === null) return;
    if (!this.#hasExited) {
      child.stdin?.end();
      if (!(await waitFor(this.#exited, CLOSE_GRACE_MS))) {
        if (process.platform === 'win32') {
          await killTree(child);
        } else {
          child.kill('SIGTERM');
          if (!(await waitFor(this.#exited, CLOSE_GRACE_MS))) child.kill('SIGKILL');
        }
      }
    }
    await this.#exited;
  }

  #start(): void {
    const opts = this.#options;
    const child = spawn(opts.command, [...opts.args], {
      ...(opts.cwd === undefined ? {} : { cwd: opts.cwd }),
      env: buildScrubbedEnv(opts.envAllowlist ?? [], opts.baseEnv ?? process.env),
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });
    this.#child = child;
    this.#alive = true;
    this.#exited = new Promise<void>((resolve) => {
      child.once('exit', (code, signal) => {
        this.#hasExited = true;
        this.#markDead(`MCP server exited (code ${code ?? 'null'}, signal ${signal ?? 'none'})`);
        resolve();
      });
      child.once('error', (error: NodeJS.ErrnoException) => {
        this.#markDead(`MCP server process error: ${error.code ?? error.message}`);
        // A spawn failure never emits 'exit'.
        if (child.pid === undefined) {
          this.#hasExited = true;
          resolve();
        }
      });
    });

    const decoder = new McpFrameDecoder(opts.maxFrameBytes ?? MAX_MCP_FRAME_BYTES);
    child.stdout?.on('data', (chunk: Buffer) => {
      let messages: unknown[];
      try {
        messages = decoder.push(chunk);
      } catch (error) {
        this.#markDead(error instanceof Error ? error.message : 'Invalid MCP frame');
        void killTree(child);
        return;
      }
      for (const message of messages) if (isRecord(message)) this.#onMessage(message);
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      this.#stderrTail = (this.#stderrTail + chunk.toString('utf8')).slice(-STDERR_TAIL_BYTES);
    });
    child.stdin?.on('error', () => this.#markDead('MCP server stdin closed'));
  }

  #onMessage(message: JsonRpcMessage): void {
    const id = message['id'];
    const method = message['method'];
    if (typeof method === 'string') {
      // Server-initiated request: answer ping, refuse anything else. Notifications are ignored.
      if (id === undefined || id === null) return;
      this.#write(
        method === 'ping'
          ? { jsonrpc: '2.0', id, result: {} }
          : { jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not supported by client' } },
      );
      return;
    }
    if (typeof id !== 'number') return;
    const pending = this.#pending.get(id);
    if (!pending) return;
    this.#pending.delete(id);
    clearTimeout(pending.timer);
    pending.resolve(message);
  }

  #request(method: string, params: Record<string, unknown>, timeoutMs: number): Promise<JsonRpcMessage> {
    if (!this.#alive) return Promise.reject(new McpConnectionClosedError('MCP server is not running', true));
    const id = this.#nextId++;
    return new Promise<JsonRpcMessage>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.#pending.delete(id);
        reject(new Error(`MCP request ${method} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      this.#pending.set(id, { resolve, reject, timer });
      if (!this.#write({ jsonrpc: '2.0', id, method, params })) {
        this.#pending.delete(id);
        clearTimeout(timer);
        reject(new McpConnectionClosedError('MCP server stdin is closed', true));
      }
    });
  }

  #write(message: JsonRpcMessage): boolean {
    const stdin = this.#child?.stdin;
    if (!stdin || stdin.destroyed || !stdin.writable) return false;
    stdin.write(`${JSON.stringify(message)}\n`);
    return true;
  }

  #markDead(reason: string): void {
    this.#alive = false;
    for (const [id, pending] of this.#pending) {
      clearTimeout(pending.timer);
      pending.reject(new McpConnectionClosedError(reason, false));
      this.#pending.delete(id);
    }
  }
}

/**
 * Force-kills a child and its descendants. On Windows `child.kill()` ends only the direct child,
 * which leaves the real server running when it was launched through `cmd.exe /c`.
 */
function killTree(child: ChildProcess): Promise<void> {
  if (process.platform !== 'win32' || child.pid === undefined) {
    child.kill('SIGKILL');
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const killer = spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
    killer.once('error', () => {
      child.kill();
      resolve();
    });
    killer.once('exit', () => resolve());
  });
}

function waitFor(promise: Promise<void>, ms: number): Promise<boolean> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(false), ms);
    void promise.then(() => {
      clearTimeout(timer);
      resolve(true);
    });
  });
}

// ---------------------------------------------------------------------------
// Streamable HTTP
// ---------------------------------------------------------------------------

export interface HttpMcpOptions {
  readonly url: string;
  readonly authEnvVar?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly fetchImpl?: typeof fetch;
  readonly maxBodyBytes?: number;
}

export class HttpMcpConnection implements McpConnection {
  readonly #options: HttpMcpOptions;
  #sessionId: string | undefined;
  #closed = false;
  #nextId = 1;

  constructor(options: HttpMcpOptions) {
    this.#options = options;
  }

  get pid(): number | undefined {
    return undefined;
  }

  isAlive(): boolean {
    return !this.#closed;
  }

  async initialize(timeoutMs: number = DEFAULT_TOOL_TIMEOUT_MS): Promise<void> {
    resultOrThrow(await this.#request('initialize', initializeParams(), timeoutMs));
    await this.#post({ jsonrpc: '2.0', method: 'notifications/initialized' }, timeoutMs);
  }

  async listTools(timeoutMs: number = DEFAULT_TOOL_TIMEOUT_MS): Promise<readonly McpRemoteTool[]> {
    return listAllTools(async (method, params, t) => resultOrThrow(await this.#request(method, params, t)), timeoutMs);
  }

  async callTool(name: string, args: Readonly<Record<string, unknown>>, timeoutMs: number = DEFAULT_TOOL_TIMEOUT_MS): Promise<McpCallOutcome> {
    return parseCallResult(resultOrThrow(await this.#request('tools/call', { name, arguments: args }, timeoutMs)));
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    if (this.#sessionId === undefined) return;
    try {
      await this.#fetch('DELETE', undefined, 5_000);
    } catch {
      // Best effort: the server reaps abandoned sessions on its own.
    }
  }

  async #request(method: string, params: Record<string, unknown>, timeoutMs: number): Promise<JsonRpcMessage> {
    if (this.#closed) throw new McpConnectionClosedError('MCP HTTP connection is closed', true);
    const id = this.#nextId++;
    const message = await this.#post({ jsonrpc: '2.0', id, method, params }, timeoutMs, id);
    if (!message) throw new Error(`MCP ${method} returned no response`);
    return message;
  }

  async #post(body: JsonRpcMessage, timeoutMs: number, expectId?: number): Promise<JsonRpcMessage | undefined> {
    const response = await this.#fetch('POST', JSON.stringify(body), timeoutMs);
    const session = response.headers.get('mcp-session-id');
    if (session) this.#sessionId = session;
    if (response.status === 202 || expectId === undefined) {
      await response.body?.cancel();
      return undefined;
    }
    const text = await readBounded(response, this.#options.maxBodyBytes ?? MAX_MCP_FRAME_BYTES);
    const type = response.headers.get('content-type') ?? '';
    const candidates: unknown[] = type.includes('text/event-stream') ? parseSse(text) : [JSON.parse(text)];
    for (const candidate of candidates.flat()) {
      if (isRecord(candidate) && candidate['id'] === expectId) return candidate;
    }
    return undefined;
  }

  async #fetch(method: 'POST' | 'DELETE', body: string | undefined, timeoutMs: number): Promise<Response> {
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      'mcp-protocol-version': MCP_PROTOCOL_VERSION,
    };
    if (this.#sessionId !== undefined) headers['mcp-session-id'] = this.#sessionId;
    const authVar = this.#options.authEnvVar;
    if (authVar !== undefined) {
      const token = (this.#options.env ?? process.env)[authVar];
      if (token) headers['authorization'] = `Bearer ${token}`;
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await (this.#options.fetchImpl ?? fetch)(this.#options.url, {
        method,
        headers,
        signal: controller.signal,
        ...(body === undefined ? {} : { body }),
      });
      if (response.status === 404 && this.#sessionId !== undefined) {
        // The server dropped our session and did not process the request; reconnecting is safe.
        await response.body?.cancel();
        this.#closed = true;
        throw new McpConnectionClosedError('MCP HTTP session expired', true);
      }
      if (!response.ok && response.status !== 202) {
        await response.body?.cancel();
        throw new Error(`MCP HTTP request failed with status ${response.status}`);
      }
      return response;
    } catch (error) {
      if (controller.signal.aborted) throw new Error(`MCP HTTP request timed out after ${timeoutMs}ms`);
      if (error instanceof Error && error.message.startsWith('MCP HTTP')) throw error;
      // Never echo fetch internals: they can include request headers.
      throw new Error('MCP HTTP request failed to connect');
    } finally {
      clearTimeout(timer);
    }
  }
}

async function readBounded(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) return '';
  const chunks: Uint8Array[] = [];
  let total = 0;
  for await (const chunk of response.body) {
    total += chunk.byteLength;
    if (total > maxBytes) {
      await response.body.cancel().catch(() => undefined);
      throw new Error(`MCP HTTP response exceeds ${maxBytes} bytes`);
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** Extracts JSON payloads from `data:` lines, joining multi-line events. */
export function parseSse(text: string): unknown[] {
  const out: unknown[] = [];
  for (const event of text.split(/\r?\n\r?\n/)) {
    const data = event
      .split(/\r?\n/)
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice(5).replace(/^ /, ''))
      .join('\n');
    if (data === '') continue;
    try {
      out.push(JSON.parse(data));
    } catch {
      // Ignore keep-alive or non-JSON events.
    }
  }
  return out;
}

export function createMcpConnection(transport: ExternalMcpTransport, env: NodeJS.ProcessEnv = process.env): McpConnection {
  if (transport.kind === 'stdio') {
    return new StdioMcpConnection({
      command: transport.command,
      args: transport.args,
      baseEnv: env,
      ...(transport.cwd === undefined ? {} : { cwd: transport.cwd }),
      ...(transport.envAllowlist === undefined ? {} : { envAllowlist: transport.envAllowlist }),
    });
  }
  return new HttpMcpConnection({
    url: transport.url,
    env,
    ...(transport.authEnvVar === undefined ? {} : { authEnvVar: transport.authEnvVar }),
  });
}
