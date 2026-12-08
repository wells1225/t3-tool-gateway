/**
 * The gateway's stdio MCP server: always exactly the 5 static tools. A `tools/call` goes to a
 * live loopback daemon when one answers (it can show approval cards), and otherwise runs on an
 * embedded, headless GatewayEngine that fails closed whenever a call needs approval.
 */
import { randomBytes } from 'node:crypto';
import { statSync } from 'node:fs';
import { join } from 'node:path';
import {
  GATEWAY_MCP_TOOLS,
  GATEWAY_VERSION,
  MAX_SEARCH_LIMIT,
  MCP_PROTOCOL_VERSION,
  isRiskTier,
} from '../contracts/index.ts';
import type { ToolCategory } from '../contracts/index.ts';
import { GatewayEngine } from '../gateway/index.ts';
import { resolveStateDir } from '../security/index.ts';
import { dispatchViaDaemon } from './daemon-bridge.ts';
import {
  JSON_RPC_INVALID_PARAMS,
  JSON_RPC_INVALID_REQUEST,
  JSON_RPC_METHOD_NOT_FOUND,
  JSON_RPC_PARSE_ERROR,
  McpFrameDecoder,
  classifyMessage,
  detectFrameFormat,
  makeJsonRpcError,
  makeJsonRpcResult,
  makeTextToolResult,
  serializeFrame,
} from './protocol.ts';
import type { FrameFormat, JsonRpcId, JsonRpcResponse } from './protocol.ts';

export const TOOL_CATEGORIES: readonly ToolCategory[] = [
  'screen', 'desktop', 'window', 'ocr', 'clipboard', 'media', 'notify', 'terminal', 'browser', 'external-mcp',
];

export function isToolCategory(value: unknown): value is ToolCategory {
  return typeof value === 'string' && (TOOL_CATEGORIES as readonly string[]).includes(value);
}

const GATEWAY_TOOL_NAMES: ReadonlySet<string> = new Set(GATEWAY_MCP_TOOLS.map((tool) => tool.name));

export interface GatewayDispatchContext {
  readonly clientSessionId?: string;
  readonly projectPath?: string;
  /** The T3 Code thread that made the call, for the approval card. */
  readonly threadId?: string;
  readonly signal?: AbortSignal;
}

const MAX_THREAD_ID_CHARS = 256;

/** A trimmed, non-empty T3 Code thread id of at most 256 chars, else undefined. */
export function parseT3ThreadId(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  return trimmed.length > 0 && trimmed.length <= MAX_THREAD_ID_CHARS ? trimmed : undefined;
}

/** The thread id T3 Code gives the processes it starts: `T3CODE_THREAD_ID`, then `T3_THREAD_ID`. */
export function threadIdFromEnv(env: NodeJS.ProcessEnv = process.env): string | undefined {
  return parseT3ThreadId(env['T3CODE_THREAD_ID']) ?? parseT3ThreadId(env['T3_THREAD_ID']);
}

export interface GatewayDispatchResult {
  readonly ok: boolean;
  readonly result: unknown;
  readonly isError: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function fail(error: string): GatewayDispatchResult {
  return { ok: false, isError: true, result: { error } };
}

function done(ok: boolean, result: unknown): GatewayDispatchResult {
  return { ok, isError: !ok, result };
}

function optionalNumber(value: unknown): value is number | undefined {
  return value === undefined || (typeof value === 'number' && Number.isFinite(value));
}

/**
 * Runs one of the 5 gateway tools against an engine. Shared by the stdio server and the
 * daemon's `/api/v1/mcp-dispatch` route, so both apply the same validation. Never throws.
 */
export async function dispatchGatewayMcpTool(
  engine: GatewayEngine,
  name: string,
  rawArgs: Readonly<Record<string, unknown>>,
  context: GatewayDispatchContext = {},
): Promise<GatewayDispatchResult> {
  const args: Readonly<Record<string, unknown>> = isRecord(rawArgs) ? rawArgs : {};
  try {
    switch (name) {
      case 'tool_search': {
        const { query, category, riskMax, limit } = args;
        if (typeof query !== 'string' || query.trim() === '') return fail('tool_search needs a non-empty "query" string.');
        if (category !== undefined && !isToolCategory(category)) return fail(`Unknown category. Use one of: ${TOOL_CATEGORIES.join(', ')}.`);
        if (riskMax !== undefined && !isRiskTier(riskMax)) return fail('Unknown riskMax tier.');
        if (limit !== undefined && (typeof limit !== 'number' || !Number.isInteger(limit) || limit < 1 || limit > MAX_SEARCH_LIMIT)) {
          return fail(`"limit" must be an integer from 1 to ${MAX_SEARCH_LIMIT}.`);
        }
        const hits = engine.search({
          query,
          ...(category !== undefined ? { category } : {}),
          ...(riskMax !== undefined ? { riskMax } : {}),
          ...(limit !== undefined ? { limit } : {}),
        });
        return done(
          true,
          hits.length > 0
            ? { hits, totalReturned: hits.length }
            : { hits, totalReturned: 0, hint: 'No tools matched. Try broader keywords, or tool_status to see what is installed.' },
        );
      }
      case 'tool_describe': {
        const { toolId } = args;
        if (typeof toolId !== 'string' || toolId.trim() === '') return fail('tool_describe needs a "toolId" string.');
        const described = engine.describe(toolId);
        return described === null ? fail(`Unknown tool "${toolId}". Run tool_search to find valid tool IDs.`) : done(true, described);
      }
      case 'tool_call': {
        const { toolId, reason, timeoutMs } = args;
        const callArgs = args['args'];
        if (typeof toolId !== 'string' || toolId.trim() === '') return fail('tool_call needs a "toolId" string.');
        if (callArgs !== undefined && !isRecord(callArgs)) return fail('"args" must be an object.');
        if (reason !== undefined && typeof reason !== 'string') return fail('"reason" must be a string.');
        if (!optionalNumber(timeoutMs)) return fail('"timeoutMs" must be a number.');
        const response = await engine.call({
          toolId,
          ...(callArgs !== undefined ? { args: callArgs } : {}),
          ...(reason !== undefined ? { reason } : {}),
          ...(timeoutMs !== undefined ? { timeoutMs } : {}),
          ...(context.projectPath !== undefined ? { projectPath: context.projectPath } : {}),
          ...(context.threadId !== undefined ? { threadId: context.threadId } : {}),
          ...(context.clientSessionId !== undefined ? { clientSessionId: context.clientSessionId } : {}),
          ...(context.signal !== undefined ? { signal: context.signal } : {}),
        });
        return done(response.ok, response);
      }
      case 'tool_request': {
        const { packId, reason, durationMinutes } = args;
        if (typeof packId !== 'string' || packId.trim() === '') return fail('tool_request needs a "packId" string.');
        if (typeof reason !== 'string' || reason.trim() === '') return fail('tool_request needs a non-empty "reason" string.');
        if (!optionalNumber(durationMinutes)) return fail('"durationMinutes" must be a number.');
        const response = await engine.requestPack({
          packId,
          reason,
          ...(durationMinutes !== undefined ? { durationMinutes } : {}),
          ...(context.projectPath !== undefined ? { projectPath: context.projectPath } : {}),
          ...(context.threadId !== undefined ? { threadId: context.threadId } : {}),
          ...(context.clientSessionId !== undefined ? { clientSessionId: context.clientSessionId } : {}),
          ...(context.signal !== undefined ? { signal: context.signal } : {}),
        });
        return done(response.ok, response);
      }
      case 'tool_status': {
        const { includeCapabilities } = args;
        if (includeCapabilities !== undefined && typeof includeCapabilities !== 'boolean') return fail('"includeCapabilities" must be a boolean.');
        return done(true, await engine.status(includeCapabilities ?? true));
      }
      default:
        return fail(`Unknown gateway tool "${name}". Use one of: ${[...GATEWAY_TOOL_NAMES].join(', ')}.`);
    }
  } catch (error) {
    return fail(`${name} failed: ${error instanceof Error ? error.message : String(error)}`);
  }
}

export interface McpStdioServerOptions {
  readonly stateDir?: string;
  readonly input?: NodeJS.ReadableStream;
  readonly output?: NodeJS.WritableStream;
  /** Default true. False never contacts a daemon and always uses the embedded engine. */
  readonly preferDaemon?: boolean;
  readonly projectPath?: string;
  /** Defaults to `T3CODE_THREAD_ID`, then `T3_THREAD_ID`, from this process's environment. */
  readonly threadId?: string;
}

interface EmbeddedEngine {
  readonly engine: GatewayEngine;
  readonly configStamp: string;
}

const CONFIG_FILES = ['policy.json', 'registry.json'] as const;

export class McpStdioServer {
  readonly stateDir: string;
  /** Settles once the server has stopped and released its engine. */
  readonly closed: Promise<void>;

  readonly #input: NodeJS.ReadableStream;
  readonly #output: NodeJS.WritableStream;
  readonly #preferDaemon: boolean;
  readonly #projectPath: string | undefined;
  readonly #threadId: string | undefined;
  readonly #decoder = new McpFrameDecoder();
  readonly #inflight = new Set<Promise<void>>();
  readonly #abort = new AbortController();
  readonly #resolveClosed: () => void;
  #format: FrameFormat | null = null;
  #formatProbe: Buffer = Buffer.alloc(0);
  #clientSessionId = `mcp-${randomBytes(4).toString('hex')}`;
  #embedded: EmbeddedEngine | null = null;
  #closing: Promise<void> | null = null;

  constructor(options: McpStdioServerOptions = {}) {
    this.stateDir = resolveStateDir(options.stateDir);
    this.#input = options.input ?? process.stdin;
    this.#output = options.output ?? process.stdout;
    this.#preferDaemon = options.preferDaemon !== false;
    this.#projectPath = options.projectPath;
    this.#threadId = options.threadId !== undefined ? parseT3ThreadId(options.threadId) : threadIdFromEnv();
    let resolveClosed: () => void = () => undefined;
    this.closed = new Promise<void>((resolve) => {
      resolveClosed = resolve;
    });
    this.#resolveClosed = resolveClosed;
  }

  start(): void {
    this.#input.on('data', this.#onData);
    this.#input.once('end', this.#onInputGone);
    this.#input.once('close', this.#onInputGone);
    this.#input.once('error', this.#onInputGone);
    this.#output.once('error', this.#onInputGone);
  }

  /** Stops reading, cancels daemon calls, lets in-flight calls answer, then disposes the engine. */
  close(): Promise<void> {
    this.#closing ??= this.#shutdown();
    return this.#closing;
  }

  readonly #onInputGone = (): void => {
    void this.close();
  };

  readonly #onData = (chunk: Buffer | string): void => {
    if (this.#closing !== null) return;
    const bytes = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
    if (this.#format === null) {
      this.#formatProbe = Buffer.concat([this.#formatProbe, bytes]);
      this.#format = detectFrameFormat(this.#formatProbe);
      if (this.#format !== null) this.#formatProbe = Buffer.alloc(0);
    }
    let messages: unknown[];
    try {
      messages = this.#decoder.push(bytes);
    } catch (error) {
      // An oversized frame leaves the decoder unable to resync, so the session ends.
      this.#send(makeJsonRpcError(null, JSON_RPC_PARSE_ERROR, error instanceof Error ? error.message : 'Unreadable frame'));
      void this.close();
      return;
    }
    for (const message of messages) {
      const task = this.#handle(message).catch(() => undefined);
      this.#inflight.add(task);
      void task.finally(() => this.#inflight.delete(task));
    }
  };

  async #shutdown(): Promise<void> {
    this.#input.removeListener('data', this.#onData);
    this.#input.removeListener('end', this.#onInputGone);
    this.#input.removeListener('close', this.#onInputGone);
    this.#input.removeListener('error', this.#onInputGone);
    this.#input.pause();
    this.#abort.abort();
    await Promise.allSettled([...this.#inflight]);
    const embedded = this.#embedded;
    this.#embedded = null;
    if (embedded !== null) await embedded.engine.dispose();
    this.#output.removeListener('error', this.#onInputGone);
    this.#resolveClosed();
  }

  async #handle(message: unknown): Promise<void> {
    const incoming = classifyMessage(message);
    if (incoming.kind === 'invalid') {
      this.#send(makeJsonRpcError(incoming.id, JSON_RPC_INVALID_REQUEST, 'Invalid JSON-RPC 2.0 message.'));
      return;
    }
    // Replies to server requests and notifications (initialized, cancelled) need no answer.
    if (incoming.kind !== 'request') return;
    this.#send(await this.#respond(incoming.id, incoming.method, incoming.params));
  }

  async #respond(id: JsonRpcId, method: string, params: unknown): Promise<JsonRpcResponse> {
    switch (method) {
      case 'initialize': {
        const clientName = isRecord(params) && isRecord(params['clientInfo']) ? params['clientInfo']['name'] : undefined;
        if (typeof clientName === 'string') {
          const safeName = clientName.replace(/[^A-Za-z0-9._-]+/g, '-').slice(0, 40);
          if (safeName !== '') this.#clientSessionId = `mcp-${safeName}-${randomBytes(4).toString('hex')}`;
        }
        return makeJsonRpcResult(id, {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: { name: 't3-tool-gateway', version: GATEWAY_VERSION },
        });
      }
      case 'ping':
        return makeJsonRpcResult(id, {});
      case 'tools/list':
        return makeJsonRpcResult(id, { tools: GATEWAY_MCP_TOOLS });
      case 'tools/call': {
        if (!isRecord(params) || typeof params['name'] !== 'string') {
          return makeJsonRpcError(id, JSON_RPC_INVALID_PARAMS, 'tools/call needs params.name.');
        }
        const rawArgs = params['arguments'];
        if (rawArgs !== undefined && !isRecord(rawArgs)) {
          return makeJsonRpcError(id, JSON_RPC_INVALID_PARAMS, 'tools/call params.arguments must be an object.');
        }
        const outcome = await this.#callTool(params['name'], rawArgs ?? {});
        return makeJsonRpcResult(id, makeTextToolResult(outcome.result, outcome.isError));
      }
      default:
        return makeJsonRpcError(id, JSON_RPC_METHOD_NOT_FOUND, `Method not found: ${method}`);
    }
  }

  async #callTool(name: string, args: Readonly<Record<string, unknown>>): Promise<GatewayDispatchResult> {
    if (!GATEWAY_TOOL_NAMES.has(name)) return fail(`Unknown gateway tool "${name}". Use one of: ${[...GATEWAY_TOOL_NAMES].join(', ')}.`);
    const context: GatewayDispatchContext = {
      clientSessionId: this.#clientSessionId,
      ...(this.#projectPath !== undefined ? { projectPath: this.#projectPath } : {}),
      ...(this.#threadId !== undefined ? { threadId: this.#threadId } : {}),
    };
    if (this.#preferDaemon) {
      const viaDaemon = await dispatchViaDaemon(this.stateDir, { tool: name, args, ...context }, undefined, { signal: this.#abort.signal });
      if (viaDaemon.reachable) return viaDaemon;
    }
    if (this.#closing !== null) return fail('The gateway MCP server is shutting down.');
    return dispatchGatewayMcpTool(this.#currentEngine(), name, args, context);
  }

  #configStamp(): string {
    return CONFIG_FILES.map((name) => {
      try {
        const stats = statSync(join(this.stateDir, name));
        return `${stats.ino}:${stats.size}:${stats.mtimeMs}`;
      } catch {
        return 'absent';
      }
    }).join('|');
  }

  /**
   * GatewayEngine loads policy.json and registry.json once, so a CLI or UI change would go unseen
   * by a long-lived session. Rebuild on change, keeping the supervisor and adapters so warm
   * external servers and running recordings survive the reload.
   */
  #currentEngine(): GatewayEngine {
    const configStamp = this.#configStamp();
    const previous = this.#embedded;
    if (previous !== null && previous.configStamp === configStamp) return previous.engine;
    const engine = new GatewayEngine({
      stateDir: this.stateDir,
      ...(previous !== null ? { supervisor: previous.engine.supervisor, adapters: previous.engine.adapters } : {}),
    });
    previous?.engine.approvalGate.dispose();
    this.#embedded = { engine, configStamp };
    return engine;
  }

  #send(response: JsonRpcResponse): void {
    const output = this.#output as NodeJS.WritableStream & { readonly destroyed?: boolean; readonly writableEnded?: boolean };
    if (output.destroyed === true || output.writableEnded === true) return;
    try {
      output.write(serializeFrame(response, this.#format ?? 'ndjson'));
    } catch {
      // The client is gone; close() follows from the stream's own events.
    }
  }
}

const SIGNAL_EXIT_GRACE_MS = 3_000;

/** Runs the server on process stdio (or the given streams) until the input ends or a signal arrives. */
export async function runStdioMcpServer(options: McpStdioServerOptions = {}): Promise<void> {
  const server = new McpStdioServer({ ...options, projectPath: options.projectPath ?? process.cwd() });
  const onProcessStdio = options.input === undefined || options.input === process.stdin;
  const onSignal = (): void => {
    void server.close().then(() => {
      // Anything still holding the loop open past the grace period must not keep the process alive.
      setTimeout(() => process.exit(0), SIGNAL_EXIT_GRACE_MS).unref();
    });
  };
  if (onProcessStdio) {
    process.once('SIGINT', onSignal);
    process.once('SIGTERM', onSignal);
  }
  server.start();
  try {
    await server.closed;
  } finally {
    process.removeListener('SIGINT', onSignal);
    process.removeListener('SIGTERM', onSignal);
    if (onProcessStdio) process.stdin.destroy();
  }
}
