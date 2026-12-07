/**
 * Lazy downstream MCP supervisor: connects on first use, reuses warm connections, reaps idle ones.
 */
import { DEFAULT_TOOL_TIMEOUT_MS, MAX_TOOL_TIMEOUT_MS } from '../contracts/limits.ts';
import type { CachedRemoteTool, ExternalMcpServerConfig, ExternalMcpTransport, PackId, PackRuntimeState } from '../contracts/types.ts';
import { inferRemoteToolRisk } from '../catalog/registry.ts';
import { McpConnectionClosedError, createMcpConnection } from './mcp-client.ts';
import type { McpConnection } from './mcp-client.ts';

export interface RemoteCallResult {
  readonly ok: boolean;
  readonly content?: unknown;
  readonly isError?: boolean;
  readonly error?: string;
}

export type SupervisorEvent =
  | { readonly kind: 'started'; readonly id: PackId; readonly pid: number | undefined }
  | { readonly kind: 'stopped'; readonly id: PackId; readonly reason: 'idle' | 'explicit' | 'config-changed' | 'died' };

export interface LazyMcpSupervisorOptions {
  readonly connect?: (transport: ExternalMcpTransport) => McpConnection;
  readonly onEvent?: (event: SupervisorEvent) => void;
}

interface ManagedServer {
  readonly fingerprint: string;
  readonly idleTtlMs: number;
  /** Settles once the handshake is done; shared so concurrent cold calls spawn once. */
  readonly ready: Promise<McpConnection>;
  /** The transport from the moment it exists, so a stop can close it mid-handshake. */
  readonly raw: McpConnection;
  /** Set once the handshake succeeds. */
  connection: McpConnection | null;
  lastUsedAt: number;
  inFlight: number;
  idleTimer: NodeJS.Timeout | null;
}

const MAX_SYNCED_TOOLS = 500;
const MAX_SYNCED_DESCRIPTION_CHARS = 2_000;

function clampTimeout(timeoutMs: number | undefined): number {
  if (timeoutMs === undefined || !Number.isFinite(timeoutMs)) return DEFAULT_TOOL_TIMEOUT_MS;
  return Math.min(MAX_TOOL_TIMEOUT_MS, Math.max(1, Math.floor(timeoutMs)));
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'Unknown MCP error';
}

export class LazyMcpSupervisor {
  readonly #servers = new Map<PackId, ManagedServer>();
  readonly #connect: (transport: ExternalMcpTransport) => McpConnection;
  readonly #onEvent: (event: SupervisorEvent) => void;

  constructor(options: LazyMcpSupervisorOptions = {}) {
    this.#connect = options.connect ?? ((transport) => createMcpConnection(transport));
    this.#onEvent = options.onEvent ?? (() => undefined);
  }

  /** Discovers tools on a throwaway connection, so syncing never leaves a server running or closes a warm one. */
  async syncServerTools(config: ExternalMcpServerConfig, timeoutMs?: number): Promise<readonly CachedRemoteTool[]> {
    const timeout = clampTimeout(timeoutMs);
    const connection = this.#connect(config.transport);
    try {
      await connection.initialize(timeout);
      const tools = await connection.listTools(timeout);
      return tools.slice(0, MAX_SYNCED_TOOLS).map((tool) => {
        const description = tool.description.slice(0, MAX_SYNCED_DESCRIPTION_CHARS);
        return {
          remoteName: tool.name,
          description,
          inputSchema: tool.inputSchema,
          inferredRisk: inferRemoteToolRisk(tool.name, description, config.defaultRisk, config.riskOverrides),
        };
      });
    } finally {
      await connection.close();
    }
  }

  async callRemoteTool(
    config: ExternalMcpServerConfig,
    remoteToolName: string,
    args: Readonly<Record<string, unknown>>,
    timeoutMs?: number,
  ): Promise<RemoteCallResult> {
    if (!config.enabled) return { ok: false, error: `MCP server ${config.id} is disabled` };
    const timeout = clampTimeout(timeoutMs);
    for (let attempt = 0; ; attempt += 1) {
      let server: ManagedServer;
      let connection: McpConnection;
      try {
        server = await this.#ensureServer(config, timeout);
        connection = await server.ready;
      } catch (error) {
        return { ok: false, error: `Failed to start MCP server ${config.id}: ${errorMessage(error)}` };
      }
      server.inFlight += 1;
      this.#clearIdle(server);
      try {
        const outcome = await connection.callTool(remoteToolName, args, timeout);
        return outcome.isError
          ? { ok: false, content: outcome.content, isError: true }
          : { ok: true, content: outcome.content, isError: false };
      } catch (error) {
        // Retry only when the request never left this process: a click or delete must not run twice.
        const retry = error instanceof McpConnectionClosedError && error.beforeSend && attempt === 0;
        if (retry || !connection.isAlive()) await this.#drop(config.id, server, 'died');
        if (!retry) return { ok: false, error: errorMessage(error) };
      } finally {
        server.inFlight -= 1;
        server.lastUsedAt = Date.now();
        if (this.#servers.get(config.id) === server) this.#scheduleIdle(config.id, server);
      }
    }
  }

  getServerState(config: ExternalMcpServerConfig): PackRuntimeState {
    if (!config.enabled) return 'disabled';
    const server = this.#servers.get(config.id);
    if (!server) return 'lazy-sleeping';
    return server.connection === null || server.connection.isAlive() ? 'lazy-running' : 'lazy-sleeping';
  }

  /** PID of the warm stdio process, if any. */
  getServerPid(id: PackId): number | undefined {
    return this.#servers.get(id)?.connection?.pid;
  }

  async stopServer(id: PackId): Promise<boolean> {
    const server = this.#servers.get(id);
    if (!server) return false;
    await this.#drop(id, server, 'explicit');
    return true;
  }

  async stopAll(): Promise<number> {
    const results = await Promise.all([...this.#servers.keys()].map((id) => this.stopServer(id)));
    return results.filter(Boolean).length;
  }

  async #ensureServer(config: ExternalMcpServerConfig, timeoutMs: number): Promise<ManagedServer> {
    const fingerprint = JSON.stringify(config.transport);
    const existing = this.#servers.get(config.id);
    if (existing) {
      const dead = existing.connection !== null && !existing.connection.isAlive();
      if (existing.fingerprint === fingerprint && !dead) return existing;
      await this.#drop(config.id, existing, dead ? 'died' : 'config-changed');
      // Another caller may have started a replacement while we waited.
      const replaced = this.#servers.get(config.id);
      if (replaced && replaced.fingerprint === fingerprint) return replaced;
    }
    const connection = this.#connect(config.transport);
    const server: ManagedServer = {
      fingerprint,
      idleTtlMs: config.idleTtlMs,
      raw: connection,
      ready: connection.initialize(timeoutMs).then(() => {
        server.connection = connection;
        this.#onEvent({ kind: 'started', id: config.id, pid: connection.pid });
        return connection;
      }),
      connection: null,
      lastUsedAt: Date.now(),
      inFlight: 0,
      idleTimer: null,
    };
    this.#servers.set(config.id, server);
    server.ready.catch(async () => {
      if (this.#servers.get(config.id) === server) this.#servers.delete(config.id);
      await connection.close().catch(() => undefined);
    });
    return server;
  }

  async #drop(id: PackId, server: ManagedServer, reason: 'idle' | 'explicit' | 'config-changed' | 'died'): Promise<void> {
    if (this.#servers.get(id) === server) this.#servers.delete(id);
    this.#clearIdle(server);
    const wasStarted = server.connection !== null;
    // Close the raw transport rather than awaiting `ready`, so a stuck handshake cannot stall Emergency Stop.
    await server.raw.close().catch(() => undefined);
    if (wasStarted) this.#onEvent({ kind: 'stopped', id, reason });
  }

  #clearIdle(server: ManagedServer): void {
    if (server.idleTimer !== null) clearTimeout(server.idleTimer);
    server.idleTimer = null;
  }

  #scheduleIdle(id: PackId, server: ManagedServer): void {
    this.#clearIdle(server);
    if (server.inFlight > 0) return;
    const timer = setTimeout(() => {
      server.idleTimer = null;
      if (server.inFlight > 0 || this.#servers.get(id) !== server) return;
      const idleFor = Date.now() - server.lastUsedAt;
      if (idleFor >= server.idleTtlMs) void this.#drop(id, server, 'idle');
      else this.#scheduleIdle(id, server);
    }, Math.max(1, server.idleTtlMs - (Date.now() - server.lastUsedAt)));
    timer.unref();
    server.idleTimer = timer;
  }
}
