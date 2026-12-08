/**
 * Central GatewayEngine coordinating the fail-closed security core, BM25 catalog,
 * lazy external MCP supervisor, built-in OS adapters, output spillover, and metadata audit log.
 */
import { hostname } from 'node:os';
import { join } from 'node:path';
import {
  DEFAULT_APPROVAL_TIMEOUT_MS,
  DEFAULT_PACK_LEASE_MS,
  DEFAULT_TOOL_TIMEOUT_MS,
  GATEWAY_VERSION,
  MAX_INLINE_OUTPUT_CHARS,
  MAX_TOOL_TIMEOUT_MS,
  compareRisk,
  parsePackId,
  parseToolId,
} from '../contracts/index.ts';
import type {
  AdapterContext,
  ApprovalMode,
  ApprovalRecord,
  ApprovalRequestId,
  ApprovalSummaryArgs,
  AuditEvent,
  ExternalMcpServerConfig,
  GatewayStatusSnapshot,
  LeaseId,
  PackId,
  PackLease,
  PackRuntimeState,
  Platform,
  PolicyConfig,
  PolicyDenyCode,
  PolicyVerdict,
  RiskTier,
  ToolCategory,
  ToolDescribeResult,
  ToolDescriptor,
  ToolId,
  ToolSearchHit,
} from '../contracts/index.ts';
import { BuiltinAdapterRegistry } from '../adapters/index.ts';
import {
  ToolCatalogRegistry,
  listExternalPresets,
  parseExternalServerConfig,
} from '../catalog/index.ts';
import type { ExternalPresetInfo } from '../catalog/index.ts';
import { AuditLog, LazyMcpSupervisor, createT3ContextResolver, guardToolOutput } from '../runtime/index.ts';
import type { SupervisorEvent, T3ContextResolver } from '../runtime/index.ts';
import {
  ApprovalGate,
  defaultPolicyConfig,
  ensurePrivateDir,
  evaluateToolCall,
  isSecretClipboardText,
  parsePolicyConfig,
  redactJsonValue,
  redactSecrets,
  resolveStateDir,
  safeReadFile,
  safeWriteFile,
  serializePolicyConfig,
  summarizeRedactedArgs,
} from '../security/index.ts';
import type { ApprovalDecision, ApprovalDecisionResult, ApprovalGateEvent } from '../security/index.ts';

export type GatewayEvent =
  | { readonly kind: 'audit'; readonly event: AuditEvent }
  | { readonly kind: 'approval'; readonly event: ApprovalGateEvent }
  | { readonly kind: 'policy'; readonly approvalMode: ApprovalMode; readonly updatedAt: string }
  | { readonly kind: 'server'; readonly event: SupervisorEvent }
  | { readonly kind: 'catalog'; readonly reason: string; readonly updatedAt: string };

export interface GatewayEngineOptions {
  readonly stateDir?: string;
  readonly platform?: Platform;
  /** True when a live approval UI/daemon is attached; false fails closed when a call requires approval. */
  readonly interactiveApprovals?: boolean;
  readonly supervisor?: LazyMcpSupervisor;
  readonly adapters?: BuiltinAdapterRegistry;
  /** Names the T3 Code thread and project on approval cards. Defaults to reading `T3CODE_HOME` or `~/.t3`. */
  readonly t3ContextResolver?: T3ContextResolver;
}

export interface ToolSearchInput {
  readonly query: string;
  readonly category?: ToolCategory;
  readonly riskMax?: RiskTier;
  readonly limit?: number;
}

export interface ToolCallInput {
  readonly toolId: string;
  readonly args?: Readonly<Record<string, unknown>>;
  readonly reason?: string;
  readonly timeoutMs?: number;
  readonly projectPath?: string;
  readonly threadId?: string;
  readonly clientSessionId?: string;
  readonly signal?: AbortSignal;
}

export interface ToolCallResponse {
  readonly ok: boolean;
  readonly toolId: string;
  readonly packId?: string;
  readonly risk?: RiskTier;
  readonly denied?: boolean;
  readonly denyCode?: PolicyDenyCode;
  readonly error?: string;
  readonly data?: unknown;
  readonly spilled?: boolean;
  readonly artifactPath?: string;
  readonly redacted?: boolean;
  readonly artifacts?: readonly { readonly path: string; readonly mimeType: string; readonly sizeBytes: number; readonly label?: string }[];
  readonly durationMs: number;
}

export interface PackRequestInput {
  readonly packId: string;
  readonly reason: string;
  readonly durationMinutes?: number;
  readonly projectPath?: string;
  readonly threadId?: string;
  readonly clientSessionId?: string;
  readonly signal?: AbortSignal;
}

export interface PackRequestResponse {
  readonly ok: boolean;
  readonly packId: string;
  readonly granted: boolean;
  readonly lease?: PackLease;
  readonly error?: string;
}

export interface GatewayAppOptions {
  readonly stateDir?: string;
  readonly port?: number;
  readonly host?: string;
  readonly engine?: GatewayEngine;
}

export interface GatewayAppHandle {
  readonly host: string;
  readonly port: number;
  readonly url: string;
  readonly apiToken: string;
  readonly csrfToken: string;
  readonly engine: GatewayEngine;
  close(): Promise<void>;
}

function hostPlatform(): Platform {
  return process.platform === 'win32' || process.platform === 'darwin' ? process.platform : 'linux';
}

function clampTimeoutMs(raw: number | undefined): number {
  if (raw === undefined || !Number.isFinite(raw)) return DEFAULT_TOOL_TIMEOUT_MS;
  return Math.min(MAX_TOOL_TIMEOUT_MS, Math.max(1_000, Math.floor(raw)));
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export class GatewayEngine {
  readonly stateDir: string;
  readonly artifactsDir: string;
  readonly policyPath: string;
  readonly registryPath: string;
  readonly platform: Platform;
  readonly interactiveApprovals: boolean;

  readonly registry: ToolCatalogRegistry;
  readonly supervisor: LazyMcpSupervisor;
  readonly adapters: BuiltinAdapterRegistry;
  readonly approvalGate: ApprovalGate;
  readonly auditLog: AuditLog;

  #policy: PolicyConfig;
  #gatewayPort: number | undefined;
  readonly #t3Context: T3ContextResolver;
  readonly #listeners = new Set<(event: GatewayEvent) => void>();

  constructor(options: GatewayEngineOptions = {}) {
    this.stateDir = resolveStateDir(options.stateDir);
    this.artifactsDir = join(this.stateDir, 'artifacts');
    this.policyPath = join(this.stateDir, 'policy.json');
    this.registryPath = join(this.stateDir, 'registry.json');
    this.platform = options.platform ?? hostPlatform();
    this.interactiveApprovals = options.interactiveApprovals ?? false;

    ensurePrivateDir(this.stateDir);
    ensurePrivateDir(this.artifactsDir);

    this.#policy = parsePolicyConfig(safeReadFile(this.policyPath));

    this.registry = new ToolCatalogRegistry({
      configPath: this.registryPath,
      readFile: (p) => {
        const content = safeReadFile(p);
        if (content === null) {
          const err = new Error(`ENOENT: ${p}`) as NodeJS.ErrnoException;
          err.code = 'ENOENT';
          throw err;
        }
        return content;
      },
      writeFile: (p, data) => safeWriteFile(p, data, 0o600),
    });

    this.auditLog = new AuditLog({ stateDir: this.stateDir });
    this.auditLog.subscribe((event) => this.#emit({ kind: 'audit', event }));

    this.approvalGate = new ApprovalGate({
      defaultTimeoutMs: this.#policy.approvalTimeoutMs,
      defaultLeaseMs: this.#policy.defaultPackLeaseMs,
    });
    this.approvalGate.subscribe((event) => this.#emit({ kind: 'approval', event }));

    this.supervisor =
      options.supervisor ??
      new LazyMcpSupervisor({
        onEvent: (event) => {
          this.auditLog.record({
            eventType: 'server_lifecycle',
            packId: event.id,
            status: 'ok',
            note: event.kind === 'started' ? `started pid=${event.pid ?? 'http'}` : `stopped (${event.reason})`,
          });
          this.#emit({ kind: 'server', event });
        },
      });

    this.adapters = options.adapters ?? new BuiltinAdapterRegistry();
    this.#t3Context = options.t3ContextResolver ?? createT3ContextResolver();
  }

  subscribe(listener: (event: GatewayEvent) => void): () => void {
    this.#listeners.add(listener);
    return () => {
      this.#listeners.delete(listener);
    };
  }

  /** Set the bound loopback daemon port (1..65535) so hard guards block dashboard URLs on that port too. */
  setGatewayPort(port: number | undefined): void {
    if (port === undefined) {
      this.#gatewayPort = undefined;
      return;
    }
    if (Number.isInteger(port) && port >= 1 && port <= 65535) {
      this.#gatewayPort = port;
    }
  }

  #gatewayPortOpt(): { readonly gatewayPort?: number } {
    return this.#gatewayPort !== undefined ? { gatewayPort: this.#gatewayPort } : {};
  }

  /** Who is asking, for the approval card. Read only on the path that shows a card. */
  #t3ContextOpt(input: { readonly threadId?: string; readonly projectPath?: string }): Pick<ApprovalSummaryArgs, 't3Context'> {
    const t3Context = this.#t3Context.resolveT3ApprovalContext({
      ...(input.threadId ? { threadId: input.threadId } : {}),
      ...(input.projectPath ? { projectPath: input.projectPath } : {}),
    });
    return t3Context !== undefined ? { t3Context } : {};
  }

  async #awaitApproval(record: ApprovalRecord, promise: Promise<ApprovalRecord>, signal: AbortSignal | undefined): Promise<ApprovalRecord> {
    if (!signal) return promise;
    const onAbort = (): void => {
      this.approvalGate.cancelRequest(record.id, 'Caller disconnected');
    };
    if (signal.aborted) {
      onAbort();
      return promise;
    }
    signal.addEventListener('abort', onAbort, { once: true });
    try {
      return await promise;
    } finally {
      signal.removeEventListener('abort', onAbort);
    }
  }

  #emit(event: GatewayEvent): void {
    for (const listener of this.#listeners) {
      try {
        listener(event);
      } catch {
        // Ignore broken UI/SSE subscribers so they never affect tool execution.
      }
    }
  }

  #effectivePolicy(): PolicyConfig {
    // Merge registry pack/tool disable toggles with policy disable lists so either toggle disables cleanly.
    const disabledPacks = Array.from(new Set([...this.#policy.disabledPacks, ...this.registry.config.disabledPacks]));
    const disabledTools = Array.from(new Set([...this.#policy.disabledTools, ...this.registry.config.disabledTools]));
    return {
      ...this.#policy,
      disabledPacks,
      disabledTools,
    };
  }

  getToolState(tool: ToolDescriptor): PackRuntimeState {
    if (
      this.registry.isPackDisabled(tool.packId) ||
      this.registry.isToolDisabled(tool.id) ||
      this.#policy.disabledPacks.includes(tool.packId) ||
      this.#policy.disabledTools.includes(tool.id)
    ) {
      return 'disabled';
    }
    if (!tool.platforms.includes(this.platform)) {
      return 'unavailable';
    }
    if (tool.backend.kind === 'builtin') {
      return 'ready';
    }
    const server = this.registry.getExternalServer(tool.backend.serverId);
    if (!server) return 'unavailable';
    return this.supervisor.getServerState(server);
  }

  // ---------------------------------------------------------------------------
  // The 5 static gateway MCP operations
  // ---------------------------------------------------------------------------

  search(input: ToolSearchInput): readonly ToolSearchHit[] {
    const query = typeof input.query === 'string' ? input.query : '';
    const hits = this.registry.search({
      query,
      ...(input.category !== undefined ? { category: input.category } : {}),
      ...(input.riskMax !== undefined ? { riskMax: input.riskMax } : {}),
      ...(input.limit !== undefined ? { limit: input.limit } : {}),
      platform: this.platform,
      getState: (tool) => this.getToolState(tool),
    });
    this.auditLog.record({
      eventType: 'tool_search',
      status: 'ok',
      note: `hits=${hits.length}`,
    });
    return hits;
  }

  describe(rawToolId: string): ToolDescribeResult | null {
    const parsedId = parseToolId(rawToolId);
    if (!parsedId) return null;
    const tool = this.registry.getTool(parsedId);
    if (!tool) return null;
    const state = this.getToolState(tool);
    const dryVerdict = evaluateToolCall(this.#effectivePolicy(), {
      tool: { id: tool.id, packId: tool.packId, risk: tool.risk },
      args: {},
      activeLeases: this.approvalGate.listActiveLeases(),
      ...this.#gatewayPortOpt(),
    });
    const approvalHint =
      dryVerdict.kind === 'allow'
        ? `Auto-allowed (${dryVerdict.reason})`
        : dryVerdict.kind === 'ask'
          ? `Requires approval in ${this.#policy.approvalMode} mode (${dryVerdict.reason})`
          : `Blocked (${dryVerdict.code}: ${dryVerdict.reason})`;

    this.auditLog.record({
      eventType: 'tool_describe',
      toolId: tool.id,
      packId: tool.packId,
      risk: tool.risk,
      status: 'ok',
    });

    return {
      id: tool.id,
      packId: tool.packId,
      name: tool.name,
      category: tool.category,
      risk: tool.risk,
      state,
      summary: tool.summary,
      platforms: tool.platforms,
      requiresPermissions: tool.requiresPermissions ?? [],
      inputSchema: tool.inputSchema,
      examples: tool.examples ?? [],
      approvalHint,
    };
  }

  async call(input: ToolCallInput): Promise<ToolCallResponse> {
    const started = Date.now();
    const parsedId = parseToolId(input.toolId);
    if (!parsedId) {
      return {
        ok: false,
        toolId: String(input.toolId ?? ''),
        error: `Invalid toolId "${String(input.toolId ?? '')}". Run tool_search first to discover valid tool IDs.`,
        durationMs: Date.now() - started,
      };
    }

    const tool = this.registry.getTool(parsedId);
    if (!tool) {
      return {
        ok: false,
        toolId: parsedId,
        error: `Unknown tool "${parsedId}". Run tool_search to discover available tools.`,
        durationMs: Date.now() - started,
      };
    }

    if (!tool.platforms.includes(this.platform)) {
      return {
        ok: false,
        toolId: tool.id,
        packId: tool.packId,
        risk: tool.risk,
        error: `Tool "${tool.id}" is not supported on platform "${this.platform}".`,
        durationMs: Date.now() - started,
      };
    }

    const args: Readonly<Record<string, unknown>> = isPlainRecord(input.args) ? input.args : {};
    const effectivePolicy = this.#effectivePolicy();
    const verdict = evaluateToolCall(effectivePolicy, {
      tool: { id: tool.id, packId: tool.packId, risk: tool.risk },
      args,
      ...(input.projectPath !== undefined ? { projectPath: input.projectPath } : {}),
      activeLeases: this.approvalGate.listActiveLeases(),
      ...this.#gatewayPortOpt(),
    });

    if (verdict.kind === 'deny') {
      this.auditLog.record({
        eventType: 'tool_call',
        toolId: tool.id,
        packId: tool.packId,
        risk: tool.risk,
        verdict: 'deny',
        denyCode: verdict.code,
        status: 'denied',
        durationMs: Date.now() - started,
        note: verdict.reason,
      });
      return {
        ok: false,
        toolId: tool.id,
        packId: tool.packId,
        risk: tool.risk,
        denied: true,
        denyCode: verdict.code,
        error: `Denied (${verdict.code}): ${verdict.reason}`,
        durationMs: Date.now() - started,
      };
    }

    if (verdict.kind === 'ask') {
      if (!this.interactiveApprovals) {
        const reason = `Approval required for ${tool.id} (${tool.risk}) in "${effectivePolicy.approvalMode}" mode, and no T3 Tool Gateway UI daemon is running to approve it. Start the UI (node src/cli.ts app) or toggle approval prompting off (node src/cli.ts policy --approval-mode auto-allow-guarded).`;
        this.auditLog.record({
          eventType: 'tool_call',
          toolId: tool.id,
          packId: tool.packId,
          risk: tool.risk,
          verdict: 'ask',
          denyCode: 'APPROVAL_DENIED',
          status: 'denied',
          durationMs: Date.now() - started,
          note: 'Fail-closed: headless mode cannot prompt',
        });
        return {
          ok: false,
          toolId: tool.id,
          packId: tool.packId,
          risk: tool.risk,
          denied: true,
          denyCode: 'APPROVAL_DENIED',
          error: reason,
          durationMs: Date.now() - started,
        };
      }

      const summaryArgs: ApprovalSummaryArgs = { ...summarizeRedactedArgs(tool.id, args), ...this.#t3ContextOpt(input) };
      const { record, promise } = this.approvalGate.createRequest({
        toolId: tool.id,
        packId: tool.packId,
        risk: tool.risk,
        reason: input.reason?.trim() || verdict.reason,
        summaryArgs,
        clientSessionId: input.clientSessionId ?? 'mcp',
        timeoutMs: effectivePolicy.approvalTimeoutMs,
      });

      this.auditLog.record({
        eventType: 'tool_call',
        toolId: tool.id,
        packId: tool.packId,
        risk: tool.risk,
        verdict: 'ask',
        status: 'pending',
        note: `approvalId=${record.id}`,
      });

      const resolved = await this.#awaitApproval(record, promise, input.signal);
      if (resolved.status !== 'approved') {
        const denyCode: PolicyDenyCode = resolved.status === 'expired' ? 'APPROVAL_TIMEOUT' : 'APPROVAL_DENIED';
        const reason =
          resolved.status === 'denied'
            ? resolved.denialReason
            : `Approval request ${resolved.id} timed out after ${effectivePolicy.approvalTimeoutMs}ms (fail-closed).`;
        this.auditLog.record({
          eventType: 'tool_call',
          toolId: tool.id,
          packId: tool.packId,
          risk: tool.risk,
          verdict: 'deny',
          denyCode,
          status: 'denied',
          durationMs: Date.now() - started,
          note: reason,
        });
        return {
          ok: false,
          toolId: tool.id,
          packId: tool.packId,
          risk: tool.risk,
          denied: true,
          denyCode,
          error: `Denied (${denyCode}): ${reason}`,
          durationMs: Date.now() - started,
        };
      }
    }

    // Execute approved/allowed tool
    const timeoutMs = clampTimeoutMs(input.timeoutMs);
    let rawOk = false;
    let rawData: unknown;
    let rawError: string | undefined;
    let artifacts: ToolCallResponse['artifacts'];

    if (tool.backend.kind === 'builtin') {
      const ctx: AdapterContext = {
        stateDir: this.stateDir,
        artifactsDir: this.artifactsDir,
        privateApps: effectivePolicy.privateApps,
        timeoutMs,
        platform: this.platform,
      };
      const result = await this.adapters.execute(tool.backend.adapterId, args, ctx);
      rawOk = result.ok;
      rawData = result.data;
      rawError = result.error;
      artifacts = result.artifacts;

      // Apply gateway-layer secret redaction & secret-clipboard classification on clipboard.read
      if (rawOk && tool.id === 'clipboard.read' && isPlainRecord(rawData) && typeof rawData['text'] === 'string') {
        const clipText = rawData['text'];
        const flaggedSecret = isSecretClipboardText(clipText);
        const redactedRes = redactSecrets(clipText);
        rawData = {
          ...rawData,
          text: flaggedSecret && redactedRes.redactedCount === 0 ? '<REDACTED>' : redactedRes.text,
          redacted: flaggedSecret || redactedRes.redactedCount > 0,
        };
      }
    } else {
      const server = this.registry.getExternalServer(tool.backend.serverId);
      if (!server) {
        rawOk = false;
        rawError = `External MCP server "${tool.backend.serverId}" is no longer registered.`;
      } else {
        const result = await this.supervisor.callRemoteTool(server, tool.backend.remoteToolName, args, timeoutMs);
        rawOk = result.ok;
        rawData = result.content;
        rawError = result.error;
      }
    }

    if (!rawOk) {
      const safeErr = redactSecrets(rawError ?? 'Tool execution failed').text;
      this.auditLog.record({
        eventType: 'tool_call',
        toolId: tool.id,
        packId: tool.packId,
        risk: tool.risk,
        verdict: verdict.kind,
        status: 'error',
        durationMs: Date.now() - started,
        note: safeErr.slice(0, 200),
      });
      return {
        ok: false,
        toolId: tool.id,
        packId: tool.packId,
        risk: tool.risk,
        error: safeErr,
        ...(rawData !== undefined ? { data: redactJsonValue(rawData) } : {}),
        durationMs: Date.now() - started,
      };
    }

    const clipboardRedacted =
      tool.id === 'clipboard.read' && isPlainRecord(rawData) && rawData['redacted'] === true;
    const redactedPayload = redactJsonValue(rawData);
    let preRedacted = clipboardRedacted;
    if (!preRedacted) {
      try {
        preRedacted = JSON.stringify(rawData) !== JSON.stringify(redactedPayload);
      } catch {
        preRedacted = false;
      }
    }

    const guarded = guardToolOutput(redactedPayload, {
      artifactsDir: this.artifactsDir,
      toolId: tool.id,
      maxInlineChars: MAX_INLINE_OUTPUT_CHARS,
      redact: (text) => redactSecrets(text).text,
      writeFile: (path, data) => safeWriteFile(path, data, 0o600),
    });

    this.auditLog.record({
      eventType: 'tool_call',
      toolId: tool.id,
      packId: tool.packId,
      risk: tool.risk,
      verdict: verdict.kind,
      status: 'ok',
      durationMs: Date.now() - started,
      note: guarded.spilled ? `spilled=${guarded.totalChars}ch` : `inline=${guarded.totalChars}ch`,
    });

    return {
      ok: true,
      toolId: tool.id,
      packId: tool.packId,
      risk: tool.risk,
      data: guarded.inlinePayload,
      spilled: guarded.spilled,
      ...(guarded.artifactPath !== undefined ? { artifactPath: guarded.artifactPath } : {}),
      redacted: preRedacted || guarded.redacted,
      ...(artifacts !== undefined ? { artifacts } : {}),
      durationMs: Date.now() - started,
    };
  }

  async requestPack(input: PackRequestInput): Promise<PackRequestResponse> {
    const packId = parsePackId(input.packId);
    if (!packId) {
      return { ok: false, packId: String(input.packId ?? ''), granted: false, error: 'Invalid packId.' };
    }
    const effectivePolicy = this.#effectivePolicy();
    if (effectivePolicy.corrupt) {
      return { ok: false, packId, granted: false, error: 'Policy file is corrupt; failing closed.' };
    }
    if (effectivePolicy.disabledPacks.includes(packId)) {
      return { ok: false, packId, granted: false, error: `Pack "${packId}" is disabled.` };
    }

    const packTools = this.registry.listAllTools({ includeDisabled: true }).filter((t) => t.packId === packId);
    if (packTools.length === 0) {
      return { ok: false, packId, granted: false, error: `Unknown pack "${packId}".` };
    }

    // Cap implicit pack lease risk at input-control (destructive stays separately approved).
    let highestRisk: RiskTier = 'read-only';
    for (const t of packTools) {
      if (compareRisk(t.risk, highestRisk) > 0 && t.risk !== 'destructive') {
        highestRisk = t.risk;
      }
    }

    const durationMs =
      input.durationMinutes !== undefined && Number.isFinite(input.durationMinutes)
        ? Math.max(60_000, Math.min(4 * 60 * 60 * 1000, Math.round(input.durationMinutes * 60_000)))
        : effectivePolicy.defaultPackLeaseMs;

    if (effectivePolicy.approvalMode === 'auto-allow-guarded') {
      // Do not mint a lingering PackLease in auto-allow-guarded mode (avoids outliving a switch back to risk-tiered
      // and respects explicit owner ask/deny rules evaluated per call).
      this.auditLog.record({
        eventType: 'tool_request',
        packId,
        risk: highestRisk,
        verdict: 'allow',
        status: 'ok',
        note: 'auto-allow-guarded active (no persistent lease minted)',
      });
      return { ok: true, packId, granted: true };
    }

    if (!this.interactiveApprovals) {
      this.auditLog.record({
        eventType: 'tool_request',
        packId,
        risk: highestRisk,
        verdict: 'ask',
        denyCode: 'APPROVAL_DENIED',
        status: 'denied',
        note: 'Headless mode cannot approve pack lease',
      });
      return {
        ok: false,
        packId,
        granted: false,
        error: `Pack lease for "${packId}" requires approval in "${effectivePolicy.approvalMode}" mode, and no T3 Tool Gateway UI daemon is running.`,
      };
    }

    const syntheticToolId = packTools[0]!.id;
    const { record, promise } = this.approvalGate.createRequest({
      toolId: syntheticToolId,
      packId,
      risk: highestRisk,
      reason: `Pack lease (${Math.round(durationMs / 60_000)}m): ${input.reason}`,
      summaryArgs: {
        keys: ['packId', 'durationMinutes'],
        preview: redactSecrets(input.reason).text.slice(0, 120),
        ...this.#t3ContextOpt(input),
      },
      clientSessionId: input.clientSessionId ?? 'mcp',
      timeoutMs: effectivePolicy.approvalTimeoutMs,
    });
    this.auditLog.record({
      eventType: 'tool_request',
      packId,
      risk: highestRisk,
      verdict: 'ask',
      status: 'pending',
      note: `approvalId=${record.id}`,
    });

    const resolved = await this.#awaitApproval(record, promise, input.signal);
    if (resolved.status === 'approved') {
      const lease =
        resolved.leaseId !== undefined
          ? this.approvalGate.listActiveLeases().find((l) => l.id === resolved.leaseId)
          : this.approvalGate.grantPackLease(packId, highestRisk, durationMs, input.reason);
      this.auditLog.record({
        eventType: 'tool_request',
        packId,
        risk: highestRisk,
        verdict: 'allow',
        status: 'ok',
        note: `lease granted`,
      });
      return { ok: true, packId, granted: true, ...(lease !== undefined ? { lease } : {}) };
    }

    const errReason = resolved.status === 'denied' ? resolved.denialReason : 'Pack lease request timed out (fail-closed).';
    this.auditLog.record({
      eventType: 'tool_request',
      packId,
      risk: highestRisk,
      verdict: 'deny',
      denyCode: resolved.status === 'expired' ? 'APPROVAL_TIMEOUT' : 'APPROVAL_DENIED',
      status: 'denied',
      note: errReason,
    });
    return { ok: false, packId, granted: false, error: errReason };
  }

  async status(includeCapabilities = true): Promise<GatewayStatusSnapshot> {
    const allTools = this.registry.listAllTools({ includeDisabled: true, platform: this.platform });
    const enabledTools = allTools.filter((t) => this.getToolState(t) !== 'disabled' && this.getToolState(t) !== 'unavailable');
    const capabilities = includeCapabilities ? await this.adapters.detectCapabilities(this.platform) : [];
    return {
      version: GATEWAY_VERSION,
      platform: this.platform,
      hostname: hostname(),
      approvalMode: this.#policy.approvalMode,
      daemonConnected: this.interactiveApprovals,
      stateDir: this.stateDir,
      totalTools: allTools.length,
      enabledTools: enabledTools.length,
      externalServers: this.registry.listExternalServers().map((s) => ({
        id: s.id,
        title: s.title,
        enabled: s.enabled,
        state: this.supervisor.getServerState(s),
        toolCount: s.cachedTools.length,
        ...(s.lastSyncedAt !== undefined ? { lastSyncedAt: s.lastSyncedAt } : {}),
      })),
      activeLeases: this.approvalGate.listActiveLeases(),
      pendingApprovalsCount: this.approvalGate.listPending().length,
      capabilities,
      t3Runtime: this.#t3Context.readT3RuntimeSummary(),
    };
  }

  // ---------------------------------------------------------------------------
  // Owner / UI management methods
  // ---------------------------------------------------------------------------

  getPolicy(): PolicyConfig {
    return this.#policy;
  }

  setApprovalMode(mode: ApprovalMode): PolicyConfig {
    const next: PolicyConfig = {
      ...(this.#policy.corrupt ? defaultPolicyConfig() : this.#policy),
      approvalMode: mode,
    };
    return this.replacePolicy(next);
  }

  replacePolicy(candidate: unknown): PolicyConfig {
    const serialized = JSON.stringify(candidate);
    const parsed = parsePolicyConfig(serialized);
    if (parsed.corrupt) {
      throw new Error('Invalid policy configuration (rejected to preserve fail-closed invariants).');
    }
    const prevMode = this.#policy.approvalMode;
    safeWriteFile(this.policyPath, serializePolicyConfig(parsed), 0o600);
    this.#policy = parsed;
    const tightened =
      (prevMode === 'auto-allow-guarded' && parsed.approvalMode !== 'auto-allow-guarded') ||
      (prevMode !== 'strict-prompt' && parsed.approvalMode === 'strict-prompt');
    if (tightened) {
      this.approvalGate.revokeAllLeases(`Approval mode tightened to ${parsed.approvalMode}`);
    }
    this.auditLog.record({
      eventType: 'policy_update',
      status: 'ok',
      note: `approvalMode=${parsed.approvalMode}${tightened ? ' (leases revoked)' : ''}`,
    });
    this.#emit({ kind: 'policy', approvalMode: parsed.approvalMode, updatedAt: new Date().toISOString() });
    return parsed;
  }

  dryRunPolicy(toolId: string, args: Readonly<Record<string, unknown>> = {}, projectPath?: string): {
    readonly ok: boolean;
    readonly verdict?: PolicyVerdict;
    readonly error?: string;
  } {
    const parsedId = parseToolId(toolId);
    if (!parsedId) return { ok: false, error: 'Invalid toolId' };
    const tool = this.registry.getTool(parsedId);
    if (!tool) return { ok: false, error: `Unknown tool "${parsedId}"` };
    const verdict = evaluateToolCall(this.#effectivePolicy(), {
      tool: { id: tool.id, packId: tool.packId, risk: tool.risk },
      args,
      ...(projectPath !== undefined ? { projectPath } : {}),
      activeLeases: this.approvalGate.listActiveLeases(),
      ...this.#gatewayPortOpt(),
    });
    return { ok: true, verdict };
  }

  listAllToolsWithState(): ReadonlyArray<ToolDescriptor & { readonly state: PackRuntimeState }> {
    return this.registry.listAllTools({ includeDisabled: true }).map((t) => ({
      ...t,
      state: this.getToolState(t),
    }));
  }

  setPackEnabled(packId: PackId, enabled: boolean): void {
    this.registry.setPackEnabled(packId, enabled);
    this.#emit({ kind: 'catalog', reason: `pack ${packId} enabled=${enabled}`, updatedAt: new Date().toISOString() });
  }

  setToolEnabled(toolId: ToolId, enabled: boolean): void {
    this.registry.setToolEnabled(toolId, enabled);
    this.#emit({ kind: 'catalog', reason: `tool ${toolId} enabled=${enabled}`, updatedAt: new Date().toISOString() });
  }

  listPresets(): readonly ExternalPresetInfo[] {
    return listExternalPresets({ platform: this.platform });
  }

  listExternalServers(): readonly ExternalMcpServerConfig[] {
    return this.registry.listExternalServers();
  }

  upsertExternalServer(rawConfig: unknown): ExternalMcpServerConfig {
    const parsed = parseExternalServerConfig(rawConfig);
    this.registry.upsertExternalServer(parsed);
    this.#emit({ kind: 'catalog', reason: `upsert server ${parsed.id}`, updatedAt: new Date().toISOString() });
    return parsed;
  }

  async removeExternalServer(id: PackId): Promise<boolean> {
    await this.supervisor.stopServer(id);
    const removed = this.registry.removeExternalServer(id);
    if (removed) {
      this.#emit({ kind: 'catalog', reason: `removed server ${id}`, updatedAt: new Date().toISOString() });
    }
    return removed;
  }

  async syncExternalServer(id: PackId, timeoutMs?: number): Promise<{ readonly toolCount: number; readonly syncedAt: string }> {
    const server = this.registry.getExternalServer(id);
    if (!server) throw new Error(`External server "${id}" is not registered.`);
    const tools = await this.supervisor.syncServerTools(server, timeoutMs);
    const syncedAt = new Date().toISOString();
    this.registry.updateCachedTools(id, tools, syncedAt);
    this.#emit({ kind: 'catalog', reason: `synced server ${id} (${tools.length} tools)`, updatedAt: syncedAt });
    return { toolCount: tools.length, syncedAt };
  }

  async stopExternalServer(id: PackId): Promise<boolean> {
    return this.supervisor.stopServer(id);
  }

  listPendingApprovals(): readonly ApprovalRecord[] {
    return this.approvalGate.listPending();
  }

  listRecentApprovals(limit = 50): readonly ApprovalRecord[] {
    return this.approvalGate.listRecent(limit);
  }

  decideApproval(id: ApprovalRequestId, decision: ApprovalDecision): ApprovalDecisionResult {
    const result = this.approvalGate.decide(id, decision);
    this.auditLog.record({
      eventType: 'approval_decision',
      status: result.ok ? 'ok' : 'error',
      note: result.ok ? `${id} -> ${decision.action}` : result.error,
    });
    return result;
  }

  listActiveLeases(): readonly PackLease[] {
    return this.approvalGate.listActiveLeases();
  }

  revokeLease(id: LeaseId): boolean {
    return this.approvalGate.revokeLease(id);
  }

  listAuditEvents(limit = 100): readonly AuditEvent[] {
    return this.auditLog.list(limit);
  }

  async emergencyStop(reason = 'Owner triggered emergency stop'): Promise<{
    readonly deniedApprovals: number;
    readonly revokedLeases: number;
    readonly stoppedRecordings: number;
    readonly stoppedServers: number;
  }> {
    const gateRes = this.approvalGate.emergencyStop(reason);
    const [adapterRes, stoppedServers] = await Promise.all([
      this.adapters.stopAllBackgroundTasks(),
      this.supervisor.stopAll(),
    ]);
    this.auditLog.record({
      eventType: 'emergency_stop',
      status: 'ok',
      note: `denied=${gateRes.deniedCount} leases=${gateRes.revokedLeasesCount} rec=${adapterRes.stoppedRecordings} mcp=${stoppedServers}`,
    });
    return {
      deniedApprovals: gateRes.deniedCount,
      revokedLeases: gateRes.revokedLeasesCount,
      stoppedRecordings: adapterRes.stoppedRecordings,
      stoppedServers,
    };
  }

  async dispose(): Promise<void> {
    this.approvalGate.dispose();
    await Promise.all([this.adapters.stopAllBackgroundTasks(), this.supervisor.stopAll()]);
  }
}

export { DEFAULT_APPROVAL_TIMEOUT_MS, DEFAULT_PACK_LEASE_MS };
