/**
 * Core domain types, branded identifiers, and state-machine contracts for T3 Tool Gateway.
 */

export type Platform = 'win32' | 'darwin' | 'linux';

export type RiskTier =
  | 'read-only'
  | 'screen-read'
  | 'write'
  | 'screen-record'
  | 'input-control'
  | 'destructive';

export const RISK_ORDER: readonly RiskTier[] = [
  'read-only',
  'screen-read',
  'write',
  'screen-record',
  'input-control',
  'destructive',
];

export function compareRisk(a: RiskTier, b: RiskTier): number {
  return RISK_ORDER.indexOf(a) - RISK_ORDER.indexOf(b);
}

export function isRiskTier(value: unknown): value is RiskTier {
  return typeof value === 'string' && (RISK_ORDER as readonly string[]).includes(value);
}

export type ApprovalMode = 'risk-tiered' | 'auto-allow-guarded' | 'strict-prompt';

export const APPROVAL_MODES: readonly ApprovalMode[] = [
  'risk-tiered',
  'auto-allow-guarded',
  'strict-prompt',
];

export function isApprovalMode(value: unknown): value is ApprovalMode {
  return typeof value === 'string' && (APPROVAL_MODES as readonly string[]).includes(value);
}

export type ToolCategory =
  | 'screen'
  | 'desktop'
  | 'window'
  | 'ocr'
  | 'clipboard'
  | 'media'
  | 'notify'
  | 'terminal'
  | 'browser'
  | 'external-mcp';

export type PackId = string & { readonly __brand: 'PackId' };
export type ToolId = string & { readonly __brand: 'ToolId' };
export type ApprovalRequestId = string & { readonly __brand: 'ApprovalRequestId' };
export type LeaseId = string & { readonly __brand: 'LeaseId' };

const PACK_ID_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const TOOL_ID_RE = /^[a-z0-9][a-z0-9_-]{0,47}\.[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$/;

export function parsePackId(raw: unknown): PackId | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  return PACK_ID_RE.test(trimmed) ? (trimmed as PackId) : null;
}

export function parseToolId(raw: unknown): ToolId | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  return TOOL_ID_RE.test(trimmed) ? (trimmed as ToolId) : null;
}

export function unsafePackId(id: string): PackId {
  const parsed = parsePackId(id);
  if (!parsed) throw new Error(`Invalid PackId: ${id}`);
  return parsed;
}

export function unsafeToolId(id: string): ToolId {
  const parsed = parseToolId(id);
  if (!parsed) throw new Error(`Invalid ToolId: ${id}`);
  return parsed;
}

export type BackendRef =
  | { readonly kind: 'builtin'; readonly adapterId: string }
  | { readonly kind: 'mcp-stdio'; readonly serverId: PackId; readonly remoteToolName: string }
  | { readonly kind: 'mcp-http'; readonly serverId: PackId; readonly remoteToolName: string };

export interface ToolDescriptor {
  readonly id: ToolId;
  readonly packId: PackId;
  readonly name: string;
  readonly summary: string;
  readonly keywords: readonly string[];
  readonly category: ToolCategory;
  readonly risk: RiskTier;
  readonly platforms: readonly Platform[];
  readonly inputSchema: Readonly<Record<string, unknown>>;
  readonly examples?: readonly string[];
  readonly requiresPermissions?: readonly string[];
  readonly backend: BackendRef;
}

export type PackRuntimeState = 'ready' | 'lazy-sleeping' | 'lazy-running' | 'disabled' | 'unavailable';

export interface ToolSearchHit {
  readonly id: ToolId;
  readonly packId: PackId;
  readonly category: ToolCategory;
  readonly risk: RiskTier;
  readonly summary: string;
  readonly state: PackRuntimeState;
  readonly score: number;
}

export interface ToolDescribeResult {
  readonly id: ToolId;
  readonly packId: PackId;
  readonly name: string;
  readonly category: ToolCategory;
  readonly risk: RiskTier;
  readonly state: PackRuntimeState;
  readonly summary: string;
  readonly platforms: readonly Platform[];
  readonly requiresPermissions: readonly string[];
  readonly inputSchema: Readonly<Record<string, unknown>>;
  readonly examples: readonly string[];
  readonly approvalHint: string;
}

export interface CachedRemoteTool {
  readonly remoteName: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
  readonly inferredRisk: RiskTier;
}

export type ExternalMcpTransport =
  | {
      readonly kind: 'stdio';
      readonly command: string;
      readonly args: readonly string[];
      readonly cwd?: string;
      readonly envAllowlist?: readonly string[];
    }
  | {
      readonly kind: 'http';
      readonly url: string;
      readonly authEnvVar?: string;
    };

export interface ExternalMcpServerConfig {
  readonly id: PackId;
  readonly title: string;
  readonly description: string;
  readonly category: ToolCategory;
  readonly enabled: boolean;
  readonly transport: ExternalMcpTransport;
  readonly idleTtlMs: number;
  readonly defaultRisk: RiskTier;
  readonly riskOverrides?: Readonly<Record<string, RiskTier>>;
  readonly cachedTools: readonly CachedRemoteTool[];
  readonly lastSyncedAt?: string;
}

export interface RegistryConfig {
  readonly version: 1;
  readonly disabledPacks: readonly string[];
  readonly disabledTools: readonly string[];
  readonly externalServers: readonly ExternalMcpServerConfig[];
}

export interface PolicyRule {
  readonly id: string;
  readonly effect: 'allow' | 'ask' | 'deny';
  readonly scope: 'project' | 'global';
  readonly projectPath?: string;
  readonly packId?: string;
  readonly toolId?: string;
  readonly riskAtLeast?: RiskTier;
  readonly reason?: string;
}

export interface PolicyConfig {
  readonly version: 1;
  readonly approvalMode: ApprovalMode;
  readonly approvalTimeoutMs: number;
  readonly defaultPackLeaseMs: number;
  readonly privateApps: readonly string[];
  readonly disabledPacks: readonly string[];
  readonly disabledTools: readonly string[];
  readonly riskPrompts: Readonly<Record<RiskTier, 'allow' | 'ask' | 'deny'>>;
  readonly rules: readonly PolicyRule[];
  readonly corrupt?: boolean;
}

export type PolicyDenyCode =
  | 'HARD_GUARD'
  | 'PACK_DISABLED'
  | 'EXPLICIT_DENY'
  | 'CRITICAL_DENY'
  | 'POLICY_CORRUPT'
  | 'APPROVAL_DENIED'
  | 'APPROVAL_TIMEOUT'
  | 'GUARD_ERROR';

export type PolicyVerdict =
  | {
      readonly kind: 'allow';
      readonly reason: string;
      readonly matchedRuleId?: string;
      readonly viaLeaseId?: LeaseId;
    }
  | {
      readonly kind: 'ask';
      readonly reason: string;
      readonly risk: RiskTier;
      readonly matchedRuleId?: string;
      readonly suggestedScope: 'once' | 'pack-lease';
    }
  | {
      readonly kind: 'deny';
      readonly code: PolicyDenyCode;
      readonly reason: string;
      readonly matchedRuleId?: string;
    };

export interface PackLease {
  readonly id: LeaseId;
  readonly packId: PackId;
  readonly maxRisk: RiskTier;
  readonly grantedAt: string;
  readonly expiresAt: string;
  readonly reason: string;
}

/** The T3 Code thread and project behind a request; every field is sanitized and capped. */
export interface T3ApprovalContext {
  readonly threadId?: string;
  readonly threadTitle?: string;
  readonly projectTitle?: string;
  readonly branch?: string;
}

export interface T3RuntimeSummary {
  readonly detected: boolean;
  readonly running: boolean;
  readonly serverVersion?: string;
  readonly origin?: string;
}

export interface ApprovalSummaryArgs {
  readonly keys: readonly string[];
  readonly targetApp?: string;
  readonly targetWindow?: string;
  readonly targetPath?: string;
  readonly preview?: string;
  readonly t3Context?: T3ApprovalContext;
}

export type ApprovalRecord =
  | {
      readonly id: ApprovalRequestId;
      readonly status: 'pending';
      readonly toolId: ToolId;
      readonly packId: PackId;
      readonly risk: RiskTier;
      readonly reason: string;
      readonly summaryArgs: ApprovalSummaryArgs;
      readonly clientSessionId: string;
      readonly createdAt: string;
      readonly expiresAt: string;
    }
  | {
      readonly id: ApprovalRequestId;
      readonly status: 'approved';
      readonly toolId: ToolId;
      readonly packId: PackId;
      readonly risk: RiskTier;
      readonly reason: string;
      readonly summaryArgs: ApprovalSummaryArgs;
      readonly clientSessionId: string;
      readonly createdAt: string;
      readonly expiresAt: string;
      readonly decidedAt: string;
      readonly scope: 'once' | 'pack-lease';
      readonly leaseId?: LeaseId;
      readonly leaseExpiresAt?: string;
    }
  | {
      readonly id: ApprovalRequestId;
      readonly status: 'denied';
      readonly toolId: ToolId;
      readonly packId: PackId;
      readonly risk: RiskTier;
      readonly reason: string;
      readonly summaryArgs: ApprovalSummaryArgs;
      readonly clientSessionId: string;
      readonly createdAt: string;
      readonly expiresAt: string;
      readonly decidedAt: string;
      readonly denialReason: string;
    }
  | {
      readonly id: ApprovalRequestId;
      readonly status: 'expired';
      readonly toolId: ToolId;
      readonly packId: PackId;
      readonly risk: RiskTier;
      readonly reason: string;
      readonly summaryArgs: ApprovalSummaryArgs;
      readonly clientSessionId: string;
      readonly createdAt: string;
      readonly expiresAt: string;
      readonly expiredAt: string;
    };

export interface PolicyEvalInput {
  readonly tool: Pick<ToolDescriptor, 'id' | 'packId' | 'risk'>;
  readonly args: Readonly<Record<string, unknown>>;
  readonly projectPath?: string;
  readonly activeLeases: readonly PackLease[];
  readonly gatewayPort?: number;
  readonly nowMs?: number;
}

export interface AuditEvent {
  readonly id: string;
  readonly timestamp: string;
  readonly eventType:
    | 'tool_search'
    | 'tool_describe'
    | 'tool_call'
    | 'tool_request'
    | 'approval_decision'
    | 'policy_update'
    | 'emergency_stop'
    | 'server_lifecycle';
  readonly toolId?: string;
  readonly packId?: string;
  readonly risk?: RiskTier;
  readonly verdict?: PolicyVerdict['kind'];
  readonly denyCode?: PolicyDenyCode;
  readonly status: 'ok' | 'denied' | 'error' | 'pending';
  readonly durationMs?: number;
  readonly note?: string;
}

export interface ArtifactInfo {
  readonly path: string;
  readonly mimeType: string;
  readonly sizeBytes: number;
  readonly label?: string;
}

export interface AdapterResult {
  readonly ok: boolean;
  readonly data?: unknown;
  readonly error?: string;
  readonly artifacts?: readonly ArtifactInfo[];
}

export interface AdapterContext {
  readonly stateDir: string;
  readonly artifactsDir: string;
  readonly privateApps: readonly string[];
  readonly timeoutMs: number;
  readonly platform: Platform;
}

export interface McpToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
}

export interface McpToolCallResult {
  readonly content: ReadonlyArray<{ readonly type: 'text'; readonly text: string }>;
  readonly isError?: boolean;
}

export interface DaemonRuntimeInfo {
  readonly pid: number;
  readonly host: string;
  readonly port: number;
  readonly startedAt: string;
  readonly version: string;
}

export interface BackendHealthItem {
  readonly id: string;
  readonly name: string;
  readonly available: boolean;
  readonly detail: string;
}

export interface GatewayStatusSnapshot {
  readonly version: string;
  readonly platform: Platform;
  readonly hostname: string;
  readonly approvalMode: ApprovalMode;
  readonly daemonConnected: boolean;
  readonly stateDir: string;
  readonly totalTools: number;
  readonly enabledTools: number;
  readonly externalServers: ReadonlyArray<{
    readonly id: PackId;
    readonly title: string;
    readonly enabled: boolean;
    readonly state: PackRuntimeState;
    readonly toolCount: number;
    readonly lastSyncedAt?: string;
  }>;
  readonly activeLeases: readonly PackLease[];
  readonly pendingApprovalsCount: number;
  readonly capabilities: readonly BackendHealthItem[];
  readonly t3Runtime?: T3RuntimeSummary;
}
