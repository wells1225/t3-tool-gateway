/**
 * Pure, fail-closed policy evaluation and the strict policy-file parser.
 *
 * Two promises hold everywhere in this file:
 * - A broken policy never widens access: anything unparseable or malformed
 *   becomes a policy marked `corrupt`, and a corrupt policy denies every call.
 * - Evaluation never fails open: any unexpected state or exception is a deny.
 */
import {
  DEFAULT_APPROVAL_TIMEOUT_MS,
  DEFAULT_DAEMON_PORT,
  DEFAULT_PACK_LEASE_MS,
  DEFAULT_PRIVATE_APPS,
  HARD_GUARD_PATH_PATTERNS,
  MAX_APPROVAL_TIMEOUT_MS,
  MAX_PACK_LEASE_MS,
  MIN_APPROVAL_TIMEOUT_MS,
} from '../contracts/limits.ts';
import { RISK_ORDER, compareRisk, isApprovalMode, isRiskTier } from '../contracts/types.ts';
import type {
  LeaseId,
  PackLease,
  PolicyConfig,
  PolicyEvalInput,
  PolicyRule,
  PolicyVerdict,
  RiskTier,
} from '../contracts/types.ts';

export const MIN_PACK_LEASE_MS = 60_000;

type Effect = 'allow' | 'ask' | 'deny';

const MAX_LIST_ENTRIES = 1000;
const MAX_RULES = 1000;
const MAX_STRING_CHARS = 1024;
const MAX_SCAN_DEPTH = 12;
const MAX_SCAN_NODES = 5000;

const TOP_LEVEL_KEYS: ReadonlySet<string> = new Set([
  'version',
  'approvalMode',
  'approvalTimeoutMs',
  'defaultPackLeaseMs',
  'privateApps',
  'disabledPacks',
  'disabledTools',
  'riskPrompts',
  'rules',
]);
const RULE_KEYS: ReadonlySet<string> = new Set([
  'id',
  'effect',
  'scope',
  'projectPath',
  'packId',
  'toolId',
  'riskAtLeast',
  'reason',
]);

/** Argument names that name an app, window or process, in lower case. */
const TARGET_ARG_KEYS: ReadonlySet<string> = new Set([
  'app',
  'appname',
  'application',
  'targetapp',
  'process',
  'processname',
  'bundleid',
  'exe',
  'executable',
  'window',
  'windowtitle',
  'titlecontains',
  'targetwindow',
  'filter',
]);
/** Packs that act on whatever is on screen: every string argument is checked for private apps. */
const SCREEN_ACTING_PACKS: ReadonlySet<string> = new Set(['window', 'desktop', 'screen']);

/**
 * Bare file names the hard guard always blocks, wherever they live. `limits.ts`
 * lists the gateway's own state files only under their directory.
 */
const EXTRA_GUARD_PATTERNS: readonly string[] = ['auth.token', 'owner.token', 'policy.json'];

/**
 * Loopback names of the gateway's own dashboard. With a gateway port after
 * them they are a hard-guard hit: a tool call must never reach the page that
 * approves tool calls.
 */
const GATEWAY_LOOPBACK_HOSTS: readonly string[] = ['127.0.0.1', 'localhost', '[::1]'];
const INVALID_GATEWAY_PORT = '<gateway port that is not a valid port>';

const INVISIBLE_CHARS_RE = /[­؜​-‏‪-‮⁠-⁩﻿]/g;
const UNSCANNABLE_ARGS = '<arguments that cannot be scanned>';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!isRecord(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isEffect(value: unknown): value is Effect {
  return value === 'allow' || value === 'ask' || value === 'deny';
}

// --- Defaults, parsing, serializing ----------------------------------------

export function defaultPolicyConfig(): PolicyConfig {
  return {
    version: 1,
    approvalMode: 'risk-tiered',
    approvalTimeoutMs: DEFAULT_APPROVAL_TIMEOUT_MS,
    defaultPackLeaseMs: DEFAULT_PACK_LEASE_MS,
    privateApps: [...DEFAULT_PRIVATE_APPS],
    disabledPacks: [],
    disabledTools: [],
    riskPrompts: {
      'read-only': 'allow',
      'screen-read': 'allow',
      write: 'ask',
      'screen-record': 'ask',
      'input-control': 'ask',
      destructive: 'ask',
    },
    rules: [],
  };
}

class PolicyParseError extends Error {}

function fail(message: string): never {
  throw new PolicyParseError(message);
}

function parseStringList(value: unknown, field: string): string[] {
  if (!Array.isArray(value) || value.length > MAX_LIST_ENTRIES) fail(`${field} must be a list`);
  const out: string[] = [];
  for (const item of value as unknown[]) {
    if (typeof item !== 'string' || item.length > MAX_STRING_CHARS) fail(`${field} entries must be strings`);
    const trimmed = item.trim();
    if (trimmed.length > 0) out.push(trimmed);
  }
  return out;
}

function parseBoundedNumber(value: unknown, field: string, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) fail(`${field} must be a finite number`);
  return Math.min(max, Math.max(min, Math.round(value)));
}

function parseOptionalString(value: unknown, field: string): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || value.trim().length === 0 || value.length > MAX_STRING_CHARS) {
    fail(`${field} must be a non-empty string`);
  }
  return value.trim();
}

function parseRule(value: unknown): PolicyRule {
  if (!isPlainObject(value)) fail('rule must be an object');
  // An unknown key is refused: a mistyped `toolId` would turn a narrow allow into a broad one.
  for (const key of Object.keys(value)) {
    if (!RULE_KEYS.has(key)) fail(`unknown rule field: ${key}`);
  }
  const id = parseOptionalString(value['id'], 'rule.id');
  if (id === undefined) fail('rule.id is required');
  const effect = value['effect'];
  if (!isEffect(effect)) fail('rule.effect is invalid');
  const scope = value['scope'];
  if (scope !== 'project' && scope !== 'global') fail('rule.scope is invalid');
  const projectPath = parseOptionalString(value['projectPath'], 'rule.projectPath');
  if (scope === 'project' && projectPath === undefined) fail('a project rule needs projectPath');
  if (scope === 'global' && projectPath !== undefined) fail('a global rule cannot have projectPath');
  const packId = parseOptionalString(value['packId'], 'rule.packId');
  const toolId = parseOptionalString(value['toolId'], 'rule.toolId');
  const riskAtLeast = value['riskAtLeast'];
  if (riskAtLeast !== undefined && !isRiskTier(riskAtLeast)) fail('rule.riskAtLeast is invalid');
  const reason = parseOptionalString(value['reason'], 'rule.reason');
  return {
    id,
    effect,
    scope,
    ...(projectPath !== undefined ? { projectPath } : {}),
    ...(packId !== undefined ? { packId } : {}),
    ...(toolId !== undefined ? { toolId } : {}),
    ...(riskAtLeast !== undefined ? { riskAtLeast } : {}),
    ...(reason !== undefined ? { reason } : {}),
  };
}

function parseRiskPrompts(value: unknown, defaults: PolicyConfig['riskPrompts']): PolicyConfig['riskPrompts'] {
  if (!isPlainObject(value)) fail('riskPrompts must be an object');
  for (const key of Object.keys(value)) {
    if (!isRiskTier(key)) fail(`unknown risk tier: ${key}`);
  }
  const pick = (tier: RiskTier): Effect => {
    const raw = value[tier];
    if (raw === undefined) return defaults[tier];
    if (!isEffect(raw)) fail(`riskPrompts.${tier} is invalid`);
    return raw;
  };
  return {
    'read-only': pick('read-only'),
    'screen-read': pick('screen-read'),
    write: pick('write'),
    'screen-record': pick('screen-record'),
    'input-control': pick('input-control'),
    destructive: pick('destructive'),
  };
}

function parseStrict(rawJson: string): PolicyConfig {
  const parsed: unknown = JSON.parse(rawJson);
  if (!isPlainObject(parsed)) fail('policy must be an object');
  for (const key of Object.keys(parsed)) {
    if (!TOP_LEVEL_KEYS.has(key)) fail(`unknown policy field: ${key}`);
  }
  if (parsed['version'] !== 1) fail('unsupported policy version');
  const defaults = defaultPolicyConfig();

  // A missing field takes its safe default. A field that is present but
  // malformed fails the whole file: it is never dropped or repaired.
  const approvalMode = parsed['approvalMode'] === undefined ? defaults.approvalMode : parsed['approvalMode'];
  if (!isApprovalMode(approvalMode)) fail('approvalMode is invalid');
  const rawRules = parsed['rules'];
  if (rawRules !== undefined && (!Array.isArray(rawRules) || rawRules.length > MAX_RULES)) {
    fail('rules must be a list');
  }
  return {
    version: 1,
    approvalMode,
    approvalTimeoutMs:
      parsed['approvalTimeoutMs'] === undefined
        ? defaults.approvalTimeoutMs
        : parseBoundedNumber(parsed['approvalTimeoutMs'], 'approvalTimeoutMs', MIN_APPROVAL_TIMEOUT_MS, MAX_APPROVAL_TIMEOUT_MS),
    defaultPackLeaseMs:
      parsed['defaultPackLeaseMs'] === undefined
        ? defaults.defaultPackLeaseMs
        : parseBoundedNumber(parsed['defaultPackLeaseMs'], 'defaultPackLeaseMs', MIN_PACK_LEASE_MS, MAX_PACK_LEASE_MS),
    privateApps:
      parsed['privateApps'] === undefined ? defaults.privateApps : parseStringList(parsed['privateApps'], 'privateApps'),
    disabledPacks:
      parsed['disabledPacks'] === undefined ? [] : parseStringList(parsed['disabledPacks'], 'disabledPacks'),
    disabledTools:
      parsed['disabledTools'] === undefined ? [] : parseStringList(parsed['disabledTools'], 'disabledTools'),
    riskPrompts:
      parsed['riskPrompts'] === undefined
        ? defaults.riskPrompts
        : parseRiskPrompts(parsed['riskPrompts'], defaults.riskPrompts),
    rules: rawRules === undefined ? [] : (rawRules as unknown[]).map(parseRule),
  };
}

/**
 * Parse the policy file. `null` means the file does not exist yet, which
 * yields the defaults. Anything else that is not a fully valid version-1
 * policy yields the defaults marked `corrupt`, which denies every tool call.
 */
export function parsePolicyConfig(rawJson: string | null): PolicyConfig {
  if (rawJson === null) return defaultPolicyConfig();
  try {
    if (typeof rawJson !== 'string') fail('policy must be JSON text');
    return parseStrict(rawJson);
  } catch {
    return { ...defaultPolicyConfig(), corrupt: true };
  }
}

/** JSON for the policy file. The in-memory `corrupt` flag is never written. */
export function serializePolicyConfig(policy: PolicyConfig): string {
  const clean = {
    version: 1,
    approvalMode: policy.approvalMode,
    approvalTimeoutMs: policy.approvalTimeoutMs,
    defaultPackLeaseMs: policy.defaultPackLeaseMs,
    privateApps: [...policy.privateApps],
    disabledPacks: [...policy.disabledPacks],
    disabledTools: [...policy.disabledTools],
    riskPrompts: Object.fromEntries(RISK_ORDER.map((tier) => [tier, policy.riskPrompts[tier]])),
    rules: policy.rules.map((rule) => ({
      id: rule.id,
      effect: rule.effect,
      scope: rule.scope,
      ...(rule.projectPath !== undefined ? { projectPath: rule.projectPath } : {}),
      ...(rule.packId !== undefined ? { packId: rule.packId } : {}),
      ...(rule.toolId !== undefined ? { toolId: rule.toolId } : {}),
      ...(rule.riskAtLeast !== undefined ? { riskAtLeast: rule.riskAtLeast } : {}),
      ...(rule.reason !== undefined ? { reason: rule.reason } : {}),
    })),
  };
  return `${JSON.stringify(clean, null, 2)}\n`;
}

// --- Hard guards -----------------------------------------------------------

function normalizeAppText(text: string): string {
  return text.normalize('NFKC').replace(INVISIBLE_CHARS_RE, '').toLowerCase().replace(/\s+/g, ' ').trim();
}

function squash(text: string): string {
  return text.replace(/[^\p{L}\p{N}]+/gu, '');
}

/**
 * True when `value` names a private app: a case-insensitive substring match
 * against each non-empty trimmed entry. Hidden characters, odd spacing and
 * separator variants ("KeychainAccess", "proton-pass") do not escape it.
 */
export function isPrivateAppMatch(value: string, privateApps: readonly string[]): boolean {
  if (typeof value !== 'string' || !Array.isArray(privateApps)) return false;
  const haystack = normalizeAppText(value);
  if (haystack.length === 0) return false;
  const squashedHaystack = squash(haystack);
  for (const entry of privateApps) {
    if (typeof entry !== 'string') continue;
    const needle = normalizeAppText(entry);
    if (needle.length === 0) continue;
    if (haystack.includes(needle)) return true;
    const squashedNeedle = squash(needle);
    if (squashedNeedle.length >= 4 && squashedHaystack.includes(squashedNeedle)) return true;
  }
  return false;
}

interface ScannedString {
  readonly text: string;
  /** True when the string sits under an argument that names an app, window or process. */
  readonly isTarget: boolean;
}

/**
 * Collect every string (keys and values) in a JSON-like argument object.
 * Returns `null` when the arguments cannot be scanned completely: too deep,
 * too large, cyclic, or holding a non-JSON value. Callers must treat `null`
 * as a guard hit, never as "nothing found".
 */
function collectStrings(args: unknown): ScannedString[] | null {
  const found: ScannedString[] = [];
  const ancestors = new Set<object>();
  let nodes = 0;

  const walk = (value: unknown, depth: number, isTarget: boolean): boolean => {
    if (typeof value === 'string') {
      found.push({ text: value, isTarget });
      return true;
    }
    if (value === null || value === undefined || typeof value === 'number' || typeof value === 'boolean') {
      return true;
    }
    if (typeof value !== 'object') return false;
    nodes += 1;
    if (nodes > MAX_SCAN_NODES || depth > MAX_SCAN_DEPTH || ancestors.has(value)) return false;
    ancestors.add(value);
    try {
      if (Array.isArray(value)) {
        for (const item of value as unknown[]) {
          if (!walk(item, depth + 1, isTarget)) return false;
        }
        return true;
      }
      if (!isPlainObject(value)) return false;
      for (const key of Object.keys(value)) {
        nodes += 1;
        if (nodes > MAX_SCAN_NODES) return false;
        found.push({ text: key, isTarget: false });
        const childIsTarget = isTarget || TARGET_ARG_KEYS.has(key.toLowerCase());
        if (!walk(value[key], depth + 1, childIsTarget)) return false;
      }
      return true;
    } finally {
      ancestors.delete(value);
    }
  };

  try {
    return walk(args, 0, false) ? found : null;
  } catch {
    return null; // e.g. a getter that throws: unreadable is unscannable
  }
}

function normalizeGuardPattern(pattern: string): string {
  return pattern.replace(/\\/g, '/').toLowerCase();
}

const GUARD_PATTERNS: readonly string[] = Array.from(
  new Set([...HARD_GUARD_PATH_PATTERNS, ...EXTRA_GUARD_PATTERNS].map(normalizeGuardPattern)),
);

/**
 * Lower-case, forward-slash form of a string for path matching. Whitespace
 * and quotes become separators and the result is wrapped in slashes, so
 * `~/.ssh`, `.ssh/config` and `cat ~/.ssh ` all contain `/.ssh/`.
 */
function normalizePathText(text: string): string {
  let out = `/${text
    .normalize('NFKC')
    .replace(INVISIBLE_CHARS_RE, '')
    .toLowerCase()
    .replace(/\\/g, '/')
    .replace(/[\s"'`]+/g, '/')}/`;
  for (let round = 0; round < 4; round += 1) {
    const next = out.replace(/\/\.(?=\/)/g, '').replace(/\/{2,}/g, '/');
    if (next === out) break;
    out = next;
  }
  return out;
}

function percentDecode(text: string): string {
  return text.replace(/%([0-9a-f]{2})/gi, (_match, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
}

function matchGuardPattern(text: string): string | null {
  const candidates = text.includes('%') ? [text, percentDecode(text)] : [text];
  for (const candidate of candidates) {
    const normalized = normalizePathText(candidate);
    for (const pattern of GUARD_PATTERNS) {
      if (normalized.includes(pattern)) return pattern;
    }
  }
  return null;
}

/**
 * Scan every string in `args` for a protected path (`.env`, key files,
 * `~/.ssh`, `~/.aws`, the gateway's own token and policy files, ...).
 * Returns the matched pattern, or `null` when nothing matched. Arguments
 * that cannot be scanned completely count as a match.
 */
export function containsHardGuardPath(args: Readonly<Record<string, unknown>>): string | null {
  const strings = collectStrings(args);
  if (strings === null) return UNSCANNABLE_ARGS;
  for (const item of strings) {
    const hit = matchGuardPattern(item.text);
    if (hit !== null) return hit;
  }
  return null;
}

function isValidPort(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 65535;
}

/** The ports the dashboard may be on: the default one always, plus the live one when it is known. */
function gatewayPorts(gatewayPort: number | undefined): readonly number[] {
  return gatewayPort === undefined || gatewayPort === DEFAULT_DAEMON_PORT
    ? [DEFAULT_DAEMON_PORT]
    : [DEFAULT_DAEMON_PORT, gatewayPort];
}

/**
 * Find `<loopback host>:<gateway port>` anywhere in `text`, with or without a
 * scheme, a path or surrounding words. The port must end there: `:479201` is
 * another port. Matching more than a real URL is the safe side for a deny.
 */
function matchGatewayAddress(text: string, ports: readonly number[]): string | null {
  const candidates = text.includes('%') ? [text, percentDecode(text)] : [text];
  for (const candidate of candidates) {
    const normalized = candidate.normalize('NFKC').replace(INVISIBLE_CHARS_RE, '').toLowerCase();
    for (const host of GATEWAY_LOOPBACK_HOSTS) {
      for (const port of ports) {
        const address = `${host}:${port}`;
        for (let at = normalized.indexOf(address); at !== -1; at = normalized.indexOf(address, at + 1)) {
          const next = normalized.charAt(at + address.length);
          if (next === '' || next < '0' || next > '9') return address;
        }
      }
    }
  }
  return null;
}

/**
 * Scan every string in `args` for a loopback address of the gateway's own
 * dashboard: `127.0.0.1`, `localhost` or `[::1]` followed by the default
 * daemon port or by `gatewayPort`. Returns the matched address, or `null`
 * when nothing matched. Arguments that cannot be scanned completely, and a
 * `gatewayPort` that is not a port, count as a match.
 */
export function containsGatewayDashboardUrl(args: Readonly<Record<string, unknown>>, gatewayPort?: number): string | null {
  if (gatewayPort !== undefined && !isValidPort(gatewayPort)) return INVALID_GATEWAY_PORT;
  const strings = collectStrings(args);
  if (strings === null) return UNSCANNABLE_ARGS;
  const ports = gatewayPorts(gatewayPort);
  for (const item of strings) {
    const hit = matchGatewayAddress(item.text, ports);
    if (hit !== null) return hit;
  }
  return null;
}

// --- Evaluation ------------------------------------------------------------

function deny(code: Extract<PolicyVerdict, { kind: 'deny' }>['code'], reason: string, matchedRuleId?: string): PolicyVerdict {
  return { kind: 'deny', code, reason, ...(matchedRuleId !== undefined ? { matchedRuleId } : {}) };
}

function ask(risk: RiskTier, reason: string, matchedRuleId?: string, leaseCanCover: boolean = true): PolicyVerdict {
  return {
    kind: 'ask',
    reason,
    risk,
    ...(matchedRuleId !== undefined ? { matchedRuleId } : {}),
    // A lease never covers a destructive call by default, and never a call an
    // explicit ask rule decides, so offer "once" there.
    suggestedScope: risk === 'destructive' || !leaseCanCover ? 'once' : 'pack-lease',
  };
}

function sameId(a: string, b: string): boolean {
  return a.trim().toLowerCase() === b.trim().toLowerCase();
}

interface NormalizedPath {
  readonly path: string;
  readonly hadDotDot: boolean;
}

function normalizeProjectPath(raw: string): NormalizedPath | null {
  const text = raw.trim().replace(/\\/g, '/');
  if (text.length === 0) return null;
  const segments: string[] = [];
  let hadDotDot = false;
  for (const segment of text.split('/')) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') {
      hadDotDot = true;
      segments.pop();
      continue;
    }
    segments.push(segment);
  }
  const joined = `${text.startsWith('/') ? '/' : ''}${segments.join('/')}`;
  if (joined.length === 0) return null;
  // The drive letter's case carries no meaning on Windows.
  const path = joined.replace(/^[A-Za-z]:/, (drive) => drive.toLowerCase());
  return { path, hadDotDot };
}

function isWithin(child: string, parent: string): boolean {
  if (child === parent) return true;
  return child.startsWith(parent.endsWith('/') ? parent : `${parent}/`);
}

/**
 * Does `rule` apply to this call? Deny and ask rules match loosely (case
 * and `..` are folded away) because matching more is the safe side for
 * them. Allow rules match exactly, and never on a project path with `..`.
 */
function ruleApplies(rule: PolicyRule, tool: PolicyEvalInput['tool'], projectPath: string | undefined): boolean {
  const loose = rule.effect !== 'allow';
  if (rule.scope === 'project') {
    if (typeof rule.projectPath !== 'string' || typeof projectPath !== 'string') return false;
    const rulePath = normalizeProjectPath(rule.projectPath);
    const callPath = normalizeProjectPath(projectPath);
    if (rulePath === null || callPath === null) return false;
    if (loose) {
      if (!isWithin(callPath.path.toLowerCase(), rulePath.path.toLowerCase())) return false;
    } else if (callPath.hadDotDot || rulePath.hadDotDot || !isWithin(callPath.path, rulePath.path)) {
      return false;
    }
  }
  if (rule.packId !== undefined) {
    if (loose ? !sameId(rule.packId, tool.packId) : rule.packId !== tool.packId) return false;
  }
  if (rule.toolId !== undefined) {
    if (loose ? !sameId(rule.toolId, tool.id) : rule.toolId !== tool.id) return false;
  }
  if (rule.riskAtLeast !== undefined && compareRisk(tool.risk, rule.riskAtLeast) < 0) return false;
  return true;
}

function assertRuleShape(rule: unknown): asserts rule is PolicyRule {
  if (
    !isRecord(rule) ||
    typeof rule['id'] !== 'string' ||
    !isEffect(rule['effect']) ||
    (rule['scope'] !== 'project' && rule['scope'] !== 'global') ||
    (rule['packId'] !== undefined && typeof rule['packId'] !== 'string') ||
    (rule['toolId'] !== undefined && typeof rule['toolId'] !== 'string') ||
    (rule['riskAtLeast'] !== undefined && !isRiskTier(rule['riskAtLeast']))
  ) {
    throw new Error('malformed policy rule');
  }
}

function findActiveLease(leases: readonly PackLease[], tool: PolicyEvalInput['tool'], nowMs: number): PackLease | null {
  for (const lease of leases as readonly unknown[]) {
    if (!isRecord(lease)) continue;
    const { id, packId, maxRisk, expiresAt } = lease;
    if (typeof id !== 'string' || id.length === 0) continue;
    if (typeof packId !== 'string' || packId !== tool.packId) continue;
    if (!isRiskTier(maxRisk)) continue;
    if (typeof expiresAt !== 'string') continue;
    const expiresMs = Date.parse(expiresAt);
    if (!Number.isFinite(expiresMs) || !(expiresMs > nowMs)) continue;
    if (compareRisk(tool.risk, maxRisk) > 0) continue;
    // Stated on its own line on purpose: only a lease granted for destructive covers destructive.
    if (tool.risk === 'destructive' && maxRisk !== 'destructive') continue;
    return lease as unknown as PackLease;
  }
  return null;
}

function strictest(rules: readonly PolicyRule[]): PolicyRule | null {
  const rank: Record<Effect, number> = { deny: 2, ask: 1, allow: 0 };
  let best: PolicyRule | null = null;
  for (const rule of rules) {
    if (best === null || rank[rule.effect] > rank[best.effect]) best = rule;
  }
  return best;
}

function evaluate(policy: PolicyConfig, input: PolicyEvalInput): PolicyVerdict {
  // --- Shape checks: anything unexpected is a deny, before any rule is read.
  if (!isRecord(input) || !isRecord(input.tool)) return deny('GUARD_ERROR', 'Malformed policy input');
  const tool = input.tool;
  if (typeof tool.id !== 'string' || tool.id.length === 0 || typeof tool.packId !== 'string' || tool.packId.length === 0) {
    return deny('GUARD_ERROR', 'Tool descriptor has no id or pack');
  }
  if (!isRiskTier(tool.risk)) return deny('GUARD_ERROR', 'Tool descriptor has an unknown risk tier');
  if (!isPlainObject(input.args)) return deny('GUARD_ERROR', 'Tool arguments must be an object');
  if (!Array.isArray(input.activeLeases)) return deny('GUARD_ERROR', 'Active leases must be a list');
  if (input.projectPath !== undefined && typeof input.projectPath !== 'string') {
    return deny('GUARD_ERROR', 'Project path must be a string');
  }
  if (input.gatewayPort !== undefined && !isValidPort(input.gatewayPort)) {
    return deny('GUARD_ERROR', 'Gateway port must be a whole number from 1 to 65535');
  }
  const nowMs = input.nowMs === undefined ? Date.now() : input.nowMs;
  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs)) return deny('GUARD_ERROR', 'Clock value is not a number');

  // --- 1. Corrupt policy.
  if (!isRecord(policy)) return deny('POLICY_CORRUPT', 'Policy is missing; every tool call is denied');
  if (policy.corrupt !== undefined && policy.corrupt !== false) {
    return deny('POLICY_CORRUPT', 'Policy file is corrupt; every tool call is denied until it is repaired');
  }
  if (
    policy.version !== 1 ||
    !isApprovalMode(policy.approvalMode) ||
    !Array.isArray(policy.rules) ||
    !Array.isArray(policy.disabledPacks) ||
    !Array.isArray(policy.disabledTools) ||
    !Array.isArray(policy.privateApps) ||
    !policy.privateApps.every((entry) => typeof entry === 'string') ||
    !isRecord(policy.riskPrompts)
  ) {
    return deny('POLICY_CORRUPT', 'Policy is malformed; every tool call is denied until it is repaired');
  }

  // --- 2. Disabled pack or tool.
  const packOfId = tool.id.split('.')[0] ?? '';
  for (const entry of policy.disabledPacks as readonly unknown[]) {
    if (typeof entry !== 'string') return deny('POLICY_CORRUPT', 'Policy is malformed (disabledPacks)');
    if (sameId(entry, tool.packId) || sameId(entry, packOfId)) {
      return deny('PACK_DISABLED', `Pack "${tool.packId}" is disabled in policy`);
    }
  }
  for (const entry of policy.disabledTools as readonly unknown[]) {
    if (typeof entry !== 'string') return deny('POLICY_CORRUPT', 'Policy is malformed (disabledTools)');
    if (sameId(entry, tool.id)) return deny('PACK_DISABLED', `Tool "${tool.id}" is disabled in policy`);
  }

  // --- 3. Built-in hard guards. Nothing below this block can override them.
  const strings = collectStrings(input.args);
  if (strings === null) {
    return deny('HARD_GUARD', 'Arguments cannot be scanned completely (too deep, cyclic or not plain JSON)');
  }
  const checkEveryString =
    SCREEN_ACTING_PACKS.has(tool.packId.toLowerCase()) || SCREEN_ACTING_PACKS.has(packOfId.toLowerCase());
  for (const item of strings) {
    if ((checkEveryString || item.isTarget) && isPrivateAppMatch(item.text, policy.privateApps)) {
      return deny('HARD_GUARD', 'Target names a private app (password or credential manager)');
    }
  }
  for (const item of strings) {
    const pattern = matchGuardPattern(item.text);
    if (pattern !== null) return deny('HARD_GUARD', `Arguments reference a protected path (${pattern})`);
  }
  // The gateway's own dashboard: no mode, rule or lease lets a tool call reach it.
  const dashboardPorts = gatewayPorts(input.gatewayPort);
  for (const item of strings) {
    const address = matchGatewayAddress(item.text, dashboardPorts);
    if (address !== null) return deny('HARD_GUARD', `Arguments reference the gateway's own dashboard (${address})`);
  }

  // --- 4. Explicit deny rules. No lease and no approval switch overrides them.
  const applicable: PolicyRule[] = [];
  for (const rule of policy.rules as readonly unknown[]) {
    assertRuleShape(rule);
    if (!ruleApplies(rule, tool, input.projectPath)) continue;
    if (rule.effect === 'deny') {
      return deny('EXPLICIT_DENY', rule.reason ?? `Denied by policy rule "${rule.id}"`, rule.id);
    }
    applicable.push(rule);
  }

  // --- 4b. A risk tier set to deny, in every approval mode. Like a deny rule,
  // no lease, allow rule or approval switch reopens it.
  if ((policy.riskPrompts as Record<string, unknown>)[tool.risk] === 'deny') {
    return deny('CRITICAL_DENY', `Risk tier "${tool.risk}" is set to deny in policy`);
  }

  // --- 5. The rule that decides this call: project rules first, then global
  // ones, strictest first. When it is an ask rule the owner wrote it for this
  // call, so it asks every time: a pack lease does not skip it.
  const chosen =
    strictest(applicable.filter((rule) => rule.scope === 'project')) ??
    strictest(applicable.filter((rule) => rule.scope === 'global'));
  if (chosen !== null && chosen.effect !== 'allow') {
    if (chosen.effect !== 'ask') return deny('GUARD_ERROR', 'Policy rule has an unknown effect');
    return ask(tool.risk, chosen.reason ?? `Policy rule "${chosen.id}" requires approval`, chosen.id, false);
  }

  // --- 6. Active pack lease.
  const lease = findActiveLease(input.activeLeases, tool, nowMs);
  if (lease !== null) {
    return {
      kind: 'allow',
      reason: `Allowed by active pack lease for "${tool.packId}" (up to ${lease.maxRisk})`,
      viaLeaseId: lease.id as LeaseId,
    };
  }

  // --- 6b. Allow rules.
  if (chosen !== null) {
    if (tool.risk === 'destructive' && policy.approvalMode !== 'auto-allow-guarded') {
      return ask(tool.risk, `Rule "${chosen.id}" allows this tool, but destructive calls always need approval`, chosen.id);
    }
    return { kind: 'allow', reason: chosen.reason ?? `Allowed by policy rule "${chosen.id}"`, matchedRuleId: chosen.id };
  }

  // --- 7. The approval switch.
  if (policy.approvalMode === 'auto-allow-guarded') {
    return { kind: 'allow', reason: 'Allowed by approval switch (auto-allow-guarded; hard guards passed)' };
  }
  if (policy.approvalMode === 'strict-prompt') {
    if (tool.risk === 'read-only') return { kind: 'allow', reason: 'Read-only tool (strict-prompt mode)' };
    return ask(tool.risk, `Strict-prompt mode asks for every ${tool.risk} tool call`);
  }
  if (policy.approvalMode === 'risk-tiered') {
    // A tier set to deny never gets here: step 4b refused it.
    const prompt: unknown = (policy.riskPrompts as Record<string, unknown>)[tool.risk];
    if (prompt === 'ask') return ask(tool.risk, `Risk tier "${tool.risk}" requires approval`);
    if (prompt === 'allow') return { kind: 'allow', reason: `Risk tier "${tool.risk}" is allowed by policy` };
    return deny('GUARD_ERROR', `Risk tier "${tool.risk}" has no valid prompt setting`);
  }
  return deny('GUARD_ERROR', 'Unknown approval mode');
}

/**
 * Decide one tool call. Order of precedence:
 * corrupt policy, disabled pack or tool, hard guards (private apps,
 * protected paths and the gateway's own dashboard), explicit deny rules, a
 * risk tier set to deny, an explicit ask rule that decides the call (project
 * before global), active pack lease, allow rules, then the approval switch.
 * Any exception on the way is a `GUARD_ERROR` deny.
 */
export function evaluateToolCall(policy: PolicyConfig, input: PolicyEvalInput): PolicyVerdict {
  try {
    const verdict = evaluate(policy, input);
    if (verdict.kind === 'allow' || verdict.kind === 'ask' || verdict.kind === 'deny') return verdict;
    return deny('GUARD_ERROR', 'Policy evaluation produced no verdict');
  } catch {
    return deny('GUARD_ERROR', 'Policy evaluation failed; the call is denied');
  }
}
