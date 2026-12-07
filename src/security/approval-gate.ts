/**
 * In-memory state machine for live approval requests and timed pack leases.
 *
 * A request is `pending` exactly once. It leaves that state through one of
 * four doors: approved, denied (by the user, or cancelled because its caller
 * went away), expired (timeout) or denied by an emergency stop or disposal.
 * Every door other than an explicit approval is a refusal, and no door can
 * be used twice.
 */
import { randomBytes } from 'node:crypto';
import {
  DEFAULT_APPROVAL_TIMEOUT_MS,
  DEFAULT_PACK_LEASE_MS,
  MAX_APPROVAL_TIMEOUT_MS,
  MAX_AUDIT_RETAINED_EVENTS,
  MAX_CONCURRENT_PENDING_APPROVALS,
  MAX_PACK_LEASE_MS,
  MIN_APPROVAL_TIMEOUT_MS,
} from '../contracts/limits.ts';
import { compareRisk, isRiskTier } from '../contracts/types.ts';
import type {
  ApprovalRecord,
  ApprovalRequestId,
  ApprovalSummaryArgs,
  LeaseId,
  PackId,
  PackLease,
  RiskTier,
  ToolId,
} from '../contracts/types.ts';
import { MIN_PACK_LEASE_MS } from './policy-engine.ts';

export type ApprovalGateEvent =
  | { readonly type: 'approval-created'; readonly record: ApprovalRecord }
  | { readonly type: 'approval-resolved'; readonly record: ApprovalRecord }
  | { readonly type: 'lease-granted'; readonly lease: PackLease }
  | { readonly type: 'lease-revoked'; readonly lease: PackLease; readonly reason: string }
  | {
      readonly type: 'emergency-stop';
      readonly reason: string;
      readonly deniedCount: number;
      readonly revokedLeasesCount: number;
    };

export interface ApprovalGateOptions {
  readonly defaultTimeoutMs?: number;
  readonly defaultLeaseMs?: number;
  readonly maxPending?: number;
  readonly now?: () => number;
}

export interface ApprovalRequestParams {
  readonly toolId: ToolId;
  readonly packId: PackId;
  readonly risk: RiskTier;
  readonly reason: string;
  readonly summaryArgs: ApprovalSummaryArgs;
  readonly clientSessionId: string;
  readonly timeoutMs?: number;
}

export type ApprovalDecision =
  | { readonly action: 'approve-once' }
  | { readonly action: 'approve-pack-lease'; readonly leaseDurationMs?: number; readonly maxRisk?: RiskTier }
  | { readonly action: 'deny'; readonly reason?: string };

export type ApprovalDecisionResult =
  | { readonly ok: true; readonly record: ApprovalRecord; readonly lease?: PackLease }
  | { readonly ok: false; readonly error: string };

type PendingRecord = Extract<ApprovalRecord, { status: 'pending' }>;

interface PendingEntry {
  readonly record: PendingRecord;
  readonly expiresAtMs: number;
  readonly resolve: (record: ApprovalRecord) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

const ALREADY_RESOLVED = 'Approval already resolved or expired';
const MAX_REASON_CHARS = 500;
/** The highest risk a lease covers unless `destructive` is asked for by name. */
const HIGHEST_IMPLICIT_LEASE_RISK: RiskTier = 'input-control';

function clampFinite(value: unknown, fallback: number, min: number, max: number): number {
  const picked = typeof value === 'number' && Number.isFinite(value) ? value : fallback;
  return Math.min(max, Math.max(min, Math.round(picked)));
}

function cleanReason(value: unknown, fallback: string): string {
  if (typeof value !== 'string') return fallback;
  const trimmed = value.trim();
  return trimmed.length === 0 ? fallback : trimmed.slice(0, MAX_REASON_CHARS);
}

export class ApprovalGate {
  readonly #defaultTimeoutMs: number;
  readonly #defaultLeaseMs: number;
  readonly #maxPending: number;
  readonly #now: () => number;
  readonly #pending = new Map<ApprovalRequestId, PendingEntry>();
  readonly #leases = new Map<LeaseId, PackLease>();
  readonly #listeners = new Set<(event: ApprovalGateEvent) => void>();
  #recent: ApprovalRecord[] = [];
  #disposed = false;

  constructor(options: ApprovalGateOptions = {}) {
    this.#defaultTimeoutMs = clampFinite(
      options.defaultTimeoutMs,
      DEFAULT_APPROVAL_TIMEOUT_MS,
      MIN_APPROVAL_TIMEOUT_MS,
      MAX_APPROVAL_TIMEOUT_MS,
    );
    this.#defaultLeaseMs = clampFinite(options.defaultLeaseMs, DEFAULT_PACK_LEASE_MS, MIN_PACK_LEASE_MS, MAX_PACK_LEASE_MS);
    // The cap can be lowered, never raised above the contract limit.
    this.#maxPending = clampFinite(options.maxPending, MAX_CONCURRENT_PENDING_APPROVALS, 0, MAX_CONCURRENT_PENDING_APPROVALS);
    const clock = options.now;
    this.#now = typeof clock === 'function' ? clock : Date.now;
  }

  /** Register a listener for gate events (for the SSE stream). Returns the unsubscribe function. */
  subscribe(listener: (event: ApprovalGateEvent) => void): () => void {
    if (typeof listener !== 'function') return () => {};
    this.#listeners.add(listener);
    return () => {
      this.#listeners.delete(listener);
    };
  }

  /**
   * Open an approval request. Never throws and never allows: when the queue
   * is full, the gate is disposed or the request is malformed, the returned
   * record is already `denied` and the promise is already resolved with it.
   */
  createRequest(params: ApprovalRequestParams): { record: ApprovalRecord; promise: Promise<ApprovalRecord> } {
    const nowMs = this.#clock();
    const timeoutMs = clampFinite(params.timeoutMs, this.#defaultTimeoutMs, MIN_APPROVAL_TIMEOUT_MS, MAX_APPROVAL_TIMEOUT_MS);
    const base = {
      id: `apr_${randomBytes(12).toString('hex')}` as ApprovalRequestId,
      toolId: params.toolId,
      packId: params.packId,
      // An unknown tier is recorded as the highest one; the request is refused below anyway.
      risk: isRiskTier(params.risk) ? params.risk : ('destructive' as RiskTier),
      reason: cleanReason(params.reason, 'Approval required'),
      summaryArgs: params.summaryArgs,
      clientSessionId: params.clientSessionId,
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + timeoutMs).toISOString(),
    };

    this.#expireOverdue(nowMs);
    let refusal: string | null = null;
    if (this.#disposed) refusal = 'Approval gate is shut down';
    else if (!isRiskTier(params.risk) || typeof params.toolId !== 'string' || typeof params.packId !== 'string') {
      refusal = 'Malformed approval request';
    } else if (this.#pending.size >= this.#maxPending) refusal = 'Pending approval queue full';

    if (refusal !== null) {
      const denied: ApprovalRecord = Object.freeze({
        ...base,
        status: 'denied' as const,
        decidedAt: base.createdAt,
        denialReason: refusal,
      });
      this.#remember(denied);
      this.#emit({ type: 'approval-resolved', record: denied });
      return { record: denied, promise: Promise.resolve(denied) };
    }

    const record: PendingRecord = Object.freeze({ ...base, status: 'pending' as const });
    let resolve: (record: ApprovalRecord) => void = () => {};
    const promise = new Promise<ApprovalRecord>((settle) => {
      resolve = settle;
    });
    // The timer is the hard deadline; it must not keep the process alive.
    const timer = setTimeout(() => {
      this.#expire(record.id);
    }, timeoutMs);
    if (typeof timer === 'object' && timer !== null && typeof timer.unref === 'function') timer.unref();
    this.#pending.set(record.id, { record, expiresAtMs: nowMs + timeoutMs, resolve, timer });
    this.#emit({ type: 'approval-created', record });
    return { record, promise };
  }

  /**
   * Resolve a pending request, once. A request that is unknown, already
   * resolved or past its deadline is never approved. A decision this method
   * does not recognise approves nothing and leaves the request pending.
   */
  decide(id: ApprovalRequestId, decision: ApprovalDecision): ApprovalDecisionResult {
    if (this.#disposed) return { ok: false, error: ALREADY_RESOLVED };
    const entry = this.#pending.get(id);
    if (entry === undefined) return { ok: false, error: ALREADY_RESOLVED };
    const nowMs = this.#clock();
    if (nowMs >= entry.expiresAtMs) {
      this.#expire(id);
      return { ok: false, error: ALREADY_RESOLVED };
    }
    const action: unknown = typeof decision === 'object' && decision !== null ? decision.action : undefined;
    const decidedAt = new Date(nowMs).toISOString();

    switch (action) {
      case 'approve-once': {
        const record: ApprovalRecord = Object.freeze({
          ...entry.record,
          status: 'approved' as const,
          decidedAt,
          scope: 'once' as const,
        });
        this.#settle(entry, record);
        return { ok: true, record };
      }
      case 'approve-pack-lease': {
        const choice = decision as Extract<ApprovalDecision, { action: 'approve-pack-lease' }>;
        if (choice.maxRisk !== undefined && !isRiskTier(choice.maxRisk)) {
          return { ok: false, error: 'Invalid lease risk tier' };
        }
        // Without an explicit tier the lease follows the request's risk, but it
        // never reaches destructive: that tier has to be named in the decision.
        const implicit =
          compareRisk(entry.record.risk, HIGHEST_IMPLICIT_LEASE_RISK) > 0 ? HIGHEST_IMPLICIT_LEASE_RISK : entry.record.risk;
        const maxRisk = choice.maxRisk ?? implicit;
        const lease = this.#createLease(
          entry.record.packId,
          maxRisk,
          choice.leaseDurationMs,
          `Approved with request ${entry.record.id} (${entry.record.toolId})`,
          nowMs,
        );
        const record: ApprovalRecord = Object.freeze({
          ...entry.record,
          status: 'approved' as const,
          decidedAt,
          scope: 'pack-lease' as const,
          leaseId: lease.id,
          leaseExpiresAt: lease.expiresAt,
        });
        this.#settle(entry, record);
        this.#emit({ type: 'lease-granted', lease });
        return { ok: true, record, lease };
      }
      case 'deny': {
        const choice = decision as Extract<ApprovalDecision, { action: 'deny' }>;
        const record = this.#denied(entry.record, cleanReason(choice.reason, 'Denied by user'), decidedAt);
        this.#settle(entry, record);
        return { ok: true, record };
      }
      default:
        return { ok: false, error: 'Unknown approval decision' };
    }
  }

  /**
   * Deny a pending request because nobody is waiting for its answer any more
   * (the caller disconnected). Returns `true` only when this call moved the
   * request out of `pending`. A request that is unknown, already resolved or
   * past its deadline is left as it is (the last one expires) and returns
   * `false`. Never throws and never approves.
   */
  cancelRequest(id: ApprovalRequestId, reason?: string): boolean {
    const entry = this.#pending.get(id);
    if (entry === undefined) return false;
    const nowMs = this.#clock();
    if (nowMs >= entry.expiresAtMs) {
      this.#expire(id);
      return false;
    }
    const record = this.#denied(entry.record, cleanReason(reason, 'Caller disconnected'), new Date(nowMs).toISOString());
    this.#settle(entry, record);
    return true;
  }

  /** Grant a pack lease directly. Throws on invalid input: no lease is ever created by mistake. */
  grantPackLease(packId: PackId, maxRisk: RiskTier, durationMs: number, reason: string): PackLease {
    if (this.#disposed) throw new Error('Approval gate is shut down');
    if (typeof packId !== 'string' || packId.length === 0) throw new TypeError('packId is required');
    if (!isRiskTier(maxRisk)) throw new TypeError('maxRisk is not a risk tier');
    if (typeof durationMs !== 'number' || !Number.isFinite(durationMs)) throw new TypeError('durationMs is not a number');
    const lease = this.#createLease(packId, maxRisk, durationMs, cleanReason(reason, 'Granted by user'), this.#clock());
    this.#emit({ type: 'lease-granted', lease });
    return lease;
  }

  revokeLease(id: LeaseId): boolean {
    const lease = this.#leases.get(id);
    if (lease === undefined) return false;
    this.#leases.delete(id);
    this.#emit({ type: 'lease-revoked', lease, reason: 'Revoked' });
    return true;
  }

  /**
   * Revoke every lease that is still active, for example when the approval
   * mode is tightened. Leases that had already run out are dropped as
   * `Expired` and not counted. Pending requests are not touched. Returns the
   * number of leases revoked.
   */
  revokeAllLeases(reason?: string): number {
    const why = cleanReason(reason, 'Leases revoked');
    const active = this.listActiveLeases();
    // State first, then listeners: no lease is left to honour while they run.
    for (const lease of active) this.#leases.delete(lease.id);
    for (const lease of active) this.#emit({ type: 'lease-revoked', lease, reason: why });
    return active.length;
  }

  listPending(): readonly ApprovalRecord[] {
    this.#expireOverdue(this.#clock());
    return Array.from(this.#pending.values(), (entry) => entry.record);
  }

  /** Resolved requests, newest first. */
  listRecent(limit: number = 50): readonly ApprovalRecord[] {
    const count = clampFinite(limit, 50, 0, MAX_AUDIT_RETAINED_EVENTS);
    return count === 0 ? [] : this.#recent.slice(-count).reverse();
  }

  /** Leases that are still valid now. Expired ones are dropped on the way. */
  listActiveLeases(): readonly PackLease[] {
    const nowMs = this.#clock();
    const active: PackLease[] = [];
    for (const lease of Array.from(this.#leases.values())) {
      const expiresMs = Date.parse(lease.expiresAt);
      if (Number.isFinite(expiresMs) && expiresMs > nowMs) {
        active.push(lease);
      } else {
        this.#leases.delete(lease.id);
        this.#emit({ type: 'lease-revoked', lease, reason: 'Expired' });
      }
    }
    return active;
  }

  /** Deny every pending request and revoke every lease, now. */
  emergencyStop(reason?: string): { deniedCount: number; revokedLeasesCount: number } {
    const why = cleanReason(reason, 'Emergency stop');
    const deniedCount = this.#denyAllPending(why);
    const revoked = Array.from(this.#leases.values());
    this.#leases.clear();
    for (const lease of revoked) this.#emit({ type: 'lease-revoked', lease, reason: why });
    const result = { deniedCount, revokedLeasesCount: revoked.length };
    this.#emit({ type: 'emergency-stop', reason: why, ...result });
    return result;
  }

  /** Shut the gate: pending requests are denied, leases dropped, timers cleared. Later requests are refused. */
  dispose(): void {
    if (this.#disposed) return;
    this.#disposed = true;
    this.#denyAllPending('Approval gate is shut down');
    this.#leases.clear();
    this.#listeners.clear();
  }

  /** The injected clock, or the real one when the injected clock fails or returns a non-number. */
  #clock(): number {
    try {
      const value = this.#now();
      if (typeof value === 'number' && Number.isFinite(value)) return value;
    } catch {
      // Fall through to the real clock.
    }
    return Date.now();
  }

  #createLease(packId: PackId, maxRisk: RiskTier, durationMs: unknown, reason: string, nowMs: number): PackLease {
    const duration = clampFinite(durationMs, this.#defaultLeaseMs, MIN_PACK_LEASE_MS, MAX_PACK_LEASE_MS);
    const lease: PackLease = Object.freeze({
      id: `lease_${randomBytes(12).toString('hex')}` as LeaseId,
      packId,
      maxRisk,
      grantedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + duration).toISOString(),
      reason,
    });
    this.#leases.set(lease.id, lease);
    return lease;
  }

  #denied(pending: PendingRecord, denialReason: string, decidedAt: string): ApprovalRecord {
    return Object.freeze({ ...pending, status: 'denied' as const, decidedAt, denialReason });
  }

  #denyAllPending(reason: string): number {
    const decidedAt = new Date(this.#clock()).toISOString();
    const entries = Array.from(this.#pending.values());
    for (const entry of entries) this.#settle(entry, this.#denied(entry.record, reason, decidedAt));
    return entries.length;
  }

  #expire(id: ApprovalRequestId): void {
    const entry = this.#pending.get(id);
    if (entry === undefined) return;
    const expiredAt = new Date(Math.max(this.#clock(), entry.expiresAtMs)).toISOString();
    this.#settle(entry, Object.freeze({ ...entry.record, status: 'expired' as const, expiredAt }));
  }

  #expireOverdue(nowMs: number): void {
    for (const entry of Array.from(this.#pending.values())) {
      if (nowMs >= entry.expiresAtMs) this.#expire(entry.record.id);
    }
  }

  /** The single exit from `pending`: state first, then the promise, then listeners. */
  #settle(entry: PendingEntry, record: ApprovalRecord): void {
    if (!this.#pending.delete(entry.record.id)) return;
    clearTimeout(entry.timer);
    this.#remember(record);
    entry.resolve(record);
    this.#emit({ type: 'approval-resolved', record });
  }

  #remember(record: ApprovalRecord): void {
    this.#recent.push(record);
    if (this.#recent.length > MAX_AUDIT_RETAINED_EVENTS) {
      this.#recent = this.#recent.slice(-MAX_AUDIT_RETAINED_EVENTS);
    }
  }

  #emit(event: ApprovalGateEvent): void {
    for (const listener of Array.from(this.#listeners)) {
      try {
        listener(event);
      } catch {
        // A failing listener must never change an approval outcome.
      }
    }
  }
}
