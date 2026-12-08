/**
 * Bridge from a stdio MCP process to a live local T3 Tool Gateway daemon.
 *
 * Contract with the daemon:
 *   <stateDir>/run/daemon.json   DaemonRuntimeInfo; `host` must be 127.0.0.1
 *   <stateDir>/auth.token        64 hex chars, sent only as `Authorization: Bearer` on API requests,
 *                                never on the health probe
 *   GET  /api/v1/health          any HTTP answer means a daemon owns the port
 *   POST /api/v1/mcp-dispatch    body { tool, args, clientSessionId?, projectPath?, threadId? },
 *                                2xx body is dispatchGatewayMcpTool's { ok, result, isError }
 *   POST /api/v1/emergency-stop  body { reason }
 *   GET  /api/v1/policy          no body; read-only API calls send none
 *
 * `{ reachable: false }` means no daemon answered, so the caller may run the call itself.
 * Once a daemon has answered, every failure is fail-closed: the call is never re-run locally,
 * because a daemon that dropped mid-call may already have executed it.
 */
import { request as httpRequest } from 'node:http';
import { join } from 'node:path';
import {
  DEFAULT_DAEMON_HOST,
  DEFAULT_TOOL_TIMEOUT_MS,
  MAX_APPROVAL_TIMEOUT_MS,
  MAX_MCP_FRAME_BYTES,
  MAX_TOOL_TIMEOUT_MS,
} from '../contracts/index.ts';
import type { DaemonRuntimeInfo } from '../contracts/index.ts';
import { redactJsonValue, redactSecrets, resolveStateDir, safeReadFile } from '../security/index.ts';

export const DAEMON_HEALTH_TIMEOUT_MS = 1_500;
export const MIN_DAEMON_DISPATCH_TIMEOUT_MS = 150_000;
const DISPATCH_HEADROOM_MS = 30_000;
const TOKEN_RE = /^[0-9a-f]{64}$/;
const MAX_ERROR_DETAIL_CHARS = 300;

export interface DaemonDispatchRequest {
  readonly tool: string;
  readonly args: Readonly<Record<string, unknown>>;
  readonly clientSessionId?: string;
  readonly projectPath?: string;
  readonly threadId?: string;
}

export type DaemonDispatchOutcome =
  | { readonly reachable: false }
  | { readonly reachable: true; readonly ok: boolean; readonly result: unknown; readonly isError: boolean };

export interface DaemonCallOptions {
  /** Aborting fails the call closed; it never turns into `{ reachable: false }`. */
  readonly signal?: AbortSignal;
}

type HttpOutcome =
  | { readonly kind: 'response'; readonly status: number; readonly body: string }
  | { readonly kind: 'refused' }
  | { readonly kind: 'timeout' }
  | { readonly kind: 'aborted' }
  | { readonly kind: 'too-large' }
  | { readonly kind: 'failed' };

/** What a POST to a daemon produced, before it is mapped onto a caller's result shape. */
type DaemonPost =
  | { readonly kind: 'unreachable' }
  | { readonly kind: 'response'; readonly status: number; readonly body: string; readonly token: string }
  | { readonly kind: 'failed'; readonly error: string };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function daemonInfoPath(stateDir: string): string {
  return join(resolveStateDir(stateDir), 'run', 'daemon.json');
}

export function daemonTokenPath(stateDir: string): string {
  return join(resolveStateDir(stateDir), 'auth.token');
}

/** The daemon's runtime record, or null when there is no usable loopback record. Never touches the token. */
export function readDaemonRuntimeInfo(stateDir: string): DaemonRuntimeInfo | null {
  let raw: string | null;
  try {
    raw = safeReadFile(daemonInfoPath(stateDir), 64 * 1024);
  } catch {
    return null;
  }
  if (raw === null) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!isRecord(parsed)) return null;
  const { pid, host, port, startedAt, version } = parsed;
  if (host !== DEFAULT_DAEMON_HOST) return null;
  if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65_535) return null;
  if (typeof pid !== 'number' || !Number.isInteger(pid) || pid <= 0) return null;
  if (typeof startedAt !== 'string' || typeof version !== 'string') return null;
  return { pid, host, port, startedAt, version };
}

/** A stale record whose process is gone needs no network probe (a refused loopback connect can stall ~2s on Windows). */
function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'EPERM';
  }
}

function readApiToken(stateDir: string): string | null {
  try {
    const raw = safeReadFile(daemonTokenPath(stateDir), 4096);
    const token = raw?.trim() ?? '';
    return TOKEN_RE.test(token) ? token : null;
  } catch {
    return null;
  }
}

function loopbackHttp(
  port: number,
  method: 'GET' | 'POST' | 'DELETE',
  path: string,
  headers: Readonly<Record<string, string>>,
  body: string | undefined,
  timeoutMs: number,
  signal: AbortSignal | undefined,
): Promise<HttpOutcome> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (outcome: HttpOutcome): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      resolve(outcome);
    };
    if (signal?.aborted) {
      resolve({ kind: 'aborted' });
      return;
    }
    const req = httpRequest(
      {
        host: DEFAULT_DAEMON_HOST,
        port,
        method,
        path,
        agent: false,
        headers: {
          ...headers,
          ...(body !== undefined ? { 'Content-Length': String(Buffer.byteLength(body, 'utf8')) } : {}),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on('data', (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_MCP_FRAME_BYTES) {
            finish({ kind: 'too-large' });
            req.destroy();
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => finish({ kind: 'response', status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }));
        res.on('error', () => finish({ kind: 'failed' }));
        // 'end' settles first on a complete body, so this only fires for a reply cut off mid-stream.
        res.on('close', () => finish({ kind: 'failed' }));
      },
    );
    const timer = setTimeout(() => {
      finish({ kind: 'timeout' });
      req.destroy();
    }, timeoutMs);
    const onAbort = (): void => {
      finish({ kind: 'aborted' });
      req.destroy();
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    req.on('error', (error: NodeJS.ErrnoException) => {
      finish(error.code === 'ECONNREFUSED' ? { kind: 'refused' } : { kind: 'failed' });
    });
    req.end(body);
  });
}

/** True only when the recorded T3 Tool Gateway daemon answers /api/v1/health with matching pid and version. */
async function probeHealth(port: number, expectedPid: number, signal: AbortSignal | undefined): Promise<boolean> {
  const outcome = await loopbackHttp(port, 'GET', '/api/v1/health', { Accept: 'application/json' }, undefined, DAEMON_HEALTH_TIMEOUT_MS, signal);
  if (outcome.kind !== 'response' || outcome.status !== 200) return false;
  try {
    const parsed: unknown = JSON.parse(outcome.body);
    return (
      isRecord(parsed) &&
      parsed['ok'] === true &&
      parsed['pid'] === expectedPid &&
      typeof parsed['version'] === 'string' &&
      parsed['version'].length > 0
    );
  } catch {
    return false;
  }
}

export async function isDaemonRunning(stateDir: string): Promise<boolean> {
  const info = readDaemonRuntimeInfo(stateDir);
  return info !== null && isProcessAlive(info.pid) && (await probeHealth(info.port, info.pid, undefined));
}

function scrub(text: string, token: string): string {
  const withoutToken = token.length > 0 ? text.split(token).join('<REDACTED>') : text;
  return redactSecrets(withoutToken).text.slice(0, MAX_ERROR_DETAIL_CHARS);
}

function errorDetail(body: string, token: string): string {
  try {
    const parsed: unknown = JSON.parse(body);
    if (isRecord(parsed) && typeof parsed['error'] === 'string') return scrub(parsed['error'], token);
  } catch {
    // Not JSON: fall through to the raw text.
  }
  return scrub(body.trim(), token);
}

async function sendToDaemon(
  stateDir: string,
  method: 'GET' | 'POST' | 'DELETE',
  path: string,
  payload: unknown,
  timeoutMs: number,
  signal: AbortSignal | undefined,
): Promise<DaemonPost> {
  const info = readDaemonRuntimeInfo(stateDir);
  if (info === null || !isProcessAlive(info.pid)) return { kind: 'unreachable' };
  const where = `${info.host}:${info.port}`;
  if (!(await probeHealth(info.port, info.pid, signal))) {
    if (signal?.aborted) return { kind: 'failed', error: `Call to the T3 Tool Gateway daemon at ${where} was cancelled.` };
    return { kind: 'unreachable' };
  }

  const token = readApiToken(stateDir);
  if (token === null) {
    return {
      kind: 'failed',
      error: `A T3 Tool Gateway daemon answers at ${where}, but its API token could not be read safely. Refusing to bypass it.`,
    };
  }

  const body = method === 'GET' || payload === undefined ? undefined : JSON.stringify(payload);
  const headers: Record<string, string> = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/json',
    ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
  };

  const outcome = await loopbackHttp(
    info.port,
    method,
    path,
    headers,
    body,
    timeoutMs,
    signal,
  );
  switch (outcome.kind) {
    case 'response':
      return { kind: 'response', status: outcome.status, body: outcome.body, token };
    case 'refused':
      // The connection was never accepted, so nothing ran: the daemon stopped after the health check.
      return { kind: 'unreachable' };
    case 'timeout':
      return { kind: 'failed', error: `T3 Tool Gateway daemon at ${where} did not answer within ${timeoutMs}ms. The call may still be running there.` };
    case 'aborted':
      return { kind: 'failed', error: `Call to the T3 Tool Gateway daemon at ${where} was cancelled.` };
    case 'too-large':
      return { kind: 'failed', error: `T3 Tool Gateway daemon at ${where} sent a reply over ${MAX_MCP_FRAME_BYTES} bytes.` };
    case 'failed':
      return { kind: 'failed', error: `Lost the connection to the T3 Tool Gateway daemon at ${where} mid-call. The call may have run.` };
  }
}

async function postToDaemon(
  stateDir: string,
  path: string,
  payload: unknown,
  timeoutMs: number,
  signal: AbortSignal | undefined,
): Promise<DaemonPost> {
  return sendToDaemon(stateDir, 'POST', path, payload, timeoutMs, signal);
}

export type DaemonApiOutcome =
  | { readonly reachable: false }
  | { readonly reachable: true; readonly ok: boolean; readonly status?: number; readonly result: unknown };

export async function requestDaemonApi(
  stateDir: string,
  method: 'GET' | 'POST' | 'DELETE',
  path: string,
  payload?: unknown,
  timeoutMs = 30_000,
): Promise<DaemonApiOutcome> {
  const sent = await sendToDaemon(stateDir, method, path, payload, timeoutMs, undefined);
  if (sent.kind === 'unreachable') return { reachable: false };
  if (sent.kind === 'failed') return { reachable: true, ok: false, result: { error: sent.error } };
  const ok = sent.status >= 200 && sent.status <= 299;
  if (!ok) {
    return { reachable: true, ok: false, status: sent.status, result: { error: errorDetail(sent.body, sent.token) || `HTTP ${sent.status}` } };
  }
  let result: unknown = null;
  try {
    result = redactJsonValue(JSON.parse(sent.body));
  } catch {
    result = { ok: true };
  }
  return { reachable: true, ok: true, status: sent.status, result };
}

/** Long enough for the daemon's own approval wait plus the tool timeout, never below 150s. */
function dispatchTimeoutFor(request: DaemonDispatchRequest): number {
  if (request.tool === 'tool_call') {
    const raw = request.args['timeoutMs'];
    const toolTimeout =
      typeof raw === 'number' && Number.isFinite(raw) ? Math.min(MAX_TOOL_TIMEOUT_MS, Math.max(1_000, raw)) : DEFAULT_TOOL_TIMEOUT_MS;
    return Math.max(MIN_DAEMON_DISPATCH_TIMEOUT_MS, toolTimeout + MAX_APPROVAL_TIMEOUT_MS + DISPATCH_HEADROOM_MS);
  }
  if (request.tool === 'tool_request') {
    return Math.max(MIN_DAEMON_DISPATCH_TIMEOUT_MS, MAX_APPROVAL_TIMEOUT_MS + DISPATCH_HEADROOM_MS);
  }
  return MIN_DAEMON_DISPATCH_TIMEOUT_MS;
}

function failClosed(error: string): DaemonDispatchOutcome {
  return { reachable: true, ok: false, isError: true, result: { error } };
}

export async function dispatchViaDaemon(
  stateDir: string,
  request: DaemonDispatchRequest,
  timeoutMs?: number,
  options: DaemonCallOptions = {},
): Promise<DaemonDispatchOutcome> {
  const effectiveTimeout = Math.max(timeoutMs ?? 0, dispatchTimeoutFor(request));
  const payload = {
    tool: request.tool,
    args: request.args,
    ...(request.clientSessionId !== undefined ? { clientSessionId: request.clientSessionId } : {}),
    ...(request.projectPath !== undefined ? { projectPath: request.projectPath } : {}),
    ...(request.threadId !== undefined ? { threadId: request.threadId } : {}),
  };
  const posted = await postToDaemon(stateDir, '/api/v1/mcp-dispatch', payload, effectiveTimeout, options.signal);
  if (posted.kind === 'unreachable') return { reachable: false };
  if (posted.kind === 'failed') return failClosed(posted.error);

  if (posted.status < 200 || posted.status > 299) {
    const detail = errorDetail(posted.body, posted.token);
    return failClosed(`T3 Tool Gateway daemon refused the call (HTTP ${posted.status})${detail ? `: ${detail}` : ''}. Not retrying locally.`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(posted.body);
  } catch {
    return failClosed('T3 Tool Gateway daemon sent a reply that is not JSON. Not retrying locally.');
  }
  if (!isRecord(parsed) || typeof parsed['ok'] !== 'boolean' || typeof parsed['isError'] !== 'boolean' || !('result' in parsed)) {
    return failClosed('T3 Tool Gateway daemon sent a reply without { ok, result, isError }. Not retrying locally.');
  }
  return { reachable: true, ok: parsed['ok'], isError: parsed['isError'], result: redactJsonValue(parsed['result']) };
}

export type DaemonStopOutcome =
  | { readonly reachable: false }
  | { readonly reachable: true; readonly ok: boolean; readonly status?: number; readonly result: unknown };

export async function requestDaemonEmergencyStop(stateDir: string, reason: string, timeoutMs = 30_000): Promise<DaemonStopOutcome> {
  const posted = await postToDaemon(stateDir, '/api/v1/emergency-stop', { reason }, timeoutMs, undefined);
  if (posted.kind === 'unreachable') return { reachable: false };
  if (posted.kind === 'failed') return { reachable: true, ok: false, result: { error: posted.error } };
  const ok = posted.status >= 200 && posted.status <= 299;
  if (!ok) {
    return { reachable: true, ok: false, status: posted.status, result: { error: errorDetail(posted.body, posted.token) || `HTTP ${posted.status}` } };
  }
  let result: unknown = null;
  try {
    result = redactJsonValue(JSON.parse(posted.body));
  } catch {
    result = { note: 'Daemon accepted the stop but sent no JSON body.' };
  }
  return { reachable: true, ok: true, status: posted.status, result };
}
