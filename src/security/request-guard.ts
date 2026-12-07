/**
 * Loopback-only HTTP guard for the daemon and its web UI.
 *
 * The daemon listens on 127.0.0.1 and trusts nothing about a request except
 * what it can verify: the peer address, the Host header (DNS rebinding), the
 * Origin and Sec-Fetch-Site headers (cross-site pages), and a secret that
 * only a local caller can know (the API token or the UI's CSRF token).
 * There is no CORS: no `Access-Control-*` header ever leaves this server.
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { MAX_HTTP_BODY_BYTES } from '../contracts/limits.ts';

export const CSRF_HEADER_NAME = 'x-gateway-csrf';

export interface LoopbackGuardOptions {
  readonly port: number;
  readonly csrfToken: string;
  readonly apiToken: string;
  /** When true, GET and HEAD need the bearer token or the CSRF header too. */
  readonly requireAuthForApi: boolean;
}

export type LoopbackGuardResult =
  | { readonly ok: true; readonly authKind: 'ui-same-origin' | 'bearer' }
  | { readonly ok: false; readonly status: number; readonly error: string };

export type BoundedJsonBodyResult =
  | { readonly ok: true; readonly data: unknown }
  | { readonly ok: false; readonly status: number; readonly error: string };

const LOOPBACK_ADDRESSES: ReadonlySet<string> = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD']);
const WRITE_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const BEARER_RE = /^Bearer ([A-Za-z0-9._~+/=-]+)$/;
const NONCE_RE = /^[A-Za-z0-9+/_=-]{16,128}$/;
const CORS_GUARD = Symbol('t3-tool-gateway.cors-guard');

/** Compare two strings without leaking their content or length through timing. */
export function constantTimeEquals(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const digestA = createHash('sha256').update(a, 'utf8').digest();
  const digestB = createHash('sha256').update(b, 'utf8').digest();
  return timingSafeEqual(digestA, digestB);
}

export function isLoopbackAddress(remoteAddress: string | undefined): boolean {
  return typeof remoteAddress === 'string' && LOOPBACK_ADDRESSES.has(remoteAddress);
}

function isValidPort(port: unknown): port is number {
  return typeof port === 'number' && Number.isInteger(port) && port >= 1 && port <= 65535;
}

function loopbackHosts(port: number): readonly string[] {
  return [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`];
}

/** The Host header must name this server on loopback, with the port. Blocks DNS rebinding. */
export function verifyHostHeader(hostHeader: string | undefined, expectedPort: number): boolean {
  if (typeof hostHeader !== 'string' || !isValidPort(expectedPort)) return false;
  return loopbackHosts(expectedPort).includes(hostHeader.toLowerCase());
}

/**
 * Reject requests that a page from another site caused. An `Origin` header,
 * when present, must be this server's own loopback origin (and equal to the
 * Host header's origin). `Sec-Fetch-Site`, when present, must be
 * `same-origin` or `none`.
 */
export function verifyOriginHeaders(req: IncomingMessage, expectedPort: number): boolean {
  if (!isValidPort(expectedPort)) return false;
  const headers = req.headers;
  const origin: unknown = headers.origin;
  if (origin !== undefined) {
    if (typeof origin !== 'string') return false;
    const lower = origin.toLowerCase();
    if (!loopbackHosts(expectedPort).some((host) => lower === `http://${host}`)) return false;
    const host: unknown = headers.host;
    if (typeof host === 'string' && lower !== `http://${host.toLowerCase()}`) return false;
  }
  const fetchSite: unknown = headers['sec-fetch-site'];
  if (fetchSite !== undefined) {
    if (typeof fetchSite !== 'string') return false;
    const lower = fetchSite.toLowerCase();
    if (lower !== 'same-origin' && lower !== 'none') return false;
  }
  return true;
}

/** Strict `Bearer <token>`, compared in constant time. An empty expected token never matches. */
export function verifyBearerToken(authHeader: string | undefined, expectedToken: string): boolean {
  if (typeof authHeader !== 'string' || typeof expectedToken !== 'string' || expectedToken.length === 0) return false;
  const match = BEARER_RE.exec(authHeader);
  if (match === null) return false;
  const presented = match[1];
  if (presented === undefined || presented.length === 0) return false;
  return constantTimeEquals(presented, expectedToken);
}

/** The CSRF header must be sent exactly once and equal the token. An empty expected token never matches. */
export function verifyCsrfToken(headerValue: string | string[] | undefined, expectedToken: string): boolean {
  if (typeof headerValue !== 'string' || headerValue.length === 0) return false;
  if (typeof expectedToken !== 'string' || expectedToken.length === 0) return false;
  return constantTimeEquals(headerValue, expectedToken);
}

function isCorsHeaderName(name: unknown): boolean {
  return typeof name === 'string' && name.trim().toLowerCase().startsWith('access-control-');
}

/** Drop every `Access-Control-*` entry from a writeHead headers argument, whatever its shape. */
function stripCorsFromHeaders(headers: unknown): unknown {
  if (Array.isArray(headers)) {
    const list = headers as unknown[];
    if (list.length > 0 && Array.isArray(list[0])) {
      return list.filter((pair) => !(Array.isArray(pair) && isCorsHeaderName(pair[0])));
    }
    const out: unknown[] = [];
    for (let index = 0; index < list.length; index += 2) {
      if (isCorsHeaderName(list[index])) continue;
      out.push(list[index], list[index + 1]);
    }
    return out;
  }
  if (typeof headers === 'object' && headers !== null) {
    const out: Record<string, unknown> = {};
    for (const [name, value] of Object.entries(headers as Record<string, unknown>)) {
      if (!isCorsHeaderName(name)) out[name] = value;
    }
    return out;
  }
  return headers;
}

/**
 * Make `res` unable to send CORS headers: existing ones are removed and
 * later `setHeader`, `appendHeader`, `setHeaders` and `writeHead` calls
 * silently drop them. Safe to call more than once.
 */
export function forbidCorsHeaders(res: ServerResponse): void {
  const marked = res as ServerResponse & { [CORS_GUARD]?: boolean };
  if (!res.headersSent) {
    for (const name of res.getHeaderNames()) {
      if (isCorsHeaderName(name)) res.removeHeader(name);
    }
  }
  if (marked[CORS_GUARD] === true) return;
  marked[CORS_GUARD] = true;

  type AnyFn = (...args: unknown[]) => unknown;
  const target = res as unknown as Record<string, AnyFn | undefined>;
  const bound = (name: string): AnyFn | undefined => {
    const fn = target[name];
    return typeof fn === 'function' ? fn.bind(res) : undefined;
  };

  const setHeader = bound('setHeader');
  if (setHeader !== undefined) {
    target['setHeader'] = (name, value) => (isCorsHeaderName(name) ? res : setHeader(name, value));
  }
  const appendHeader = bound('appendHeader');
  if (appendHeader !== undefined) {
    target['appendHeader'] = (name, value) => (isCorsHeaderName(name) ? res : appendHeader(name, value));
  }
  const setHeaders = bound('setHeaders');
  if (setHeaders !== undefined) {
    target['setHeaders'] = (headers) => {
      // Headers and Map both iterate as [name, value] pairs.
      const entries = Array.from(headers as Iterable<[unknown, unknown]>);
      return setHeaders(new Map(entries.filter(([name]) => !isCorsHeaderName(name))));
    };
  }
  const writeHead = bound('writeHead');
  if (writeHead !== undefined) {
    target['writeHead'] = (statusCode, ...rest) => {
      for (const name of res.getHeaderNames()) {
        if (isCorsHeaderName(name)) res.removeHeader(name);
      }
      return writeHead(statusCode, ...rest.map((arg) => (typeof arg === 'string' ? arg : stripCorsFromHeaders(arg))));
    };
  }
}

/**
 * Set the response security headers and forbid CORS. The content security
 * policy allows only this origin; pass a `nonce` to allow the dashboard's own
 * inline script and style blocks. No external domain is ever allowed.
 */
export function applySecurityHeaders(res: ServerResponse, options: { readonly nonce?: string } = {}): void {
  forbidCorsHeaders(res);
  if (res.headersSent) return;
  const nonce = typeof options.nonce === 'string' && NONCE_RE.test(options.nonce) ? ` 'nonce-${options.nonce}'` : '';
  const csp = [
    "default-src 'none'",
    `script-src 'self'${nonce}`,
    `style-src 'self'${nonce}`,
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Security-Policy', csp);
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
}

/**
 * Proof that this server's own page sent the request: `Origin` is exactly
 * `http://<Host>` on loopback AND `Sec-Fetch-Site` is `same-origin`. Both are
 * required. A browser sets both on a same-origin write and page script can
 * forge neither, so a request with only one of them is not the dashboard.
 */
function statesOwnOrigin(req: IncomingMessage, expectedPort: number): boolean {
  const host: unknown = req.headers.host;
  const origin: unknown = req.headers.origin;
  const fetchSite: unknown = req.headers['sec-fetch-site'];
  if (typeof host !== 'string' || typeof origin !== 'string' || typeof fetchSite !== 'string') return false;
  if (!verifyHostHeader(host, expectedPort)) return false;
  if (origin.toLowerCase() !== `http://${host.toLowerCase()}`) return false;
  return fetchSite.toLowerCase() === 'same-origin';
}

function reject(status: number, error: string): LoopbackGuardResult {
  return { ok: false, status, error };
}

/**
 * Check one request. On `ok: false` the caller sends `status` and `error`
 * and does nothing else; this function never writes the response body.
 *
 * Order: loopback peer, method, Host, Origin and Sec-Fetch-Site, then the
 * credential. Writes (POST, PUT, PATCH, DELETE) always need the bearer API
 * token or the UI's CSRF header. Reads need one only when
 * `requireAuthForApi` is set.
 *
 * A bearer write needs no browser headers (the CLI and the stdio bridge send
 * none), but any it does send must still be same-origin. A CSRF write needs
 * both `Origin: http://<Host>` and `Sec-Fetch-Site: same-origin`.
 */
export function guardLoopbackRequest(
  req: IncomingMessage,
  res: ServerResponse,
  opts: LoopbackGuardOptions,
): LoopbackGuardResult {
  try {
    applySecurityHeaders(res);

    if (!isLoopbackAddress(req.socket?.remoteAddress)) return reject(403, 'Loopback connections only');

    const method = typeof req.method === 'string' ? req.method.toUpperCase() : '';
    if (method === 'OPTIONS') return reject(405, 'OPTIONS is not allowed (no CORS)');
    const isWrite = WRITE_METHODS.has(method);
    if (!isWrite && !READ_METHODS.has(method)) return reject(405, 'Method not allowed');

    if (!isValidPort(opts.port)) return reject(500, 'Guard is misconfigured');
    if (!verifyHostHeader(req.headers.host, opts.port)) return reject(403, 'Host header is not this loopback server');
    if (!verifyOriginHeaders(req, opts.port)) return reject(403, 'Cross-site request refused');

    // A presented credential must be valid: a wrong one is never ignored.
    const authHeader: unknown = req.headers.authorization;
    if (authHeader !== undefined) {
      if (typeof authHeader !== 'string' || !verifyBearerToken(authHeader, opts.apiToken)) {
        return reject(401, 'Invalid bearer token');
      }
      return { ok: true, authKind: 'bearer' };
    }

    const csrfHeader = req.headers[CSRF_HEADER_NAME];
    if (csrfHeader !== undefined) {
      if (!verifyCsrfToken(csrfHeader, opts.csrfToken)) return reject(403, 'Invalid CSRF token');
      // The CSRF path is for the browser UI only. A write on it must carry both
      // same-origin statements; one of them alone, or `Sec-Fetch-Site: none`, is refused.
      if (isWrite && !statesOwnOrigin(req, opts.port)) {
        return reject(403, 'A CSRF write needs a matching Origin and Sec-Fetch-Site: same-origin');
      }
      return { ok: true, authKind: 'ui-same-origin' };
    }

    if (isWrite || opts.requireAuthForApi !== false) {
      return reject(401, 'A bearer token or CSRF header is required');
    }
    return { ok: true, authKind: 'ui-same-origin' };
  } catch {
    return reject(500, 'Request guard failed; request refused');
  }
}

/**
 * Read a JSON request body with a hard byte limit. A declared
 * `Content-Length` over the limit is refused before reading; a body that
 * turns out larger while streaming destroys the request stream. An empty
 * body yields `data: null`.
 */
export function readBoundedJsonBody(req: IncomingMessage, maxBytes: number = MAX_HTTP_BODY_BYTES): Promise<BoundedJsonBodyResult> {
  const limit = Number.isSafeInteger(maxBytes) && maxBytes >= 0 ? maxBytes : MAX_HTTP_BODY_BYTES;
  return new Promise<BoundedJsonBodyResult>((resolve) => {
    const tooLarge: BoundedJsonBodyResult = { ok: false, status: 413, error: `Request body exceeds ${limit} bytes` };

    const declared: unknown = req.headers?.['content-length'];
    if (declared !== undefined) {
      const length = typeof declared === 'string' && /^\d{1,15}$/.test(declared) ? Number(declared) : Number.NaN;
      if (!Number.isFinite(length)) {
        resolve({ ok: false, status: 400, error: 'Invalid Content-Length' });
        return;
      }
      if (length > limit) {
        resolve(tooLarge);
        return;
      }
    }

    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const cleanup = (): void => {
      req.off('data', onData);
      req.off('end', onEnd);
      req.off('error', onError);
      req.off('aborted', onAborted);
      req.off('close', onAborted);
    };
    const finish = (result: BoundedJsonBodyResult): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(result);
    };
    const onData = (chunk: Buffer | string): void => {
      const bytes = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      total += bytes.length;
      if (total > limit) {
        chunks.length = 0;
        finish(tooLarge);
        req.destroy();
        return;
      }
      chunks.push(bytes);
    };
    const onEnd = (): void => {
      let text: string;
      try {
        text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, total));
      } catch {
        finish({ ok: false, status: 400, error: 'Request body is not valid UTF-8' });
        return;
      }
      if (text.trim().length === 0) {
        finish({ ok: true, data: null });
        return;
      }
      try {
        finish({ ok: true, data: JSON.parse(text) as unknown });
      } catch {
        finish({ ok: false, status: 400, error: 'Request body is not valid JSON' });
      }
    };
    const onError = (): void => {
      finish({ ok: false, status: 400, error: 'Request body could not be read' });
    };
    const onAborted = (): void => {
      finish({ ok: false, status: 400, error: 'Request was aborted before the body ended' });
    };

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
    req.on('close', onAborted);
  });
}
