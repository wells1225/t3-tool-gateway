/**
 * Request handling for the loopback daemon: one guard pass per request, then
 * the dashboard page at `/` or a route from the `/api/v1` table.
 */
import { randomBytes } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { hostname } from 'node:os';
import {
  GATEWAY_VERSION,
  isApprovalMode,
  isRiskTier,
  parsePackId,
  parseToolId,
} from '../contracts/index.ts';
import type { ApprovalRequestId, LeaseId, PackId, ToolCategory, ToolId } from '../contracts/index.ts';
import type { GatewayEngine, GatewayEvent } from '../gateway/engine.ts';
import { dispatchGatewayMcpTool, parseT3ThreadId } from '../mcp/server.ts';
import type { GatewayDispatchResult } from '../mcp/server.ts';
import {
  applySecurityHeaders,
  guardLoopbackRequest,
  readBoundedJsonBody,
  redactSecrets,
} from '../security/index.ts';
import type { ApprovalDecision } from '../security/index.ts';
import { renderDashboardHtml } from './ui.ts';

const SSE_HEARTBEAT_MS = 20_000;
const OPAQUE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

export interface ApiContext {
  readonly engine: GatewayEngine;
  /** The bound port; read per request because it is only known after `listen`. */
  readonly port: () => number;
  readonly csrfToken: string;
  readonly apiToken: string;
  /** Open SSE responses, so the server can end them on close. */
  readonly sseClients: Set<ServerResponse>;
}

class HttpError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

type JsonBody = Record<string, unknown>;

interface RouteRequest {
  readonly ctx: ApiContext;
  readonly req: IncomingMessage;
  readonly res: ServerResponse;
  readonly url: URL;
  readonly params: readonly string[];
  readonly authKind: 'ui-same-origin' | 'bearer';
  readonly body: () => Promise<JsonBody>;
}

/** A handler returns the JSON body for a 200, or `undefined` when it already wrote the response. */
type RouteHandler = (r: RouteRequest) => Promise<unknown> | unknown;

interface Route {
  readonly method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  /** Path segments after `/api/v1/`; `:` marks a parameter. */
  readonly segments: readonly string[];
  readonly handler: RouteHandler;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isGone(res: ServerResponse): boolean {
  return res.writableEnded || res.destroyed;
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  if (isGone(res)) return;
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function sendError(res: ServerResponse, status: number, error: string): void {
  sendJson(res, status, { ok: false, error: redactSecrets(error).text });
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function packParam(raw: string): PackId {
  const id = parsePackId(raw);
  if (!id) throw new HttpError(400, `Invalid pack id "${raw}"`);
  return id;
}

function toolParam(raw: string): ToolId {
  const id = parseToolId(raw);
  if (!id) throw new HttpError(400, `Invalid tool id "${raw}"`);
  return id;
}

function opaqueParam(raw: string, label: string): string {
  if (!OPAQUE_ID_RE.test(raw)) throw new HttpError(400, `Invalid ${label} "${raw}"`);
  return raw;
}

function requireBoolean(body: JsonBody, key: string): boolean {
  const value = body[key];
  if (typeof value !== 'boolean') throw new HttpError(400, `"${key}" must be a boolean`);
  return value;
}

function optionalString(body: JsonBody, key: string): string | undefined {
  const value = body[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string') throw new HttpError(400, `"${key}" must be a string`);
  return value;
}

function optionalNumber(body: JsonBody, key: string): number | undefined {
  const value = body[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'number' || !Number.isFinite(value)) throw new HttpError(400, `"${key}" must be a number`);
  return value;
}

function optionalArgs(body: JsonBody, key: string): Record<string, unknown> {
  const value = body[key];
  if (value === undefined || value === null) return {};
  if (!isRecord(value)) throw new HttpError(400, `"${key}" must be an object`);
  return value;
}

function parseDecision(body: JsonBody): ApprovalDecision {
  const action = body['action'];
  if (action === 'approve-once') return { action };
  if (action === 'deny') {
    const reason = optionalString(body, 'reason');
    return reason === undefined ? { action } : { action, reason };
  }
  if (action === 'approve-pack-lease') {
    const leaseDurationMs = optionalNumber(body, 'leaseDurationMs');
    const maxRisk = body['maxRisk'];
    if (maxRisk !== undefined && !isRiskTier(maxRisk)) throw new HttpError(400, '"maxRisk" must be a risk tier');
    return {
      action,
      ...(leaseDurationMs !== undefined ? { leaseDurationMs } : {}),
      ...(maxRisk !== undefined ? { maxRisk } : {}),
    };
  }
  throw new HttpError(400, '"action" must be approve-once, approve-pack-lease or deny');
}

// ---------------------------------------------------------------------------
// MCP dispatch: the five gateway operations, for the stdio bridge.
// ---------------------------------------------------------------------------

const GATEWAY_TOOLS: ReadonlySet<unknown> = new Set(['tool_search', 'tool_describe', 'tool_call', 'tool_request', 'tool_status']);

/**
 * The bridge's own mistakes (unknown tool, malformed envelope) are HTTP 400s.
 * An agent's bad arguments to a known tool come back inside the envelope, as
 * an MCP tool error the agent can read and correct, via the shared MCP dispatcher.
 */
async function dispatchMcpTool(
  engine: GatewayEngine,
  body: JsonBody,
  signal: AbortSignal,
): Promise<GatewayDispatchResult> {
  const tool = body['tool'];
  if (!GATEWAY_TOOLS.has(tool)) throw new HttpError(400, `Unknown gateway tool "${String(tool)}"`);
  const args = optionalArgs(body, 'args');
  const clientSessionId = optionalString(body, 'clientSessionId');
  const projectPath = optionalString(body, 'projectPath');
  const threadId = parseT3ThreadId(optionalString(body, 'threadId'));
  return dispatchGatewayMcpTool(engine, tool as string, args, {
    ...(clientSessionId !== undefined ? { clientSessionId } : {}),
    ...(projectPath !== undefined ? { projectPath } : {}),
    ...(threadId !== undefined ? { threadId } : {}),
    signal,
  });
}

// ---------------------------------------------------------------------------
// Server-Sent Events
// ---------------------------------------------------------------------------

function openEventStream({ ctx, req, res }: RouteRequest): undefined {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-store',
    Connection: 'keep-alive',
  });
  res.write(': connected\n\n');
  ctx.sseClients.add(res);

  const unsubscribe = ctx.engine.subscribe((event: GatewayEvent) => {
    if (!isGone(res)) res.write(`event: ${event.kind}\ndata: ${JSON.stringify(event)}\n\n`);
  });
  const heartbeat = setInterval(() => {
    if (!isGone(res)) res.write(': heartbeat\n\n');
  }, SSE_HEARTBEAT_MS);
  heartbeat.unref();

  const cleanup = (): void => {
    clearInterval(heartbeat);
    unsubscribe();
    ctx.sseClients.delete(res);
  };
  req.on('close', cleanup);
  res.on('close', cleanup);
  return undefined;
}

// ---------------------------------------------------------------------------
// Route table
// ---------------------------------------------------------------------------

const ROUTES: readonly Route[] = [
  {
    method: 'GET',
    segments: ['health'],
    handler: ({ ctx }) => ({
      ok: true,
      pid: process.pid,
      version: GATEWAY_VERSION,
      approvalMode: ctx.engine.getPolicy().approvalMode,
      stateDir: ctx.engine.stateDir,
      hostname: hostname(),
      platform: ctx.engine.platform,
    }),
  },
  {
    method: 'GET',
    segments: ['status'],
    handler: ({ ctx, url }) => ctx.engine.status(url.searchParams.get('capabilities') !== '0'),
  },
  { method: 'GET', segments: ['events'], handler: openEventStream },
  {
    method: 'POST',
    segments: ['mcp-dispatch'],
    handler: async ({ ctx, res, body }) => {
      const payload = await body();
      const controller = new AbortController();
      const onClose = (): void => {
        if (!res.writableEnded) controller.abort();
      };
      res.once('close', onClose);
      try {
        return await dispatchMcpTool(ctx.engine, payload, controller.signal);
      } finally {
        res.off('close', onClose);
      }
    },
  },
  { method: 'GET', segments: ['policy'], handler: ({ ctx }) => ctx.engine.getPolicy() },
  {
    method: 'PUT',
    segments: ['policy'],
    handler: async ({ ctx, body }) => {
      const candidate = await body();
      try {
        return ctx.engine.replacePolicy(candidate);
      } catch (error) {
        throw new HttpError(400, errorMessage(error));
      }
    },
  },
  {
    method: 'POST',
    segments: ['policy', 'approval-mode'],
    handler: async ({ ctx, body }) => {
      const mode = (await body())['approvalMode'];
      if (!isApprovalMode(mode)) {
        throw new HttpError(400, '"approvalMode" must be risk-tiered, auto-allow-guarded or strict-prompt');
      }
      return ctx.engine.setApprovalMode(mode);
    },
  },
  {
    method: 'POST',
    segments: ['policy', 'dry-run'],
    handler: async ({ ctx, body }) => {
      const input = await body();
      const toolId = optionalString(input, 'toolId');
      if (toolId === undefined) throw new HttpError(400, '"toolId" is required');
      return ctx.engine.dryRunPolicy(toolId, optionalArgs(input, 'args'), optionalString(input, 'projectPath'));
    },
  },
  {
    method: 'GET',
    segments: ['tools'],
    handler: ({ ctx, url }) => {
      const q = (url.searchParams.get('q') ?? '').trim();
      if (q.length === 0) return { tools: ctx.engine.listAllToolsWithState(), mode: 'all' };
      const category = url.searchParams.get('category');
      const riskMax = url.searchParams.get('riskMax');
      const tools = ctx.engine.search({
        query: q,
        ...(category ? { category: category as ToolCategory } : {}),
        ...(isRiskTier(riskMax) ? { riskMax } : {}),
      });
      return { tools, mode: 'search' };
    },
  },
  {
    method: 'POST',
    segments: ['packs', ':packId', 'enabled'],
    handler: async ({ ctx, params, body }) => {
      const packId = packParam(params[0] ?? '');
      const enabled = requireBoolean(await body(), 'enabled');
      ctx.engine.setPackEnabled(packId, enabled);
      return { ok: true, packId, enabled };
    },
  },
  {
    method: 'POST',
    segments: ['tools', ':toolId', 'enabled'],
    handler: async ({ ctx, params, body }) => {
      const toolId = toolParam(params[0] ?? '');
      const enabled = requireBoolean(await body(), 'enabled');
      ctx.engine.setToolEnabled(toolId, enabled);
      return { ok: true, toolId, enabled };
    },
  },
  {
    method: 'GET',
    segments: ['approvals'],
    handler: ({ ctx }) => ({
      pending: ctx.engine.listPendingApprovals(),
      recent: ctx.engine.listRecentApprovals(50),
      leases: ctx.engine.listActiveLeases(),
    }),
  },
  {
    method: 'POST',
    segments: ['approvals', ':id', 'decide'],
    handler: async ({ ctx, params, body }) => {
      const id = opaqueParam(params[0] ?? '', 'approval id') as ApprovalRequestId;
      const result = ctx.engine.decideApproval(id, parseDecision(await body()));
      if (!result.ok) {
        throw new HttpError(/already resolved|expired/i.test(result.error) ? 409 : 400, result.error);
      }
      return result;
    },
  },
  {
    method: 'DELETE',
    segments: ['leases', ':id'],
    handler: ({ ctx, params }) => {
      const id = opaqueParam(params[0] ?? '', 'lease id') as LeaseId;
      if (!ctx.engine.revokeLease(id)) throw new HttpError(404, `No active lease "${id}"`);
      return { ok: true, revoked: id };
    },
  },
  {
    method: 'GET',
    segments: ['servers'],
    handler: ({ ctx }) => ({
      servers: ctx.engine.listExternalServers().map((s) => ({ ...s, state: ctx.engine.supervisor.getServerState(s) })),
      presets: ctx.engine.listPresets(),
    }),
  },
  {
    method: 'POST',
    segments: ['servers'],
    handler: async ({ ctx, authKind, body }) => {
      const raw = await body();
      const presetId = raw['presetId'];
      if (typeof presetId === 'string') {
        const preset = ctx.engine.listPresets().find((info) => info.preset.id === presetId);
        if (!preset) throw new HttpError(404, `Unknown preset "${presetId}"`);
        return { ok: true, server: ctx.engine.upsertExternalServer({ ...preset.preset, cachedTools: [] }) };
      }
      const transport = raw['transport'];
      if (isRecord(transport) && transport['kind'] === 'stdio' && authKind !== 'bearer') {
        throw new HttpError(
          403,
          'Custom stdio MCP servers require Bearer authentication (register via CLI: node src/cli.ts mcp-add ...). Curated presets and HTTP MCP servers can be added in the UI.',
        );
      }
      try {
        return { ok: true, server: ctx.engine.upsertExternalServer(raw) };
      } catch (error) {
        throw new HttpError(400, errorMessage(error));
      }
    },
  },
  {
    method: 'DELETE',
    segments: ['servers', ':id'],
    handler: async ({ ctx, params }) => {
      const id = packParam(params[0] ?? '');
      if (!(await ctx.engine.removeExternalServer(id))) throw new HttpError(404, `Server "${id}" is not registered`);
      return { ok: true, removed: id };
    },
  },
  {
    method: 'POST',
    segments: ['servers', ':id', 'sync'],
    handler: async ({ ctx, params }) => {
      const id = packParam(params[0] ?? '');
      if (!ctx.engine.listExternalServers().some((s) => s.id === id)) {
        throw new HttpError(404, `Server "${id}" is not registered`);
      }
      try {
        return { ok: true, id, ...(await ctx.engine.syncExternalServer(id)) };
      } catch (error) {
        throw new HttpError(502, `Sync failed: ${errorMessage(error)}`);
      }
    },
  },
  {
    method: 'POST',
    segments: ['servers', ':id', 'stop'],
    handler: async ({ ctx, params }) => {
      const id = packParam(params[0] ?? '');
      return { ok: true, id, stopped: await ctx.engine.stopExternalServer(id) };
    },
  },
  {
    method: 'GET',
    segments: ['audit'],
    handler: ({ ctx }) => ({ events: ctx.engine.listAuditEvents(150) }),
  },
  {
    method: 'POST',
    segments: ['emergency-stop'],
    handler: async ({ ctx, body }) => {
      const reason = optionalString(await body(), 'reason');
      return { ok: true, ...(await ctx.engine.emergencyStop(reason)) };
    },
  },
];

function matchRoute(
  method: string,
  segments: readonly string[],
): { readonly route: Route; readonly params: string[] } | 'method-not-allowed' | null {
  let pathMatched = false;
  for (const route of ROUTES) {
    if (route.segments.length !== segments.length) continue;
    const params: string[] = [];
    const matches = route.segments.every((pattern, i) => {
      const actual = segments[i] ?? '';
      if (pattern.startsWith(':')) {
        params.push(actual);
        return actual.length > 0;
      }
      return pattern === actual;
    });
    if (!matches) continue;
    pathMatched = true;
    if (route.method === method) return { route, params };
  }
  return pathMatched ? 'method-not-allowed' : null;
}

function decodeSegments(pathname: string): string[] {
  try {
    return pathname
      .split('/')
      .filter((s) => s.length > 0)
      .map((s) => decodeURIComponent(s));
  } catch {
    throw new HttpError(400, 'Malformed URL path');
  }
}

/** Same artwork as assets/icon.svg, inlined so the daemon serves it without reading files. */
const ICON_SVG = [
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">',
  '  <rect width="64" height="64" rx="14" fill="#0F172A"/>',
  '  <rect x="6" y="6" width="52" height="52" rx="10" stroke="#38BDF8" stroke-width="2.5" opacity="0.5"/>',
  '  <circle cx="22" cy="22" r="5" fill="#38BDF8"/>',
  '  <circle cx="42" cy="22" r="5" fill="#A78BFA"/>',
  '  <circle cx="32" cy="43" r="6" fill="#34D399"/>',
  '  <path d="M25.5 26L30 37.5M38.5 26L34 37.5M27 22H37" stroke="#E2E8F0" stroke-width="2.5" stroke-linecap="round"/>',
  '</svg>',
  '',
].join('\n');

/** The guard has already set the security headers and refused CORS. */
function serveIcon(res: ServerResponse, method: string): void {
  res.writeHead(200, {
    'Content-Type': 'image/svg+xml; charset=utf-8',
    'Content-Length': Buffer.byteLength(ICON_SVG),
  });
  res.end(method === 'HEAD' ? undefined : ICON_SVG);
}

function serveDashboard(ctx: ApiContext, res: ServerResponse): void {
  const nonce = randomBytes(18).toString('base64');
  applySecurityHeaders(res, { nonce });
  const html = renderDashboardHtml({ csrfToken: ctx.csrfToken, nonce, version: GATEWAY_VERSION });
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': Buffer.byteLength(html),
  });
  res.end(html);
}

/** Handle one daemon request: guard first, then the dashboard or an API route. Never throws. */
export async function handleGatewayRequest(ctx: ApiContext, req: IncomingMessage, res: ServerResponse): Promise<void> {
  const guard = guardLoopbackRequest(req, res, {
    port: ctx.port(),
    csrfToken: ctx.csrfToken,
    apiToken: ctx.apiToken,
    requireAuthForApi: false,
  });
  if (!guard.ok) {
    sendError(res, guard.status, guard.error);
    return;
  }

  try {
    const method = (req.method ?? '').toUpperCase();
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');

    if (url.pathname === '/' || url.pathname === '/index.html') {
      if (method !== 'GET' && method !== 'HEAD') throw new HttpError(405, 'Method not allowed');
      serveDashboard(ctx, res);
      return;
    }
    if (url.pathname === '/icon.svg') {
      if (method !== 'GET' && method !== 'HEAD') throw new HttpError(405, 'Method not allowed');
      serveIcon(res, method);
      return;
    }
    if (url.pathname === '/favicon.ico') {
      res.writeHead(204);
      res.end();
      return;
    }

    const segments = decodeSegments(url.pathname);
    if (segments[0] !== 'api' || segments[1] !== 'v1') throw new HttpError(404, 'Not found');

    const matched = matchRoute(method, segments.slice(2));
    if (matched === null) throw new HttpError(404, 'Not found');
    if (matched === 'method-not-allowed') throw new HttpError(405, 'Method not allowed');

    const body = async (): Promise<JsonBody> => {
      const parsed = await readBoundedJsonBody(req);
      if (!parsed.ok) throw new HttpError(parsed.status, parsed.error);
      if (parsed.data === null) return {};
      if (!isRecord(parsed.data)) throw new HttpError(400, 'Request body must be a JSON object');
      return parsed.data;
    };

    const result = await matched.route.handler({ ctx, req, res, url, params: matched.params, authKind: guard.authKind, body });
    if (result !== undefined) sendJson(res, 200, result);
  } catch (error) {
    if (error instanceof HttpError) sendError(res, error.status, error.message);
    else sendError(res, 500, `Internal error: ${errorMessage(error)}`);
  }
}
