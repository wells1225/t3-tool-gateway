/**
 * Zero-dependency JSON-RPC 2.0 helpers for the stdio MCP server. Every error message and
 * tool result text passes through the secret redactor before it leaves the process.
 */
import type { McpToolCallResult } from '../contracts/index.ts';
import { redactJsonValue, redactSecrets } from '../security/index.ts';

export { McpFrameDecoder, FrameTooLargeError } from '../runtime/frame-decoder.ts';

export type JsonRpcId = string | number | null;
export type FrameFormat = 'content-length' | 'ndjson';

export const JSON_RPC_PARSE_ERROR = -32700;
export const JSON_RPC_INVALID_REQUEST = -32600;
export const JSON_RPC_METHOD_NOT_FOUND = -32601;
export const JSON_RPC_INVALID_PARAMS = -32602;
export const JSON_RPC_INTERNAL_ERROR = -32603;

export interface JsonRpcSuccess {
  readonly jsonrpc: '2.0';
  readonly id: JsonRpcId;
  readonly result: unknown;
}

export interface JsonRpcFailure {
  readonly jsonrpc: '2.0';
  readonly id: JsonRpcId;
  readonly error: { readonly code: number; readonly message: string };
}

export type JsonRpcResponse = JsonRpcSuccess | JsonRpcFailure;

/** What one decoded frame is, from the server's point of view. */
export type IncomingMessage =
  | { readonly kind: 'request'; readonly id: string | number; readonly method: string; readonly params: unknown }
  | { readonly kind: 'notification'; readonly method: string; readonly params: unknown }
  /** A reply to a server-initiated request. This server sends none, so these are dropped. */
  | { readonly kind: 'response' }
  | { readonly kind: 'invalid'; readonly id: JsonRpcId };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isRequestId(value: unknown): value is string | number {
  return typeof value === 'string' || (typeof value === 'number' && Number.isFinite(value));
}

export function classifyMessage(message: unknown): IncomingMessage {
  if (!isRecord(message) || message['jsonrpc'] !== '2.0') {
    return { kind: 'invalid', id: isRecord(message) && isRequestId(message['id']) ? message['id'] : null };
  }
  const method = message['method'];
  const hasId = 'id' in message && message['id'] !== undefined;
  if (typeof method !== 'string') {
    if (hasId && ('result' in message || 'error' in message)) return { kind: 'response' };
    return { kind: 'invalid', id: isRequestId(message['id']) ? message['id'] : null };
  }
  if (!hasId) return { kind: 'notification', method, params: message['params'] };
  const id = message['id'];
  if (!isRequestId(id)) return { kind: 'invalid', id: null };
  return { kind: 'request', id, method, params: message['params'] };
}

export function makeJsonRpcResult(id: JsonRpcId, result: unknown): JsonRpcSuccess {
  return { jsonrpc: '2.0', id, result };
}

export function makeJsonRpcError(id: JsonRpcId, code: number, message: string): JsonRpcFailure {
  const text = typeof message === 'string' && message.length > 0 ? message : 'Error';
  return { jsonrpc: '2.0', id, error: { code, message: redactSecrets(text).text } };
}

/** Wraps any payload as MCP text content: structural redaction first, then a text pass over the JSON. */
export function makeTextToolResult(payload: unknown, isError = false): McpToolCallResult {
  let text: string;
  if (typeof payload === 'string') {
    text = payload;
  } else {
    const redacted = redactJsonValue(payload);
    text = typeof redacted === 'string' ? redacted : (JSON.stringify(redacted, null, 2) ?? 'null');
  }
  return {
    content: [{ type: 'text', text: redactSecrets(text).text }],
    ...(isError ? { isError: true } : {}),
  };
}

export function serializeFrame(response: JsonRpcResponse, format: FrameFormat): string {
  const body = JSON.stringify(response);
  return format === 'content-length' ? `Content-Length: ${Buffer.byteLength(body, 'utf8')}\r\n\r\n${body}` : `${body}\n`;
}

/**
 * Reads the framing from the first non-whitespace bytes of a stream. Returns null until
 * there is enough to tell. A client keeps one framing per connection, so the first frame decides.
 */
export function detectFrameFormat(chunk: Buffer): FrameFormat | null {
  const text = chunk.toString('latin1').trimStart();
  if (text.length === 0) return null;
  const prefix = 'content-length';
  const head = text.slice(0, prefix.length).toLowerCase();
  if (prefix.startsWith(head)) return head.length === prefix.length ? 'content-length' : null;
  return 'ndjson';
}
