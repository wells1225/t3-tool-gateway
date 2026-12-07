/**
 * Incremental JSON-RPC frame decoder for MCP stdio streams. Accepts both NDJSON lines and
 * `Content-Length` framed messages, bounded by MAX_MCP_FRAME_BYTES.
 */
import { MAX_MCP_FRAME_BYTES } from '../contracts/limits.ts';

const MAX_HEADER_BYTES = 8 * 1024;
const HEADER_PREFIX = 'content-length';

export class FrameTooLargeError extends Error {
  constructor(bytes: number, limit: number) {
    super(`MCP frame of ${bytes} bytes exceeds the ${limit} byte limit`);
    this.name = 'FrameTooLargeError';
  }
}

function isWhitespace(byte: number): boolean {
  return byte === 0x20 || byte === 0x09 || byte === 0x0a || byte === 0x0d;
}

export class McpFrameDecoder {
  #buffer: Buffer = Buffer.alloc(0);
  readonly #maxFrameBytes: number;
  /** Lines on stdout that were not JSON (servers sometimes log there). */
  skippedLines = 0;

  constructor(maxFrameBytes: number = MAX_MCP_FRAME_BYTES) {
    this.#maxFrameBytes = maxFrameBytes;
  }

  /** Feeds a chunk and returns every complete message it finishes. Throws FrameTooLargeError. */
  push(chunk: Buffer): unknown[] {
    this.#buffer = this.#buffer.length === 0 ? chunk : Buffer.concat([this.#buffer, chunk]);
    const messages: unknown[] = [];
    for (;;) {
      let start = 0;
      while (start < this.#buffer.length && isWhitespace(this.#buffer[start] ?? 0)) start += 1;
      if (start > 0) this.#buffer = this.#buffer.subarray(start);
      if (this.#buffer.length === 0) break;

      const head = this.#buffer.subarray(0, HEADER_PREFIX.length).toString('latin1').toLowerCase();
      const consumed = HEADER_PREFIX.startsWith(head) ? this.#readFramed(messages) : this.#readLine(messages);
      if (!consumed) break;
    }
    return messages;
  }

  #readFramed(messages: unknown[]): boolean {
    if (this.#buffer.length < HEADER_PREFIX.length) return false;
    const crlf = this.#buffer.indexOf('\r\n\r\n');
    const lf = this.#buffer.indexOf('\n\n');
    const headerEnd = crlf !== -1 && (lf === -1 || crlf < lf) ? crlf : lf;
    if (headerEnd === -1) {
      if (this.#buffer.length > MAX_HEADER_BYTES) throw new FrameTooLargeError(this.#buffer.length, MAX_HEADER_BYTES);
      return false;
    }
    const bodyStart = headerEnd + (headerEnd === crlf ? 4 : 2);
    const header = this.#buffer.subarray(0, headerEnd).toString('latin1');
    const match = /content-length\s*:\s*(\d+)/i.exec(header);
    const length = match?.[1] === undefined ? Number.NaN : Number(match[1]);
    if (!Number.isSafeInteger(length)) {
      this.#buffer = this.#buffer.subarray(bodyStart);
      this.skippedLines += 1;
      return true;
    }
    if (length > this.#maxFrameBytes) throw new FrameTooLargeError(length, this.#maxFrameBytes);
    if (this.#buffer.length < bodyStart + length) return false;
    const body = this.#buffer.subarray(bodyStart, bodyStart + length).toString('utf8');
    this.#buffer = this.#buffer.subarray(bodyStart + length);
    this.#parseInto(body, messages);
    return true;
  }

  #readLine(messages: unknown[]): boolean {
    const newline = this.#buffer.indexOf(0x0a);
    if (newline === -1) {
      if (this.#buffer.length > this.#maxFrameBytes) throw new FrameTooLargeError(this.#buffer.length, this.#maxFrameBytes);
      return false;
    }
    if (newline > this.#maxFrameBytes) throw new FrameTooLargeError(newline, this.#maxFrameBytes);
    const line = this.#buffer.subarray(0, newline).toString('utf8').trim();
    this.#buffer = this.#buffer.subarray(newline + 1);
    if (line !== '') this.#parseInto(line, messages);
    return true;
  }

  #parseInto(text: string, messages: unknown[]): void {
    try {
      messages.push(JSON.parse(text));
    } catch {
      this.skippedLines += 1;
    }
  }
}
