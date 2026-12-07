/**
 * Keeps tool output small for the agent: redacts it, and spills anything over the inline budget
 * to a local artifact file, returning a preview plus the file path.
 */
import { randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { MAX_INLINE_OUTPUT_CHARS } from '../contracts/limits.ts';

export interface GuardOptions {
  readonly artifactsDir: string;
  readonly toolId: string;
  readonly maxInlineChars?: number;
  readonly redact?: (text: string) => string;
  readonly writeFile?: (path: string, data: string) => void;
}

export interface GuardedOutput {
  readonly inlinePayload: unknown;
  readonly spilled: boolean;
  readonly artifactPath?: string;
  readonly totalChars: number;
  readonly redacted: boolean;
}

const MAX_PREVIEW_CHARS = 2_000;

/** `exact` is false when the payload could not round-trip as JSON, so the text is all the redactor saw. */
function serialize(payload: unknown): { text: string; exact: boolean } {
  if (typeof payload === 'string') return { text: payload, exact: true };
  try {
    const json = JSON.stringify(payload);
    if (json !== undefined) return { text: json, exact: true };
  } catch {
    // Circular structures and BigInt fall through to String().
  }
  return { text: String(payload), exact: false };
}

function defaultWriteFile(path: string, data: string): void {
  writeFileSync(path, data, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
}

function safeFilePart(toolId: string): string {
  const cleaned = toolId.replace(/[^a-zA-Z0-9_-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80);
  return cleaned === '' ? 'tool' : cleaned;
}

export function guardToolOutput(payload: unknown, opts: GuardOptions): GuardedOutput {
  const maxInlineChars = Math.max(1, Math.floor(opts.maxInlineChars ?? MAX_INLINE_OUTPUT_CHARS));
  const { text: original, exact } = serialize(payload);
  const text = opts.redact ? opts.redact(original) : original;
  const redacted = text !== original;
  const totalChars = text.length;

  if (totalChars <= maxInlineChars) {
    if (!exact) return { inlinePayload: text, spilled: false, totalChars, redacted };
    if (!redacted) return { inlinePayload: payload, spilled: false, totalChars, redacted };
    // Never hand back the unredacted original: rebuild the payload from the redacted text.
    let inlinePayload: unknown = text;
    if (typeof payload !== 'string') {
      try {
        inlinePayload = JSON.parse(text);
      } catch {
        inlinePayload = text;
      }
    }
    return { inlinePayload, spilled: false, totalChars, redacted };
  }

  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const ext = typeof payload === 'string' ? 'txt' : 'json';
  const artifactPath = join(opts.artifactsDir, `${stamp}-${safeFilePart(opts.toolId)}-${randomBytes(4).toString('hex')}.${ext}`);
  if (opts.writeFile) {
    opts.writeFile(artifactPath, text);
  } else {
    mkdirSync(opts.artifactsDir, { recursive: true, mode: 0o700 });
    defaultWriteFile(artifactPath, text);
  }
  return {
    inlinePayload: {
      truncated: true,
      totalChars,
      preview: text.slice(0, Math.min(MAX_PREVIEW_CHARS, maxInlineChars)),
      artifactPath,
      hint: 'Full redacted output saved to artifactPath. Read only the lines you need.',
    },
    spilled: true,
    artifactPath,
    totalChars,
    redacted,
  };
}
