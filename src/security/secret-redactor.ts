/**
 * Secret redaction for anything the gateway logs, shows in an approval
 * prompt, or hands back to a model.
 *
 * Design rules:
 * - Deterministic and idempotent: redacting already-redacted text changes nothing.
 * - Linear time: every pattern starts on a literal or behind a lookbehind on
 *   its own character class, and every repeat that is followed by more
 *   pattern is bounded, so no input can trigger catastrophic backtracking.
 * - When in doubt, redact more. A lost word is cheap; a leaked key is not.
 */
import type { ApprovalSummaryArgs } from '../contracts/types.ts';

export const REDACTED_MARKER = '<REDACTED>';

const MARK = REDACTED_MARKER;
const MAX_REDACT_ROUNDS = 5;
const MAX_JSON_DEPTH = 24;
const MAX_JSON_NODES = 20_000;
const PREVIEW_MAX_CHARS = 120;
const TARGET_FIELD_MAX_CHARS = 160;
const SUMMARY_MAX_KEYS = 32;

/** Names that mark a value as secret, in assignments, JSON keys and CLI flags. */
const SECRET_NAME_SRC = String.raw`pass(?:word|wd|phrase)|(?<!by|com|tres|sur)pass(?![A-Za-z])|secret|token|authorization|credentials?|(?:api|access|private|signing|encryption|master|ssh|session|client)[_-]?key`;

// --- Pattern sources -------------------------------------------------------

const PEM_LABEL_SRC = String.raw`(?:[A-Z0-9]{1,20} ){0,3}PRIVATE KEY(?: BLOCK)?`;
/** A PEM private key block. An unterminated block is redacted through to the end of input. */
const PEM_RE = new RegExp(String.raw`-----BEGIN ${PEM_LABEL_SRC}-----[\s\S]*?(?:-----END ${PEM_LABEL_SRC}-----|$)`, 'g');
const PEM_BEGIN_RE = new RegExp(String.raw`-----BEGIN ${PEM_LABEL_SRC}-----`);

/** `scheme://user:password@host`: matched from the `://`, so no unbounded scheme scan. */
const URL_CREDENTIALS_RE = /:\/\/[^\s\/@:?#]{1,256}:[^\s\/?#]{1,256}@/g;

const AUTH_SCHEME_RE = /\b(Bearer|Basic)[ \t]{1,4}([A-Za-z0-9._~+\/=-]{8,})/gi;
const STRONG_BEARER_RE = /\bBearer[ \t]{1,4}[A-Za-z0-9._~+\/=-]{16,}/i;
/** A lone lower-case or Capitalised word after "Basic" is prose, not base64 credentials. */
const PROSE_WORD_RE = /^[A-Z]?[a-z]+$/;

const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]+){0,3}/g;

/** Provider tokens recognised by their fixed prefix. */
const PREFIXED_TOKEN_RE = new RegExp(
  String.raw`(?<![A-Za-z0-9_-])(?:` +
    [
      String.raw`gh[pousr]_[A-Za-z0-9]{20,}`, // GitHub
      String.raw`github_pat_[A-Za-z0-9_]{20,}`,
      String.raw`(?:AKIA|ASIA)[A-Z0-9]{16,}`, // AWS access key id
      String.raw`sk-[A-Za-z0-9_-]{16,}`, // Anthropic, OpenAI
      String.raw`(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}`, // Stripe
      String.raw`whsec_[A-Za-z0-9]{16,}`,
      String.raw`xox[baprse]-[A-Za-z0-9-]{10,}`, // Slack
      String.raw`xapp-[A-Za-z0-9-]{10,}`,
      String.raw`AIza[A-Za-z0-9_-]{30,}`, // Google
      String.raw`xai-[A-Za-z0-9_-]{16,}`, // xAI
      String.raw`glpat-[A-Za-z0-9_-]{20,}`, // GitLab
      String.raw`npm_[A-Za-z0-9]{30,}`, // npm
    ].join('|') +
    ')',
  'g',
);

// Value shapes that can follow a secret name. Order matters: closed quotes
// first, then an unterminated quote (rest of the line), then a bare word.
// A closed quote may run on (`'it''s'`, `"a"b`); the run-on stops at JSON punctuation.
const V_RUN_ON = String.raw`[^\s,;:)}\]]*`;
const V_DOUBLE = String.raw`"(?:[^"\\\r\n]|\\.)*"` + V_RUN_ON;
const V_SINGLE = String.raw`'(?:[^'\\\r\n]|\\.)*'` + V_RUN_ON;
const V_ESCAPED = String.raw`\\["'][^\r\n]*?\\["']`;
const V_ESCAPED_OPEN = String.raw`\\["'][^\r\n]*`;
const V_OPEN = String.raw`["'][^\r\n]*`;
const V_AUTH = String.raw`(?:Bearer|Basic)[ \t]+[^\s"']+`;
const V_BARE = String.raw`[^\s"']\S*`;
const V_JSON_OPEN = String.raw`[\[{][^\r\n]*`;
const V_JSON_LITERAL = String.raw`[^\s,}\]"']+`;
const QUOTED_VALUES = [V_DOUBLE, V_SINGLE, V_ESCAPED, V_ESCAPED_OPEN, V_OPEN];
const BARE_VALUE_SRC = [...QUOTED_VALUES, V_AUTH, V_BARE].join('|');
const JSON_VALUE_SRC = [...QUOTED_VALUES, V_JSON_OPEN, V_JSON_LITERAL].join('|');
const SEPARATOR_SRC = String.raw`[ \t]{0,8}(?::|=>?)[ \t]{0,8}`;
const NAME_SUFFIX_SRC = String.raw`[A-Za-z0-9_-]{0,32}`;

/** `"password": "x"`: a secret name that closes a quoted key. */
const QUOTED_KEY_ASSIGNMENT_RE = new RegExp(
  `(${SECRET_NAME_SRC})(${NAME_SUFFIX_SRC})(\\\\?["'])(${SEPARATOR_SRC})(${JSON_VALUE_SRC})`,
  'gi',
);
/** `password=x`, `API_KEY: x`, `client_secret = "x"`. */
const BARE_KEY_ASSIGNMENT_RE = new RegExp(
  `(${SECRET_NAME_SRC})(${NAME_SUFFIX_SRC})()(${SEPARATOR_SRC})(${BARE_VALUE_SRC})`,
  'gi',
);
/** `--password x`, `-token x`, `--client-secret x`. */
const CLI_FLAG_RE = new RegExp(
  String.raw`(?<![A-Za-z0-9_-])(--?(?:[A-Za-z0-9]{1,24}[_-]){0,3}(?:${SECRET_NAME_SRC})(?:[_-][A-Za-z0-9]{1,24}){0,2})([ \t]{1,4})(${BARE_VALUE_SRC})`,
  'gi',
);

const SENSITIVE_KEY_RE = new RegExp(SECRET_NAME_SRC, 'i');
const PLURAL_TOKENS_KEY_RE = /tokens$/i;
const COUNT_VALUE_RE = /^\d{1,12}[,;.)\]}]*$/;
/** Punctuation that may trail an already-redacted bare value. */
const ALREADY_REDACTED_TAIL_RE = /^["'`,;.)\]}]*$/;

// Zero-width and bidirectional controls can hide or reorder what an approver reads.
const INVISIBLE_CHARS_RE = /[­؜​-‏‪-‮⁠-⁩﻿]/g;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f]/g;

// --- Text redaction --------------------------------------------------------

interface PassResult {
  readonly text: string;
  readonly count: number;
}

type Pass = (input: string) => PassResult;

function replacePass(re: RegExp, replacer: (match: string, groups: readonly string[]) => string): Pass {
  return (input) => {
    let count = 0;
    const text = input.replace(re, (match: string, ...rest: unknown[]) => {
      // After the match come the capture groups, then the numeric offset.
      const offsetIndex = rest.findIndex((item) => typeof item === 'number');
      const captures = offsetIndex === -1 ? [] : rest.slice(0, offsetIndex);
      const groups = captures.map((item) => (typeof item === 'string' ? item : ''));
      const replaced = replacer(match, groups);
      if (replaced !== match) count += 1;
      return replaced;
    });
    return { text, count };
  };
}

function hasUnescapedQuote(text: string, quote: string): boolean {
  for (let index = 0; index < text.length; index += 1) {
    const char = text.charAt(index);
    if (char === '\\') index += 1;
    else if (char === quote) return true;
  }
  return false;
}

/**
 * The redacted form of one assignment value, or `null` when it is already
 * redacted. A cleanly quoted value keeps its quotes; anything else (an
 * unterminated quote, `'a''b'`, a bare word) becomes the bare marker.
 */
function redactAssignedValue(value: string): string | null {
  const first = value.charAt(0);
  if (first === '"' || first === "'") {
    if (value.length >= 2 && value.endsWith(first)) {
      const inner = value.slice(1, -1);
      if (inner === MARK) return null;
      if (!hasUnescapedQuote(inner, first)) return `${first}${MARK}${first}`;
    }
    return MARK;
  }
  const escapedQuote = value.slice(0, 2);
  if (escapedQuote === '\\"' || escapedQuote === "\\'") {
    if (value.length >= 4 && value.endsWith(escapedQuote)) {
      return value.slice(2, -2) === MARK ? null : `${escapedQuote}${MARK}${escapedQuote}`;
    }
    return MARK;
  }
  if (value.startsWith(MARK) && ALREADY_REDACTED_TAIL_RE.test(value.slice(MARK.length))) return null;
  return MARK;
}

/** `max_tokens: 4096` is a count, not a credential. */
function isTokenCount(name: string, suffix: string, value: string): boolean {
  return name.toLowerCase() === 'token' && suffix.toLowerCase() === 's' && COUNT_VALUE_RE.test(value);
}

function assignmentReplacer(match: string, groups: readonly string[]): string {
  // Groups: name, suffix, key-closing quote (may be empty), separator, value.
  const [name = '', suffix = '', keyQuote = '', separator = '', value = ''] = groups;
  if (isTokenCount(name, suffix, value)) return match;
  const redacted = redactAssignedValue(value);
  if (redacted === null) return match;
  return `${name}${suffix}${keyQuote}${separator}${redacted}`;
}

const redactPem = replacePass(PEM_RE, () => MARK);
const redactUrlCredentials = replacePass(URL_CREDENTIALS_RE, () => `://${MARK}@`);
const redactAuthScheme = replacePass(AUTH_SCHEME_RE, (match, [scheme = '', token = '']) => {
  if (scheme.toLowerCase() === 'basic' && PROSE_WORD_RE.test(token)) return match;
  return `${scheme} ${MARK}`;
});
const redactJwt = replacePass(JWT_RE, () => MARK);
const redactPrefixedTokens = replacePass(PREFIXED_TOKEN_RE, () => MARK);
const redactQuotedKeyAssignments = replacePass(QUOTED_KEY_ASSIGNMENT_RE, assignmentReplacer);
const redactBareKeyAssignments = replacePass(BARE_KEY_ASSIGNMENT_RE, assignmentReplacer);
const redactCliFlags = replacePass(CLI_FLAG_RE, (match, [flag = '', gap = '', value = '']) => {
  const redacted = redactAssignedValue(value);
  return redacted === null ? match : `${flag}${gap}${redacted}`;
});

const ALL_PASSES: readonly Pass[] = [
  redactPem,
  redactUrlCredentials,
  redactAuthScheme,
  redactJwt,
  redactPrefixedTokens,
  redactQuotedKeyAssignments,
  redactBareKeyAssignments,
  redactCliFlags,
];

/** Passes whose match alone is strong evidence of secret material. */
const HIGH_CONFIDENCE_PASSES: readonly Pass[] = [
  redactUrlCredentials,
  redactJwt,
  redactPrefixedTokens,
  redactQuotedKeyAssignments,
  redactBareKeyAssignments,
  redactCliFlags,
];

function runPasses(input: string): PassResult {
  let text = input;
  let count = 0;
  for (const pass of ALL_PASSES) {
    const result = pass(text);
    text = result.text;
    count += result.count;
  }
  return { text, count };
}

/**
 * Replace secret material in `input` with `<REDACTED>`.
 * The passes repeat until the text stops changing, so the result is a fixed
 * point: `redactSecrets(redactSecrets(x).text).text === redactSecrets(x).text`.
 */
export function redactSecrets(input: string): { readonly text: string; readonly redactedCount: number } {
  if (typeof input !== 'string' || input.length === 0) return { text: '', redactedCount: 0 };
  let text = input;
  let redactedCount = 0;
  for (let round = 0; round < MAX_REDACT_ROUNDS; round += 1) {
    const result = runPasses(text);
    redactedCount += result.count;
    if (result.text === text) break;
    text = result.text;
  }
  return { text, redactedCount };
}

/**
 * True when `text` holds high-confidence secret material: a PEM private key,
 * a provider token, a JWT, credentials in a URL, a long bearer token, or an
 * explicit secret assignment. Used to flag clipboard reads.
 */
export function isSecretClipboardText(text: string): boolean {
  if (typeof text !== 'string' || text.length === 0) return false;
  if (PEM_BEGIN_RE.test(text) || STRONG_BEARER_RE.test(text)) return true;
  return HIGH_CONFIDENCE_PASSES.some((pass) => pass(text).count > 0);
}

// --- Structured redaction --------------------------------------------------

interface WalkState {
  readonly ancestors: WeakSet<object>;
  nodes: number;
}

function setOwn(target: Record<string, unknown>, key: string, value: unknown): void {
  // defineProperty, not assignment: an own "__proto__" key must stay plain data.
  Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true });
}

function redactSensitiveKeyValue(key: string, value: unknown): unknown {
  if (value === null || value === undefined || typeof value === 'boolean') return value;
  if (typeof value === 'number' && PLURAL_TOKENS_KEY_RE.test(key)) return value;
  return MARK;
}

function walkJson(value: unknown, depth: number, state: WalkState): unknown {
  if (typeof value === 'string') return redactSecrets(value).text;
  if (value === null || value === undefined || typeof value === 'number' || typeof value === 'boolean') {
    return value;
  }
  if (typeof value === 'bigint') return value.toString();
  if (typeof value !== 'object') return '[unserializable]';

  state.nodes += 1;
  if (state.nodes > MAX_JSON_NODES) return '[REDACTED: too large]';
  if (depth >= MAX_JSON_DEPTH) return '[REDACTED: too deep]';
  if (state.ancestors.has(value)) return '[REDACTED: circular]';
  if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) {
    return `[binary, ${value.byteLength} bytes]`;
  }

  state.ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => walkJson(item, depth + 1, state));
    }
    if (value instanceof Date) {
      return Number.isNaN(value.getTime()) ? null : value.toISOString();
    }
    if (value instanceof Error) {
      return { name: value.name, message: redactSecrets(String(value.message)).text };
    }
    if (value instanceof Map) {
      return Array.from(value.entries(), (entry) => walkJson(entry, depth + 1, state));
    }
    if (value instanceof Set) {
      return Array.from(value.values(), (item) => walkJson(item, depth + 1, state));
    }
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value)) {
      let child: unknown;
      try {
        child = (value as Record<string, unknown>)[key];
      } catch {
        child = '[unreadable]';
      }
      const safeKey = redactSecrets(key).text;
      const safeChild = SENSITIVE_KEY_RE.test(key)
        ? redactSensitiveKeyValue(key, child)
        : walkJson(child, depth + 1, state);
      setOwn(out, safeKey, safeChild);
    }
    return out;
  } finally {
    state.ancestors.delete(value);
  }
}

/**
 * Deep-copy a JSON-like value with every string redacted and every value
 * under a secret-looking key replaced. Cycles, over-deep nesting and
 * oversized inputs become placeholders: the raw value is never returned.
 */
export function redactJsonValue(value: unknown, depth: number = 0): unknown {
  const startDepth = Number.isInteger(depth) && depth > 0 ? depth : 0;
  try {
    return walkJson(value, startDepth, { ancestors: new WeakSet<object>(), nodes: 0 });
  } catch {
    return '[REDACTED: unreadable value]';
  }
}

// --- Approval summaries ----------------------------------------------------

/** Tools whose free text is typed or copied verbatim and must never be shown or logged. */
const TEXT_OMITTED_TOOLS: ReadonlySet<string> = new Set(['desktop.type', 'clipboard.write']);
const APP_KEYS: readonly string[] = ['app', 'targetapp', 'appname', 'application', 'processname', 'process'];
const WINDOW_KEYS: readonly string[] = ['windowtitle', 'titlecontains', 'targetwindow', 'window', 'filter'];
const PATH_KEYS: readonly string[] = [
  'targetpath',
  'path',
  'filepath',
  'file',
  'imagepath',
  'videopath',
  'outputpath',
  'cwd',
  'directory',
  'dir',
];
const TARGET_KEYS: ReadonlySet<string> = new Set([...APP_KEYS, ...WINDOW_KEYS, ...PATH_KEYS]);

function clip(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  let cut = text.slice(0, maxChars - 1);
  const last = cut.charCodeAt(cut.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) cut = cut.slice(0, -1); // never split a surrogate pair
  return `${cut}…`;
}

/** Single-line, printable text: no control, zero-width or bidi characters. */
function toDisplayText(text: string): string {
  return text.replace(INVISIBLE_CHARS_RE, '').replace(CONTROL_CHARS_RE, ' ').replace(/\s+/g, ' ').trim();
}

/** Redact first, then clean, then cut: a secret cut in half would stop matching. */
function sanitizeField(value: string, maxChars: number): string {
  return clip(toDisplayText(redactSecrets(value).text), maxChars);
}

function pickTarget(args: Readonly<Record<string, unknown>>, lowerToKey: ReadonlyMap<string, string>, names: readonly string[]): string | undefined {
  for (const name of names) {
    const key = lowerToKey.get(name);
    if (key === undefined) continue;
    const value = args[key];
    if (typeof value !== 'string') continue;
    const clean = sanitizeField(value, TARGET_FIELD_MAX_CHARS);
    if (clean.length > 0) return clean;
  }
  return undefined;
}

function renderPreviewValue(value: unknown): string {
  if (typeof value === 'string') return JSON.stringify(clip(toDisplayText(value), 80));
  if (value === null || value === undefined || typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  try {
    return clip(toDisplayText(JSON.stringify(value) ?? '[unrenderable]'), 80);
  } catch {
    return '[unrenderable]';
  }
}

function omittedText(key: string, value: unknown): string {
  const label = key.toLowerCase() === 'text' ? 'text omitted' : 'omitted';
  return typeof value === 'string' ? `[${label}, ${value.length} chars]` : `[${label}]`;
}

/**
 * Describe a tool call for an approval prompt using metadata only: the
 * argument names, the sanitized target app, window and path, and a short
 * redacted preview. For `desktop.type` and `clipboard.write` the text itself
 * never enters the summary; only its length does.
 */
export function summarizeRedactedArgs(toolId: string, args: Readonly<Record<string, unknown>>): ApprovalSummaryArgs {
  try {
    if (typeof args !== 'object' || args === null || Array.isArray(args)) return { keys: [] };
    const rawKeys = Object.keys(args).slice(0, SUMMARY_MAX_KEYS);
    const keys = rawKeys.map((key) => sanitizeField(key, 64));
    const lowerToKey = new Map<string, string>();
    for (const key of rawKeys) {
      const lower = key.toLowerCase();
      if (!lowerToKey.has(lower)) lowerToKey.set(lower, key);
    }

    const omitText = TEXT_OMITTED_TOOLS.has(String(toolId).trim().toLowerCase());
    const parts: string[] = [];
    for (const key of rawKeys) {
      const value = args[key];
      const isTarget = TARGET_KEYS.has(key.toLowerCase());
      let rendered: string;
      const isTextKey = key.toLowerCase() === 'text';
      if (omitText && !isTarget && (isTextKey || typeof value === 'string' || (typeof value === 'object' && value !== null))) {
        // Decided before any other handling: the raw text is never copied, redacted or cut.
        rendered = omittedText(key, value);
      } else {
        const safe = redactJsonValue({ [key]: value });
        const safeValue = typeof safe === 'object' && safe !== null ? Object.values(safe)[0] : MARK;
        rendered = renderPreviewValue(safeValue);
      }
      parts.push(`${sanitizeField(key, 32)}=${rendered}`);
    }

    const targetApp = pickTarget(args, lowerToKey, APP_KEYS);
    const targetWindow = pickTarget(args, lowerToKey, WINDOW_KEYS);
    const targetPath = pickTarget(args, lowerToKey, PATH_KEYS);
    const preview = parts.length > 0 ? sanitizeField(parts.join(', '), PREVIEW_MAX_CHARS) : '';
    return {
      keys,
      ...(targetApp !== undefined ? { targetApp } : {}),
      ...(targetWindow !== undefined ? { targetWindow } : {}),
      ...(targetPath !== undefined ? { targetPath } : {}),
      ...(preview.length > 0 ? { preview } : {}),
    };
  } catch {
    return { keys: [], preview: '[summary unavailable]' };
  }
}
