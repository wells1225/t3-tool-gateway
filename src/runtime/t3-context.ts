/**
 * Read-only lookup of the T3 Code thread and project behind a tool request,
 * so approval cards and status can say who is asking.
 *
 * Boundary rules:
 * - Reads exactly two files under `<t3Home>/userdata`: `server-runtime.json`
 *   (allowlisted fields only) and `statev2.sqlite` (three projection tables,
 *   explicit columns only). Nothing else in T3's home is touched, so secrets,
 *   auth sessions, pairing links and peer links stay out of reach.
 * - Every path is refused when it, or any ancestor, is a symbolic link or
 *   junction, and the database must be a plain single-link file.
 * - The database is opened read-only, queried once and closed at once, so no
 *   long-lived lock is held on T3 Code's live state.
 * - Every lookup degrades to `undefined` and never throws.
 * - Every string returned is stripped of control and invisible characters,
 *   redacted and capped.
 */
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { assertNoSymlinkPath, safeReadFile } from '../security/safe-fs.ts';
import { redactSecrets } from '../security/secret-redactor.ts';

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

export interface T3ContextResolverOptions {
  /** Defaults to `T3CODE_HOME`, then `~/.t3`. */
  readonly t3HomeDir?: string;
  /** Defaults to 5000 ms. */
  readonly cacheTtlMs?: number;
  /** Defaults to 512 MiB. A larger database is not opened. */
  readonly maxDbBytes?: number;
  readonly isProcessAlive?: (pid: number) => boolean;
  readonly now?: () => number;
}

export interface T3ContextQuery {
  readonly threadId?: string;
  readonly projectPath?: string;
}

export interface T3ContextResolver {
  resolveT3ApprovalContext(query: T3ContextQuery): T3ApprovalContext | undefined;
  readT3RuntimeSummary(): T3RuntimeSummary;
}

const DEFAULT_CACHE_TTL_MS = 5000;
const DEFAULT_MAX_DB_BYTES = 512 * 1024 * 1024;
const MAX_RUNTIME_FILE_BYTES = 64 * 1024;
const MAX_CACHE_ENTRIES = 64;
const MAX_FIELD_CHARS = 160;
const MAX_QUERY_CHARS = 4096;
const DB_BUSY_TIMEOUT_MS = 200;
const IS_WINDOWS = process.platform === 'win32';

const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f]/g;
const INVISIBLE_CHARS_RE = /[­؜​-‏‪-‮⁠-⁩﻿]/g;

/** Strip, redact, then cap: capping last keeps a cut token from slipping under a pattern's minimum length. */
function sanitizeField(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const stripped = value.replace(CONTROL_CHARS_RE, ' ').replace(INVISIBLE_CHARS_RE, '');
  const redacted = redactSecrets(stripped).text.replace(/\s+/g, ' ').trim();
  if (redacted.length === 0) return undefined;
  const chars = Array.from(redacted);
  return chars.length <= MAX_FIELD_CHARS ? redacted : `${chars.slice(0, MAX_FIELD_CHARS - 1).join('')}…`;
}

function sanitizeOrigin(value: unknown): string | undefined {
  if (typeof value !== 'string' || value.length > MAX_QUERY_CHARS) return undefined;
  try {
    const url = new URL(value);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return undefined;
    return sanitizeField(url.origin);
  } catch {
    return undefined;
  }
}

function defaultIsProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/** Forward slashes, no trailing slash, case-folded on Windows. */
function normalizePath(value: string): string {
  let normalized = value.replace(/\\/g, '/');
  while (normalized.length > 1 && normalized.endsWith('/') && !/^[A-Za-z]:\/$/.test(normalized)) {
    normalized = normalized.slice(0, -1);
  }
  return IS_WINDOWS ? normalized.toLowerCase() : normalized;
}

/** Length of `root` when `candidate` is `root` or lies inside it on a segment boundary, else -1. */
function prefixMatchLength(candidate: string, root: string): number {
  if (root.length === 0) return -1;
  if (candidate === root) return root.length;
  const withSlash = root.endsWith('/') ? root : `${root}/`;
  return candidate.startsWith(withSlash) ? root.length : -1;
}

function loadSqlite(): typeof import('node:sqlite') | undefined {
  try {
    return process.getBuiltinModule('node:sqlite');
  } catch {
    return undefined;
  }
}

/** True when `filePath` is a plain, single-link file reached through no link. */
function isPlainFile(filePath: string, maxBytes: number): boolean {
  try {
    assertNoSymlinkPath(filePath);
    const stats = fs.lstatSync(filePath);
    return stats.isFile() && !stats.isSymbolicLink() && stats.nlink === 1 && stats.size <= maxBytes;
  } catch {
    return false;
  }
}

interface ThreadRow {
  readonly threadId: string;
  readonly title: unknown;
  readonly branch: unknown;
  readonly projectTitle: unknown;
}

interface Schema {
  readonly threads: boolean;
  readonly threadsUpdatedAt: boolean;
  readonly v2Threads: boolean;
  readonly projects: boolean;
}

const THREADS_COLUMNS = ['thread_id', 'project_id', 'title', 'branch', 'worktree_path', 'deleted_at'];
const V2_THREADS_COLUMNS = ['thread_id', 'project_id', 'title', 'deleted_at'];
const PROJECTS_COLUMNS = ['project_id', 'title', 'workspace_root', 'deleted_at'];

function tableColumns(db: DatabaseSync, table: string): ReadonlySet<string> {
  const exists = db.prepare(`SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?`).get(table);
  if (exists === undefined) return new Set();
  const rows = db.prepare(`SELECT name FROM pragma_table_info(?)`).all(table);
  return new Set(rows.map((row) => String(row.name)));
}

function hasAll(columns: ReadonlySet<string>, required: readonly string[]): boolean {
  return required.every((column) => columns.has(column));
}

function readSchema(db: DatabaseSync): Schema {
  const threads = tableColumns(db, 'projection_threads');
  return {
    threads: hasAll(threads, THREADS_COLUMNS),
    threadsUpdatedAt: threads.has('updated_at'),
    v2Threads: hasAll(tableColumns(db, 'orchestration_v2_projection_threads'), V2_THREADS_COLUMNS),
    projects: hasAll(tableColumns(db, 'projection_projects'), PROJECTS_COLUMNS),
  };
}

function projectTitleSql(schema: Schema, alias: string): string {
  return schema.projects
    ? `(SELECT p.title FROM projection_projects p WHERE p.project_id = ${alias}.project_id AND p.deleted_at IS NULL)`
    : 'NULL';
}

function threadById(db: DatabaseSync, schema: Schema, threadId: string): ThreadRow | undefined {
  if (schema.threads) {
    const row = db
      .prepare(
        `SELECT t.thread_id AS threadId, t.title AS title, t.branch AS branch, ${projectTitleSql(schema, 't')} AS projectTitle
         FROM projection_threads t WHERE t.thread_id = ? AND t.deleted_at IS NULL`,
      )
      .get(threadId);
    if (row !== undefined) return row as unknown as ThreadRow;
  }
  if (schema.v2Threads) {
    const row = db
      .prepare(
        `SELECT t.thread_id AS threadId, t.title AS title, NULL AS branch, ${projectTitleSql(schema, 't')} AS projectTitle
         FROM orchestration_v2_projection_threads t WHERE t.thread_id = ? AND t.deleted_at IS NULL`,
      )
      .get(threadId);
    if (row !== undefined) return row as unknown as ThreadRow;
  }
  return undefined;
}

/** The thread whose worktree holds `target`: longest worktree first, then most recently updated. */
function threadByWorktree(db: DatabaseSync, schema: Schema, target: string): ThreadRow | undefined {
  if (!schema.threads) return undefined;
  const order = schema.threadsUpdatedAt ? 't.updated_at DESC, t.rowid DESC' : 't.rowid DESC';
  const statement = db.prepare(
    `SELECT t.thread_id AS threadId, t.title AS title, t.branch AS branch, t.worktree_path AS worktreePath,
            ${projectTitleSql(schema, 't')} AS projectTitle
     FROM projection_threads t
     WHERE t.deleted_at IS NULL AND t.worktree_path IS NOT NULL AND t.worktree_path <> ''
     ORDER BY ${order}`,
  );
  let best: ThreadRow | undefined;
  let bestLength = -1;
  for (const row of statement.iterate()) {
    if (typeof row.worktreePath !== 'string') continue;
    const length = prefixMatchLength(target, normalizePath(row.worktreePath));
    if (length > bestLength) {
      best = row as unknown as ThreadRow;
      bestLength = length;
    }
  }
  return best;
}

/** The title of the project whose workspace root is the longest prefix of `target`. */
function projectTitleByRoot(db: DatabaseSync, schema: Schema, target: string): unknown {
  if (!schema.projects) return undefined;
  const rows = db
    .prepare(
      `SELECT title, workspace_root AS workspaceRoot FROM projection_projects
       WHERE deleted_at IS NULL AND workspace_root IS NOT NULL AND workspace_root <> ''`,
    )
    .all();
  let best: unknown;
  let bestLength = -1;
  for (const row of rows) {
    if (typeof row.workspaceRoot !== 'string') continue;
    const length = prefixMatchLength(target, normalizePath(row.workspaceRoot));
    if (length > bestLength) {
      best = row.title;
      bestLength = length;
    }
  }
  return best;
}

function buildContext(fields: {
  threadId?: unknown;
  threadTitle?: unknown;
  projectTitle?: unknown;
  branch?: unknown;
}): T3ApprovalContext | undefined {
  const context: { threadId?: string; threadTitle?: string; projectTitle?: string; branch?: string } = {};
  const threadId = sanitizeField(fields.threadId);
  const threadTitle = sanitizeField(fields.threadTitle);
  const projectTitle = sanitizeField(fields.projectTitle);
  const branch = sanitizeField(fields.branch);
  if (threadId !== undefined) context.threadId = threadId;
  if (threadTitle !== undefined) context.threadTitle = threadTitle;
  if (projectTitle !== undefined) context.projectTitle = projectTitle;
  if (branch !== undefined) context.branch = branch;
  return Object.keys(context).length === 0 ? undefined : context;
}

/**
 * A passed thread id is authoritative: when it is not found, a path match
 * contributes only the project title, never another thread's title or branch.
 */
function lookup(db: DatabaseSync, threadId: string | undefined, target: string | undefined): T3ApprovalContext | undefined {
  const schema = readSchema(db);
  if (threadId !== undefined) {
    const row = threadById(db, schema, threadId);
    if (row !== undefined) {
      return buildContext({ threadId: row.threadId, threadTitle: row.title, projectTitle: row.projectTitle, branch: row.branch });
    }
  }
  if (target === undefined) return buildContext({ threadId });
  const worktreeRow = threadByWorktree(db, schema, target);
  if (threadId !== undefined) {
    const projectTitle = worktreeRow?.projectTitle ?? projectTitleByRoot(db, schema, target);
    return buildContext({ threadId, projectTitle });
  }
  if (worktreeRow !== undefined) {
    return buildContext({
      threadId: worktreeRow.threadId,
      threadTitle: worktreeRow.title,
      projectTitle: worktreeRow.projectTitle,
      branch: worktreeRow.branch,
    });
  }
  return buildContext({ projectTitle: projectTitleByRoot(db, schema, target) });
}

function positiveOr(value: number | undefined, fallback: number): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : fallback;
}

export function createT3ContextResolver(options: T3ContextResolverOptions = {}): T3ContextResolver {
  const envHome = process.env['T3CODE_HOME'];
  const t3Home = path.resolve(
    options.t3HomeDir ?? (envHome !== undefined && envHome.trim().length > 0 ? envHome.trim() : path.join(os.homedir(), '.t3')),
  );
  const userdata = path.join(t3Home, 'userdata');
  const runtimePath = path.join(userdata, 'server-runtime.json');
  const dbPath = path.join(userdata, 'statev2.sqlite');
  const cacheTtlMs = positiveOr(options.cacheTtlMs, DEFAULT_CACHE_TTL_MS);
  const maxDbBytes = positiveOr(options.maxDbBytes, DEFAULT_MAX_DB_BYTES);
  const isProcessAlive = options.isProcessAlive ?? defaultIsProcessAlive;
  const now = options.now ?? Date.now;
  const cache = new Map<string, { readonly expiresAt: number; readonly value: T3ApprovalContext | undefined }>();

  function withDatabase(run: (db: DatabaseSync) => T3ApprovalContext | undefined): T3ApprovalContext | undefined | null {
    if (!isPlainFile(dbPath, maxDbBytes)) return null;
    try {
      assertNoSymlinkPath(`${dbPath}-wal`);
      assertNoSymlinkPath(`${dbPath}-shm`);
    } catch {
      return null;
    }
    const sqlite = loadSqlite();
    if (sqlite === undefined) return null;
    let db: DatabaseSync | undefined;
    try {
      db = new sqlite.DatabaseSync(dbPath, { readOnly: true, timeout: DB_BUSY_TIMEOUT_MS });
      return run(db);
    } catch {
      return null;
    } finally {
      try {
        db?.close();
      } catch {
        // Already closed or never opened.
      }
    }
  }

  function resolveUncached(threadId: string | undefined, target: string | undefined): T3ApprovalContext | undefined {
    const result = withDatabase((db) => lookup(db, threadId, target));
    return result === null ? buildContext({ threadId }) : result;
  }

  function resolveT3ApprovalContext(query: T3ContextQuery): T3ApprovalContext | undefined {
    const rawThreadId = typeof query.threadId === 'string' ? query.threadId.trim() : '';
    const threadId = rawThreadId.length > 0 && rawThreadId.length <= MAX_QUERY_CHARS ? rawThreadId : undefined;
    const rawPath = typeof query.projectPath === 'string' ? query.projectPath.trim() : '';
    const target =
      rawPath.length > 0 && rawPath.length <= MAX_QUERY_CHARS && !rawPath.includes('\0')
        ? normalizePath(path.resolve(rawPath))
        : undefined;
    if (threadId === undefined && target === undefined) return undefined;

    const key = `${threadId ?? ''}\0${target ?? ''}`;
    const at = now();
    const hit = cache.get(key);
    if (hit !== undefined && hit.expiresAt > at) return hit.value;

    let value: T3ApprovalContext | undefined;
    try {
      value = resolveUncached(threadId, target);
    } catch {
      value = buildContext({ threadId });
    }
    cache.delete(key);
    cache.set(key, { expiresAt: at + cacheTtlMs, value });
    while (cache.size > MAX_CACHE_ENTRIES) {
      const oldest = cache.keys().next().value;
      if (oldest === undefined) break;
      cache.delete(oldest);
    }
    return value;
  }

  function readRuntimeFile(): Record<string, unknown> | undefined {
    try {
      const text = safeReadFile(runtimePath, MAX_RUNTIME_FILE_BYTES);
      if (text === null) return undefined;
      const parsed: unknown = JSON.parse(text);
      return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : undefined;
    } catch {
      return undefined;
    }
  }

  function readT3RuntimeSummary(): T3RuntimeSummary {
    const runtime = readRuntimeFile();
    const detected = runtime !== undefined || isPlainFile(dbPath, maxDbBytes);
    if (runtime === undefined) return { detected, running: false };

    const pid = runtime['pid'];
    let running = false;
    if (typeof pid === 'number' && Number.isSafeInteger(pid) && pid > 0) {
      try {
        running = isProcessAlive(pid) === true;
      } catch {
        running = false;
      }
    }
    const summary: { detected: boolean; running: boolean; serverVersion?: string; origin?: string } = { detected, running };
    const serverVersion = sanitizeField(runtime['serverVersion']);
    const origin = sanitizeOrigin(runtime['origin']);
    if (serverVersion !== undefined) summary.serverVersion = serverVersion;
    if (origin !== undefined) summary.origin = origin;
    return summary;
  }

  return { resolveT3ApprovalContext, readT3RuntimeSummary };
}
