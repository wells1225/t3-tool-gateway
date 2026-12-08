/** A throwaway T3 Code home with one project and one thread, as T3 Code's own state database stores them. */
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { T3ApprovalContext, T3RuntimeSummary } from '../../src/contracts/index.ts';
import { createT3ContextResolver } from '../../src/runtime/index.ts';
import type { T3ContextResolver } from '../../src/runtime/index.ts';

export const T3_THREAD_ID = 'thread-wire-approvals';

/** What an approval card should name for `T3_THREAD_ID`, or for any path inside its worktree. */
export const T3_EXPECTED_CONTEXT: T3ApprovalContext = {
  threadId: T3_THREAD_ID,
  threadTitle: 'Wire approvals to threads',
  projectTitle: 'Tool Gateway',
  branch: 'wells/t3-attribution',
};

export const T3_EXPECTED_RUNTIME: T3RuntimeSummary = {
  detected: true,
  running: true,
  serverVersion: '9.9.9-test',
  origin: 'http://127.0.0.1:3773',
};

export interface T3HomeFixture {
  readonly home: string;
  readonly worktree: string;
  readonly resolver: T3ContextResolver;
}

export function createT3Home(t: { after: (fn: () => void) => void }): T3HomeFixture {
  // realpath: safe-fs refuses symlinked ancestors such as macOS /var.
  const home = realpathSync(mkdtempSync(join(tmpdir(), 't3gw-t3home-')));
  t.after(() => rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
  const userdata = join(home, 'userdata');
  const repo = join(home, 'code', 'gateway');
  const worktree = join(home, 'worktrees', 'gateway-attribution');
  mkdirSync(userdata, { recursive: true });

  const db = new DatabaseSync(join(userdata, 'statev2.sqlite'));
  try {
    db.exec(`CREATE TABLE projection_projects (project_id TEXT PRIMARY KEY, title TEXT, workspace_root TEXT,
      created_at TEXT, updated_at TEXT, deleted_at TEXT)`);
    db.exec(`CREATE TABLE projection_threads (thread_id TEXT PRIMARY KEY, project_id TEXT, title TEXT, branch TEXT,
      worktree_path TEXT, created_at TEXT, updated_at TEXT, deleted_at TEXT)`);
    db.prepare('INSERT INTO projection_projects VALUES (?, ?, ?, ?, ?, ?)').run(
      'p-gateway', T3_EXPECTED_CONTEXT.projectTitle ?? '', repo, '2026-01-01', '2026-01-01', null,
    );
    db.prepare('INSERT INTO projection_threads VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(
      T3_THREAD_ID, 'p-gateway', T3_EXPECTED_CONTEXT.threadTitle ?? '', T3_EXPECTED_CONTEXT.branch ?? '', worktree,
      '2026-01-01', '2026-03-01', null,
    );
  } finally {
    db.close();
  }

  writeFileSync(
    join(userdata, 'server-runtime.json'),
    JSON.stringify({ pid: process.pid, serverVersion: T3_EXPECTED_RUNTIME.serverVersion, origin: `${T3_EXPECTED_RUNTIME.origin}/ignored/path` }),
  );
  return { home, worktree, resolver: createT3ContextResolver({ t3HomeDir: home }) };
}
