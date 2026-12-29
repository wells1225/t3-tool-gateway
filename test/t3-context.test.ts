import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createT3ContextResolver } from '../src/runtime/index.ts';

interface Fixture {
  readonly home: string;
  readonly userdata: string;
  readonly dbPath: string;
  readonly repo: string;
  readonly worktree: string;
}

function tempHome(t: { after: (fn: () => void) => void }): string {
  // realpath: safe-fs refuses symlinked ancestors such as macOS /var.
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 't3-gateway-ctx-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function tryLink(target: string, linkPath: string, type: 'file' | 'junction'): boolean {
  try {
    fs.symlinkSync(target, linkPath, type);
    return true;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'EPERM' || code === 'EACCES' || code === 'ENOSYS') return false;
    throw error;
  }
}

function withDb(dbPath: string, run: (db: DatabaseSync) => void): void {
  const db = new DatabaseSync(dbPath);
  try {
    run(db);
  } finally {
    db.close();
  }
}

const SCHEMA = {
  projects: `CREATE TABLE projection_projects (project_id TEXT PRIMARY KEY, title TEXT, workspace_root TEXT,
    created_at TEXT, updated_at TEXT, deleted_at TEXT)`,
  threads: `CREATE TABLE projection_threads (thread_id TEXT PRIMARY KEY, project_id TEXT, title TEXT, branch TEXT,
    worktree_path TEXT, created_at TEXT, updated_at TEXT, deleted_at TEXT)`,
  v2Threads: `CREATE TABLE orchestration_v2_projection_threads (thread_id TEXT PRIMARY KEY, project_id TEXT, title TEXT,
    payload_json TEXT, created_at TEXT, updated_at TEXT, deleted_at TEXT)`,
};

function setup(t: { after: (fn: () => void) => void }, tables: readonly (keyof typeof SCHEMA)[] = ['projects', 'threads', 'v2Threads']): Fixture {
  const home = tempHome(t);
  const userdata = path.join(home, 'userdata');
  fs.mkdirSync(userdata);
  const repo = path.join(home, 'code', 'gateway');
  const worktree = path.join(home, 'worktrees', 'gateway-feature');
  const dbPath = path.join(userdata, 'statev2.sqlite');
  withDb(dbPath, (db) => {
    db.exec('BEGIN');
    for (const table of tables) db.exec(SCHEMA[table]);
    if (tables.includes('projects')) {
      const insert = db.prepare('INSERT INTO projection_projects VALUES (?, ?, ?, ?, ?, ?)');
      insert.run('p-gateway', 'Tool Gateway', repo, '2026-01-01', '2026-01-01', null);
      insert.run('p-code', 'Code Root', path.join(home, 'code'), '2026-01-01', '2026-01-01', null);
      insert.run('p-gone', 'Deleted Project', path.join(home, 'gone'), '2026-01-01', '2026-01-01', '2026-02-01');
    }
    if (tables.includes('threads')) {
      const insert = db.prepare('INSERT INTO projection_threads VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
      insert.run('thread-old', 'p-gateway', 'Older thread', 'wells/old', worktree, '2026-01-01', '2026-01-02', null);
      insert.run('thread-new', 'p-gateway', 'Add context resolver', 'wells/ctx', worktree, '2026-01-01', '2026-03-01', null);
      insert.run('thread-dead', 'p-gateway', 'Deleted thread', 'wells/dead', worktree, '2026-01-01', '2026-04-01', '2026-04-02');
      insert.run('thread-secret', 'p-gateway', 'deploy with token=ghp_abcdefghijklmnopqrstuvwxyz0123456789', 'main', null, '2026-01-01', '2026-01-01', null);
    }
    if (tables.includes('v2Threads')) {
      const insert = db.prepare('INSERT INTO orchestration_v2_projection_threads VALUES (?, ?, ?, ?, ?, ?, ?)');
      insert.run('thread-v2', 'p-gateway', 'Only in v2', '{"secret":"x"}', '2026-01-01', '2026-01-01', null);
    }
    db.exec('COMMIT');
  });
  return { home, userdata, dbPath, repo, worktree };
}

test('threadId resolves through projection_threads with its project and branch', (t) => {
  const f = setup(t);
  const resolver = createT3ContextResolver({ t3HomeDir: f.home });
  assert.deepEqual(resolver.resolveT3ApprovalContext({ threadId: 'thread-new' }), {
    threadId: 'thread-new',
    threadTitle: 'Add context resolver',
    projectTitle: 'Tool Gateway',
    branch: 'wells/ctx',
  });
});

test('threadId falls back to orchestration_v2_projection_threads, which has no branch', (t) => {
  const f = setup(t);
  const resolver = createT3ContextResolver({ t3HomeDir: f.home });
  assert.deepEqual(resolver.resolveT3ApprovalContext({ threadId: 'thread-v2' }), {
    threadId: 'thread-v2',
    threadTitle: 'Only in v2',
    projectTitle: 'Tool Gateway',
  });
});

test('only one thread table present still resolves', (t) => {
  const v2Only = setup(t, ['projects', 'v2Threads']);
  assert.deepEqual(createT3ContextResolver({ t3HomeDir: v2Only.home }).resolveT3ApprovalContext({ threadId: 'thread-v2' }), {
    threadId: 'thread-v2',
    threadTitle: 'Only in v2',
    projectTitle: 'Tool Gateway',
  });
  const threadsOnly = setup(t, ['threads']);
  assert.deepEqual(createT3ContextResolver({ t3HomeDir: threadsOnly.home }).resolveT3ApprovalContext({ threadId: 'thread-new' }), {
    threadId: 'thread-new',
    threadTitle: 'Add context resolver',
    branch: 'wells/ctx',
  });
});

test('a deleted thread is not resolved, but its explicit id is kept', (t) => {
  const f = setup(t);
  const resolver = createT3ContextResolver({ t3HomeDir: f.home });
  assert.deepEqual(resolver.resolveT3ApprovalContext({ threadId: 'thread-dead' }), { threadId: 'thread-dead' });
});

test('projectPath inside a worktree resolves to the most recently updated live thread there', (t) => {
  const f = setup(t);
  const resolver = createT3ContextResolver({ t3HomeDir: f.home });
  const expected = {
    threadId: 'thread-new',
    threadTitle: 'Add context resolver',
    projectTitle: 'Tool Gateway',
    branch: 'wells/ctx',
  };
  assert.deepEqual(resolver.resolveT3ApprovalContext({ projectPath: f.worktree }), expected);
  assert.deepEqual(resolver.resolveT3ApprovalContext({ projectPath: path.join(f.worktree, 'src', 'runtime') }), expected);
  assert.deepEqual(resolver.resolveT3ApprovalContext({ projectPath: `${f.worktree}${path.sep}` }), expected);
});

test('projectPath in a nested repo subdirectory resolves to the longest workspace root', (t) => {
  const f = setup(t);
  const resolver = createT3ContextResolver({ t3HomeDir: f.home });
  assert.deepEqual(resolver.resolveT3ApprovalContext({ projectPath: path.join(f.repo, 'src', 'deep') }), {
    projectTitle: 'Tool Gateway',
  });
  assert.deepEqual(resolver.resolveT3ApprovalContext({ projectPath: path.join(f.home, 'code', 'other') }), {
    projectTitle: 'Code Root',
  });
  // A sibling whose name only shares a prefix is not inside the repo.
  assert.deepEqual(resolver.resolveT3ApprovalContext({ projectPath: `${f.repo}-other` }), { projectTitle: 'Code Root' });
  assert.equal(resolver.resolveT3ApprovalContext({ projectPath: path.join(f.home, 'gone', 'x') }), undefined);
  assert.equal(resolver.resolveT3ApprovalContext({ projectPath: path.join(f.home, 'elsewhere') }), undefined);
});

test('projectPath matching ignores slash style, and case on Windows', { skip: process.platform !== 'win32' }, (t) => {
  const f = setup(t);
  const resolver = createT3ContextResolver({ t3HomeDir: f.home });
  const forward = path.join(f.repo, 'src').replace(/\\/g, '/').toUpperCase();
  assert.deepEqual(resolver.resolveT3ApprovalContext({ projectPath: forward }), { projectTitle: 'Tool Gateway' });
});

test('an unknown threadId with a matching path keeps the id and takes only the project title', (t) => {
  const f = setup(t);
  const resolver = createT3ContextResolver({ t3HomeDir: f.home });
  assert.deepEqual(resolver.resolveT3ApprovalContext({ threadId: 'thread-unknown', projectPath: f.worktree }), {
    threadId: 'thread-unknown',
    projectTitle: 'Tool Gateway',
  });
});

test('secrets and invisible characters are removed from returned strings, and length is capped', (t) => {
  const f = setup(t);
  withDb(f.dbPath, (db) => {
    db.prepare('UPDATE projection_threads SET title = ?, branch = ? WHERE thread_id = ?').run(
      `Fix‮ bug\u0007 ${'x'.repeat(400)}`,
      'feat/​ctx',
      'thread-old',
    );
  });
  const resolver = createT3ContextResolver({ t3HomeDir: f.home });

  const secret = resolver.resolveT3ApprovalContext({ threadId: 'thread-secret' });
  assert.ok(secret?.threadTitle !== undefined);
  assert.equal(secret.threadTitle.includes('ghp_'), false);
  assert.match(secret.threadTitle, /<REDACTED>/);

  const long = resolver.resolveT3ApprovalContext({ threadId: 'thread-old' });
  assert.ok(long?.threadTitle !== undefined);
  assert.equal(Array.from(long.threadTitle).length, 160);
  assert.match(long.threadTitle, /^Fix bug x+…$/);
  assert.equal(long.branch, 'feat/ctx');
});

test('server-runtime.json yields only allowlisted fields and checks liveness', (t) => {
  const f = setup(t);
  fs.writeFileSync(
    path.join(f.userdata, 'server-runtime.json'),
    JSON.stringify({
      version: 1,
      pid: 4242,
      host: '127.0.0.1',
      port: 3773,
      origin: 'http://user:hunter2@127.0.0.1:3773/some/path?token=abc',
      serverVersion: '0.9.1\u0000-beta',
      ownerId: 'owner-123',
      authToken: 'sk-abcdefghijklmnopqrstuvwxyz',
    }),
  );
  const seen: number[] = [];
  const alive = createT3ContextResolver({ t3HomeDir: f.home, isProcessAlive: (pid) => (seen.push(pid), true) });
  assert.deepEqual(alive.readT3RuntimeSummary(), {
    detected: true,
    running: true,
    serverVersion: '0.9.1 -beta',
    origin: 'http://127.0.0.1:3773',
  });
  assert.deepEqual(seen, [4242]);

  const dead = createT3ContextResolver({ t3HomeDir: f.home, isProcessAlive: () => false });
  assert.equal(dead.readT3RuntimeSummary().running, false);

  const throwing = createT3ContextResolver({
    t3HomeDir: f.home,
    isProcessAlive: () => {
      throw new Error('boom');
    },
  });
  assert.equal(throwing.readT3RuntimeSummary().running, false);
});

test('server-runtime.json with a bad pid or origin is never treated as running', (t) => {
  const f = setup(t);
  fs.writeFileSync(path.join(f.userdata, 'server-runtime.json'), JSON.stringify({ pid: -1, origin: 'file:///etc/passwd' }));
  const resolver = createT3ContextResolver({ t3HomeDir: f.home, isProcessAlive: () => true });
  assert.deepEqual(resolver.readT3RuntimeSummary(), { detected: true, running: false });
});

test('missing T3 home reports nothing and never throws', (t) => {
  const home = tempHome(t);
  const resolver = createT3ContextResolver({ t3HomeDir: path.join(home, 'absent') });
  assert.deepEqual(resolver.readT3RuntimeSummary(), { detected: false, running: false });
  assert.equal(resolver.resolveT3ApprovalContext({ projectPath: home }), undefined);
  assert.deepEqual(resolver.resolveT3ApprovalContext({ threadId: 'thread-new' }), { threadId: 'thread-new' });
  assert.equal(resolver.resolveT3ApprovalContext({}), undefined);
});

test('a corrupt database or runtime file degrades to the safe fallback', (t) => {
  const home = tempHome(t);
  const userdata = path.join(home, 'userdata');
  fs.mkdirSync(userdata);
  fs.writeFileSync(path.join(userdata, 'statev2.sqlite'), 'this is not a database file at all, just text'.repeat(200));
  fs.writeFileSync(path.join(userdata, 'server-runtime.json'), '{ not json');
  const resolver = createT3ContextResolver({ t3HomeDir: home, isProcessAlive: () => true });
  assert.deepEqual(resolver.resolveT3ApprovalContext({ threadId: 'thread-new', projectPath: home }), { threadId: 'thread-new' });
  assert.equal(resolver.resolveT3ApprovalContext({ projectPath: home }), undefined);
  assert.deepEqual(resolver.readT3RuntimeSummary(), { detected: true, running: false });
});

test('a database over maxDbBytes is not opened', (t) => {
  const f = setup(t);
  const resolver = createT3ContextResolver({ t3HomeDir: f.home, maxDbBytes: 16 });
  assert.deepEqual(resolver.resolveT3ApprovalContext({ threadId: 'thread-new' }), { threadId: 'thread-new' });
});

test('a junctioned userdata directory is refused for both the database and the runtime file', (t) => {
  const f = setup(t);
  fs.writeFileSync(path.join(f.userdata, 'server-runtime.json'), JSON.stringify({ pid: 4242, serverVersion: '1.0.0' }));
  const linkedHome = path.join(f.home, 'linked-home');
  fs.mkdirSync(linkedHome);
  if (!tryLink(f.userdata, path.join(linkedHome, 'userdata'), 'junction')) {
    t.skip('this account cannot create a directory link');
    return;
  }
  const resolver = createT3ContextResolver({ t3HomeDir: linkedHome, isProcessAlive: () => true });
  assert.deepEqual(resolver.readT3RuntimeSummary(), { detected: false, running: false });
  assert.deepEqual(resolver.resolveT3ApprovalContext({ threadId: 'thread-new' }), { threadId: 'thread-new' });
  assert.equal(resolver.resolveT3ApprovalContext({ projectPath: f.worktree }), undefined);
});

test('a symlinked or hard-linked database or runtime file is refused', (t) => {
  const f = setup(t);
  const runtimeReal = path.join(f.home, 'runtime-real.json');
  fs.writeFileSync(runtimeReal, JSON.stringify({ pid: 4242, serverVersion: '1.0.0' }));
  const linkedHome = path.join(f.home, 'linked-home');
  const linkedUserdata = path.join(linkedHome, 'userdata');
  fs.mkdirSync(linkedUserdata, { recursive: true });

  // A hard link needs no privilege on NTFS or POSIX.
  fs.linkSync(f.dbPath, path.join(linkedUserdata, 'statev2.sqlite'));
  fs.linkSync(runtimeReal, path.join(linkedUserdata, 'server-runtime.json'));
  const hard = createT3ContextResolver({ t3HomeDir: linkedHome, isProcessAlive: () => true });
  assert.deepEqual(hard.resolveT3ApprovalContext({ threadId: 'thread-new' }), { threadId: 'thread-new' });
  assert.deepEqual(hard.readT3RuntimeSummary(), { detected: false, running: false });

  fs.rmSync(path.join(linkedUserdata, 'statev2.sqlite'));
  fs.rmSync(path.join(linkedUserdata, 'server-runtime.json'));
  if (
    !tryLink(f.dbPath, path.join(linkedUserdata, 'statev2.sqlite'), 'file') ||
    !tryLink(runtimeReal, path.join(linkedUserdata, 'server-runtime.json'), 'file')
  ) {
    t.skip('this account cannot create a file symlink');
    return;
  }
  const soft = createT3ContextResolver({ t3HomeDir: linkedHome, isProcessAlive: () => true });
  assert.deepEqual(soft.resolveT3ApprovalContext({ threadId: 'thread-new' }), { threadId: 'thread-new' });
  assert.deepEqual(soft.readT3RuntimeSummary(), { detected: false, running: false });
});

test('results are cached for cacheTtlMs, then re-read', (t) => {
  const f = setup(t);
  let clock = 1_000;
  const resolver = createT3ContextResolver({ t3HomeDir: f.home, cacheTtlMs: 5000, now: () => clock });
  assert.equal(resolver.resolveT3ApprovalContext({ threadId: 'thread-new' })?.threadTitle, 'Add context resolver');

  withDb(f.dbPath, (db) => {
    db.prepare('UPDATE projection_threads SET title = ? WHERE thread_id = ?').run('Renamed thread', 'thread-new');
  });
  clock += 4_999;
  assert.equal(resolver.resolveT3ApprovalContext({ threadId: 'thread-new' })?.threadTitle, 'Add context resolver');
  clock += 1;
  assert.equal(resolver.resolveT3ApprovalContext({ threadId: 'thread-new' })?.threadTitle, 'Renamed thread');
});

test('a missing database result is cached too, so bursts do not reopen it', (t) => {
  const f = setup(t);
  const moved = `${f.dbPath}.moved`;
  fs.renameSync(f.dbPath, moved);
  let clock = 0;
  const resolver = createT3ContextResolver({ t3HomeDir: f.home, now: () => clock });
  assert.deepEqual(resolver.resolveT3ApprovalContext({ threadId: 'thread-new' }), { threadId: 'thread-new' });
  fs.renameSync(moved, f.dbPath);
  assert.deepEqual(resolver.resolveT3ApprovalContext({ threadId: 'thread-new' }), { threadId: 'thread-new' });
  clock += 5_000;
  assert.equal(resolver.resolveT3ApprovalContext({ threadId: 'thread-new' })?.threadTitle, 'Add context resolver');
});
