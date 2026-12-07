/**
 * Symlink-safe, atomic file IO for the gateway's private state directory.
 *
 * Every function here fails closed: anything that is not a plain, private,
 * non-linked file or directory is refused with an exception. The only
 * "soft" answer is `safeReadFile` returning `null`, and that happens for
 * exactly one reason: the file does not exist.
 */
import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { DEFAULT_STATE_DIR_NAME, MAX_CONFIG_FILE_BYTES, STATE_DIR_ENV } from '../contracts/limits.ts';

const PRIVATE_DIR_MODE = 0o700;
const PRIVATE_FILE_MODE = 0o600;
const TOKEN_RE = /^[0-9a-f]{64}$/;
const IS_WINDOWS = process.platform === 'win32';
const RENAME_RETRY_CODES: ReadonlySet<string> = new Set(['EPERM', 'EACCES', 'EBUSY']);

function errorCode(error: unknown): string | undefined {
  if (typeof error === 'object' && error !== null && 'code' in error) {
    const code = (error as { code?: unknown }).code;
    return typeof code === 'string' ? code : undefined;
  }
  return undefined;
}

function requirePathString(value: unknown, label: string): string {
  if (typeof value !== 'string' || value.length === 0 || value.includes('\0')) {
    throw new Error(`safe-fs: ${label} must be a non-empty path without NUL bytes`);
  }
  return value;
}

/**
 * Resolve the gateway state directory: explicit override, then the
 * `T3_TOOL_GATEWAY_HOME` environment variable, then `~/.t3-tool-gateway`.
 * Pure path arithmetic: nothing is created and nothing is read from disk.
 */
export function resolveStateDir(overrideDir?: string): string {
  if (typeof overrideDir === 'string' && overrideDir.trim().length > 0) {
    return path.resolve(overrideDir.trim());
  }
  const fromEnv = process.env[STATE_DIR_ENV];
  if (typeof fromEnv === 'string' && fromEnv.trim().length > 0) {
    return path.resolve(fromEnv.trim());
  }
  return path.join(os.homedir(), DEFAULT_STATE_DIR_NAME);
}

/**
 * Walk every existing component of `targetPath` (ancestors first, then the
 * target itself) with `lstat` and throw if any of them is a symbolic link or
 * junction, if an ancestor is not a directory, or if the target is a regular
 * file with more than one hard link. Components that do not exist yet are
 * fine: the walk stops at the first missing one.
 */
export function assertNoSymlinkPath(targetPath: string): void {
  const resolved = path.resolve(requirePathString(targetPath, 'path'));
  const root = path.parse(resolved).root;
  const parts = resolved
    .slice(root.length)
    .split(path.sep)
    .filter((part) => part.length > 0);

  let current = root;
  for (let index = 0; index < parts.length; index += 1) {
    current = path.join(current, parts[index] as string);
    const isTarget = index === parts.length - 1;
    let stats: fs.Stats;
    try {
      stats = fs.lstatSync(current);
    } catch (error) {
      if (errorCode(error) === 'ENOENT') return;
      throw error;
    }
    if (stats.isSymbolicLink()) {
      throw new Error(`safe-fs: refusing symbolic link in path: ${current}`);
    }
    if (!isTarget && !stats.isDirectory()) {
      throw new Error(`safe-fs: path component is not a directory: ${current}`);
    }
    if (isTarget && stats.isFile() && stats.nlink > 1) {
      throw new Error(`safe-fs: refusing hard-linked file: ${current}`);
    }
  }
}

/**
 * Create `dirPath` (and missing parents) as a private directory. Refuses when
 * the directory or any existing ancestor is a symbolic link, or when the path
 * exists and is not a directory.
 */
export function ensurePrivateDir(dirPath: string): void {
  const resolved = path.resolve(requirePathString(dirPath, 'directory path'));
  assertNoSymlinkPath(resolved);
  fs.mkdirSync(resolved, { recursive: true, mode: PRIVATE_DIR_MODE });
  // Re-check after creating: the path must not have been swapped meanwhile.
  assertNoSymlinkPath(resolved);
  const stats = fs.lstatSync(resolved);
  if (stats.isSymbolicLink() || !stats.isDirectory()) {
    throw new Error(`safe-fs: not a private directory: ${resolved}`);
  }
  if (!IS_WINDOWS && (stats.mode & 0o077) !== 0) {
    fs.chmodSync(resolved, PRIVATE_DIR_MODE);
  }
}

/**
 * Read a small UTF-8 file. Returns `null` ONLY when the file does not exist.
 * A symbolic link, a hard-linked file, a non-file, an oversized file or any
 * other IO error throws, so a caller can never mistake "refused" for "absent".
 */
export function safeReadFile(filePath: string, maxBytes: number = MAX_CONFIG_FILE_BYTES): string | null {
  const resolved = path.resolve(requirePathString(filePath, 'file path'));
  const limit = Number.isSafeInteger(maxBytes) && maxBytes >= 0 ? maxBytes : MAX_CONFIG_FILE_BYTES;

  assertNoSymlinkPath(resolved);
  let preStats: fs.Stats;
  try {
    preStats = fs.lstatSync(resolved);
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return null;
    throw error;
  }
  if (preStats.isSymbolicLink() || !preStats.isFile()) {
    throw new Error(`safe-fs: refusing to read a non-regular file: ${resolved}`);
  }

  // O_NOFOLLOW is undefined on Windows; the lstat checks above cover it there.
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = fs.openSync(resolved, flags);
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return null;
    throw error;
  }
  try {
    const stats = fs.fstatSync(fd);
    if (!stats.isFile()) {
      throw new Error(`safe-fs: refusing to read a non-regular file: ${resolved}`);
    }
    if (stats.nlink > 1) {
      throw new Error(`safe-fs: refusing hard-linked file: ${resolved}`);
    }
    if (stats.size > limit) {
      throw new Error(`safe-fs: file exceeds ${limit} bytes: ${resolved}`);
    }
    // Count while reading, so a file that grows after fstat is still refused.
    const chunks: Buffer[] = [];
    const chunk = Buffer.alloc(64 * 1024);
    let total = 0;
    for (;;) {
      const read = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (read === 0) break;
      total += read;
      if (total > limit) {
        throw new Error(`safe-fs: file exceeds ${limit} bytes: ${resolved}`);
      }
      chunks.push(Buffer.from(chunk.subarray(0, read)));
    }
    return Buffer.concat(chunks, total).toString('utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function renameWithRetry(from: string, to: string): void {
  // Windows can refuse a rename for a moment while a scanner holds the target.
  const attempts = IS_WINDOWS ? 5 : 1;
  for (let attempt = 1; ; attempt += 1) {
    try {
      fs.renameSync(from, to);
      return;
    } catch (error) {
      const code = errorCode(error);
      if (attempt >= attempts || code === undefined || !RENAME_RETRY_CODES.has(code)) throw error;
      sleepSync(20 * attempt);
    }
  }
}

/**
 * Atomically replace `filePath` with `content`. The parent directory must
 * already exist and must not be reached through a symbolic link; the target,
 * if it exists, must be a plain single-link file. The bytes go to a new
 * exclusive temp file in the same directory, which is then renamed over the
 * target, so a reader sees the old file or the new one and never a partial one.
 */
export function safeWriteFile(filePath: string, content: string | Buffer, mode: number = PRIVATE_FILE_MODE): void {
  const resolved = path.resolve(requirePathString(filePath, 'file path'));
  if (typeof content !== 'string' && !Buffer.isBuffer(content)) {
    throw new Error('safe-fs: content must be a string or Buffer');
  }
  if (!Number.isInteger(mode) || mode < 0 || mode > 0o777) {
    throw new Error('safe-fs: mode must be an integer between 0 and 0o777');
  }
  const dir = path.dirname(resolved);
  const base = path.basename(resolved);
  if (base.length === 0 || dir === resolved) {
    throw new Error(`safe-fs: not a file path: ${resolved}`);
  }

  assertNoSymlinkPath(dir);
  const dirStats = fs.lstatSync(dir); // throws when the parent is missing
  if (dirStats.isSymbolicLink() || !dirStats.isDirectory()) {
    throw new Error(`safe-fs: parent is not a directory: ${dir}`);
  }

  assertNoSymlinkPath(resolved);
  let existing: fs.Stats | null = null;
  try {
    existing = fs.lstatSync(resolved);
  } catch (error) {
    if (errorCode(error) !== 'ENOENT') throw error;
  }
  if (existing !== null && (existing.isSymbolicLink() || !existing.isFile())) {
    throw new Error(`safe-fs: refusing to overwrite a non-regular file: ${resolved}`);
  }

  const tempPath = path.join(dir, `.${base}.${randomBytes(8).toString('hex')}.tmp`);
  // O_EXCL with O_CREAT never follows a symbolic link at the temp name.
  const flags = fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY;
  const fd = fs.openSync(tempPath, flags, mode);
  let renamed = false;
  try {
    try {
      fs.writeFileSync(fd, content);
      if (!IS_WINDOWS) fs.fchmodSync(fd, mode); // exact mode, regardless of umask
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    renameWithRetry(tempPath, resolved);
    renamed = true;
  } finally {
    if (!renamed) {
      try {
        fs.unlinkSync(tempPath);
      } catch {
        // Best effort: the temp file holds nothing a reader will trust.
      }
    }
  }
}

/**
 * Return the 64-hex token stored at `filePath`, creating a fresh one from 32
 * random bytes when the file is missing or does not hold a well-formed token.
 * A file that cannot be read safely (symbolic link, hard link, non-file)
 * throws: it is never silently replaced.
 */
export function loadOrCreateToken(filePath: string): string {
  const existing = safeReadFile(filePath, 4096);
  if (existing !== null) {
    const trimmed = existing.trim();
    if (TOKEN_RE.test(trimmed)) return trimmed;
  }
  const token = randomBytes(32).toString('hex');
  safeWriteFile(filePath, `${token}\n`, PRIVATE_FILE_MODE);
  // Hand back what is on disk, so two starters racing here converge on one token.
  const stored = safeReadFile(filePath, 4096);
  const storedToken = stored === null ? '' : stored.trim();
  if (!TOKEN_RE.test(storedToken)) {
    throw new Error('safe-fs: token file could not be verified after writing');
  }
  return storedToken;
}
