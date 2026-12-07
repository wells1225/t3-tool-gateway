/**
 * Process and filesystem primitives shared by every OS adapter.
 * Every child process is spawned with an argv array and no shell; dynamic values travel by env or stdin.
 */
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, statSync } from 'node:fs';
import { delimiter as hostDelimiter, isAbsolute, join } from 'node:path';
import type { AdapterResult, Platform } from '../contracts/index.ts';

export interface ExecResult {
  readonly stdout: string;
  readonly stderr: string;
  /** Process exit code; 127 when the binary could not be spawned, -1 when it was killed by the timeout. */
  readonly exitCode: number;
}

export interface ExecOptions {
  readonly timeoutMs?: number;
  /** Extra variables merged over the current process environment. */
  readonly env?: NodeJS.ProcessEnv;
  readonly input?: string;
  readonly maxBuffer?: number;
}

const DEFAULT_EXEC_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_BUFFER = 16 * 1024 * 1024;

export function execFileAsync(file: string, args: readonly string[], opts: ExecOptions = {}): Promise<ExecResult> {
  return new Promise((resolve) => {
    const child = execFile(
      file,
      [...args],
      {
        encoding: 'utf8',
        windowsHide: true,
        timeout: opts.timeoutMs ?? DEFAULT_EXEC_TIMEOUT_MS,
        maxBuffer: opts.maxBuffer ?? DEFAULT_MAX_BUFFER,
        env: { ...process.env, ...opts.env },
      },
      (error, stdout, stderr) => {
        if (!error) {
          resolve({ stdout, stderr, exitCode: 0 });
          return;
        }
        if (error.killed) {
          resolve({ stdout, stderr: `${stderr}\nProcess timed out or was killed.`.trim(), exitCode: -1 });
          return;
        }
        const code = (error as NodeJS.ErrnoException).code;
        if (typeof code === 'number') {
          resolve({ stdout, stderr, exitCode: code });
          return;
        }
        resolve({ stdout, stderr: `${stderr}\n${error.message}`.trim(), exitCode: 127 });
      },
    );
    child.stdin?.on('error', () => {
      // The child may exit before reading stdin; the exit callback reports the real outcome.
    });
    child.stdin?.end(opts.input ?? '');
  });
}

export function hostPlatform(): Platform {
  const p = process.platform;
  return p === 'win32' || p === 'darwin' ? p : 'linux';
}

function isRegularFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/**
 * Locate an executable on PATH without spawning a shell.
 * On Windows it tries PATHEXT extensions in order, so `.exe` wins over `.cmd`.
 * Callers must not pass a `.cmd`/`.bat` result to execFileAsync: Node refuses to run them without a shell.
 */
export function findExecutable(
  name: string,
  platform: Platform = hostPlatform(),
  env: NodeJS.ProcessEnv = process.env,
): string | null {
  if (!name || name.includes('\0')) return null;
  const isWin = platform === 'win32';
  const exts = isWin
    ? (env['PATHEXT'] ?? env['Pathext'] ?? '.COM;.EXE;.BAT;.CMD')
        .split(';')
        .map((e) => e.trim().toLowerCase())
        .filter((e) => e.startsWith('.'))
    : [];
  const hasExt = isWin && exts.some((e) => name.toLowerCase().endsWith(e));
  const candidatesFor = (base: string): string[] => {
    if (!isWin) return [base];
    const withExts = exts.map((e) => base + e);
    return hasExt ? [base, ...withExts] : withExts;
  };

  if (name.includes('/') || (isWin && name.includes('\\'))) {
    if (!isAbsolute(name)) return null;
    return candidatesFor(name).find(isRegularFile) ?? null;
  }

  const pathValue = env['PATH'] ?? env['Path'] ?? '';
  const sep = platform === hostPlatform() ? hostDelimiter : isWin ? ';' : ':';
  for (const dir of pathValue.split(sep)) {
    const cleaned = dir.trim().replace(/^"(.*)"$/, '$1');
    if (!cleaned) continue;
    for (const candidate of candidatesFor(join(cleaned, name))) {
      if (isRegularFile(candidate)) return candidate;
    }
  }
  return null;
}

/** Find an executable that execFileAsync can run directly (never a `.cmd`/`.bat` shim). */
export function findRunnable(name: string, platform: Platform = hostPlatform()): string | null {
  const found = findExecutable(name, platform);
  if (found && platform === 'win32' && /\.(cmd|bat)$/i.test(found)) return null;
  return found;
}

function normalizeForMatch(text: string): string {
  return text.normalize('NFKC').toLowerCase().trim();
}

/** Case-insensitive substring match of any non-blank private-app entry inside `text`. */
export function isPrivateMatch(text: string, privateApps: readonly string[]): boolean {
  const haystack = normalizeForMatch(text);
  if (!haystack) return false;
  return privateApps.some((entry) => {
    const needle = normalizeForMatch(entry);
    return needle.length > 0 && haystack.includes(needle);
  });
}

function sanitizeSegment(raw: string, fallback: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]+/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '').slice(0, 48);
  return cleaned || fallback;
}

/** Create `artifactsDir` if needed and return a unique, sanitized file path inside it. */
export function makeArtifactPath(artifactsDir: string, prefix: string, ext: string): string {
  mkdirSync(artifactsDir, { recursive: true });
  const safePrefix = sanitizeSegment(prefix, 'artifact');
  const safeExt = ext.replace(/[^a-zA-Z0-9]/g, '').slice(0, 8).toLowerCase() || 'bin';
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const rand = randomBytes(4).toString('hex');
  return join(artifactsDir, `${safePrefix}-${stamp}-${rand}.${safeExt}`);
}

const PS_PREAMBLE = [
  "$ErrorActionPreference = 'Stop'",
  "$ProgressPreference = 'SilentlyContinue'",
  '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
  '[Console]::InputEncoding = [System.Text.Encoding]::UTF8',
].join('\n');

/** argv for `powershell.exe` running a static script; dynamic inputs must go through env or stdin. */
export function buildPsArgs(script: string): readonly string[] {
  return ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', `${PS_PREAMBLE}\n${script}`];
}

export interface PsRunOptions {
  readonly env?: Readonly<Record<string, string>>;
  readonly input?: string;
  readonly timeoutMs: number;
}

/** Run a static PowerShell script that prints one JSON document, and parse it. */
export async function runPowerShellJson(
  script: string,
  opts: PsRunOptions,
): Promise<{ ok: true; value: unknown } | { ok: false; error: string }> {
  const res = await execFileAsync('powershell.exe', buildPsArgs(script), {
    timeoutMs: opts.timeoutMs,
    ...(opts.env ? { env: opts.env } : {}),
    ...(opts.input !== undefined ? { input: opts.input } : {}),
  });
  if (res.exitCode !== 0) {
    return { ok: false, error: `PowerShell failed (exit ${res.exitCode}): ${summarizeStderr(res.stderr)}` };
  }
  return parseJsonOutput(res.stdout);
}

export function parseJsonOutput(stdout: string): { ok: true; value: unknown } | { ok: false; error: string } {
  const text = stdout.trim();
  if (!text) return { ok: false, error: 'Command produced no output.' };
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return { ok: false, error: `Command produced invalid JSON: ${text.slice(0, 200)}` };
  }
}

export function summarizeStderr(stderr: string): string {
  const fromClixml = stderr.includes('#< CLIXML')
    ? [...stderr.matchAll(/<S S="Error">([\s\S]*?)<\/S>/g)]
        .map((m) => (m[1] ?? '').replace(/_x000D__x000A_/g, '\n').replace(/&gt;/g, '>').replace(/&lt;/g, '<').replace(/&amp;/g, '&'))
        .join('')
    : stderr;
  const lines = fromClixml.split(/\r?\n/);
  const positionLine = lines.findIndex((l) => /^At line:\d+/.test(l.trim()));
  const cleaned = (positionLine > 0 ? lines.slice(0, positionLine) : lines)
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, 6)
    .join(' | ');
  return cleaned.slice(0, 500) || 'no error output';
}

export function fail(error: string): AdapterResult {
  return { ok: false, error };
}

export function asArray(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  if (value === null || value === undefined) return [];
  return [value];
}
