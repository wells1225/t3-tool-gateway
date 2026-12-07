#!/usr/bin/env node
/**
 * Cross-platform, idempotent installer for T3 Code (Windows, macOS, Linux; Node built-ins only).
 *
 * 1. Links skills/t3-tool-gateway into every agent skill directory (a copy in the
 *    ~/.t3-agent-hub/skills store when that store exists).
 * 2. Registers the stdio MCP server `node <repo>/src/cli.ts mcp` for Claude Code
 *    (~/.claude.json), Antigravity (mcp_config.json) and Codex (`codex mcp add`).
 *
 * It never prints config contents or secrets, never replaces a skill directory it does not
 * own, refuses to rewrite JSON it cannot parse, and backs a JSON file up before changing it.
 *
 *   node scripts/install-t3.mjs [--home <dir>] [--dry-run]
 *
 * --home installs into a throwaway home instead of the real one and never runs `codex`.
 */
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  chmodSync,
  constants as fsConstants,
  copyFileSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { fileURLToPath } from 'node:url';

const NAME = 't3-tool-gateway';
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const CLI_PATH = join(REPO_ROOT, 'src', 'cli.ts');
const SOURCE_SKILL_DIR = join(REPO_ROOT, 'skills', NAME);
const IS_WIN = process.platform === 'win32';
const NODE_BIN = process.execPath;
const MIN_NODE_MAJOR = 24;
const USAGE = 'Usage: node scripts/install-t3.mjs [--home <dir>] [--dry-run]\n';

function usageError(message) {
  process.stderr.write(`install-t3: ${message}\n${USAGE}`);
  process.exit(2);
}

function parseArgs(argv) {
  const options = { home: undefined, dryRun: false };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--home') {
      const value = argv[i + 1];
      if (value === undefined || value.trim() === '') usageError('--home needs a directory.');
      options.home = resolve(value);
      i += 1;
    } else if (token === '--dry-run') {
      options.dryRun = true;
    } else if (token === '--help' || token === '-h') {
      process.stdout.write(USAGE);
      process.exit(0);
    } else {
      const shown = token.includes('=') ? `${token.slice(0, token.indexOf('='))}=<value>` : token.slice(0, 40);
      usageError(`Unknown argument ${JSON.stringify(shown)} (flags take the "--flag value" form).`);
    }
  }
  return options;
}

const options = parseArgs(process.argv.slice(2));
const HOME = options.home ?? homedir();
const DRY_RUN = options.dryRun;

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function errorStatus(error) {
  const code = error && typeof error === 'object' && typeof error.code === 'string' ? error.code : 'failed';
  return `error: ${code}`;
}

function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** Write via a temp file and rename, retrying the rename while Windows holds the target open. */
function atomicWrite(file, data, mode) {
  const temp = join(dirname(file), `.${basename(file)}.${randomBytes(6).toString('hex')}.tmp`);
  writeFileSync(temp, data, { encoding: 'utf8', mode, flag: 'wx' });
  for (let attempt = 0; ; attempt += 1) {
    try {
      renameSync(temp, file);
      return;
    } catch (error) {
      const retryable = error && ['EPERM', 'EACCES', 'EBUSY'].includes(error.code);
      if (!retryable || attempt >= 5) {
        rmSync(temp, { force: true });
        throw error;
      }
      sleepSync(50 * (attempt + 1));
    }
  }
}

// ---------------------------------------------------------------------------
// Skills
// ---------------------------------------------------------------------------

function discoverAntigravityConfigDirs() {
  const base = join(HOME, '.t3', 'userdata', 'providers', 'antigravity');
  if (!existsSync(base)) return [];
  const found = [];
  try {
    for (const entry of readdirSync(base, { withFileTypes: true })) {
      if (entry.name.startsWith('.') || !entry.isDirectory()) continue;
      const configDir = join(base, entry.name, 'config');
      if (existsSync(configDir)) found.push(configDir);
    }
  } catch {
    // An unreadable provider directory just has nothing to install into.
  }
  return found.sort();
}

function isManagedSkillDir(dir) {
  try {
    const skill = readFileSync(join(dir, 'SKILL.md'), 'utf8');
    return new RegExp(`^---[\\s\\S]*?^name:\\s*${NAME}\\s*$`, 'm').test(skill);
  } catch {
    return false;
  }
}

function listFiles(dir, root = dir) {
  const files = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) files.push(...listFiles(full, root));
    else files.push(relative(root, full));
  }
  return files.sort();
}

function sameTree(a, b) {
  try {
    const left = listFiles(a);
    const right = listFiles(b);
    return isDeepStrictEqual(left, right) && left.every((file) => readFileSync(join(a, file)).equals(readFileSync(join(b, file))));
  } catch {
    return false;
  }
}

/** A copy in the hub store, when the hub exists (it syncs real files, not links). */
function installHubCopy() {
  const hubSkills = join(HOME, '.t3-agent-hub', 'skills');
  if (!existsSync(hubSkills)) return { canonicalDir: SOURCE_SKILL_DIR, hubCopy: null };
  const target = join(hubSkills, NAME);
  const existing = lstatSync(target, { throwIfNoEntry: false });
  if (existing !== undefined && !existing.isSymbolicLink() && !(existing.isDirectory() && isManagedSkillDir(target))) {
    return { canonicalDir: SOURCE_SKILL_DIR, hubCopy: { target, status: 'skipped-unmanaged-directory' } };
  }
  if (existing !== undefined && existing.isDirectory() && sameTree(SOURCE_SKILL_DIR, target)) {
    return { canonicalDir: target, hubCopy: { target, status: 'unchanged' } };
  }
  if (DRY_RUN) return { canonicalDir: target, hubCopy: { target, status: existing === undefined ? 'would-copy' : 'would-update' } };
  if (existing !== undefined) rmSync(target, { recursive: !existing.isSymbolicLink(), force: true });
  cpSync(SOURCE_SKILL_DIR, target, { recursive: true });
  return { canonicalDir: target, hubCopy: { target, status: existing === undefined ? 'copied' : 'updated' } };
}

function samePath(a, b) {
  const clean = (p) => resolve(p.replace(/^\\\\\?\\/, ''));
  return IS_WIN ? clean(a).toLowerCase() === clean(b).toLowerCase() : clean(a) === clean(b);
}

function linkSkill(skillsDir, canonicalDir) {
  const linkPath = join(skillsDir, NAME);
  const existing = lstatSync(linkPath, { throwIfNoEntry: false });
  let relink = false;
  if (existing !== undefined) {
    if (!existing.isSymbolicLink()) {
      return { target: linkPath, status: existing.isDirectory() ? 'skipped-unmanaged-directory' : 'skipped-unmanaged-file' };
    }
    const current = readlinkSync(linkPath);
    if (samePath(isAbsolute(current) ? current : resolve(skillsDir, current), canonicalDir)) return { target: linkPath, status: 'unchanged' };
    relink = true;
  }
  if (DRY_RUN) return { target: linkPath, status: relink ? 'would-relink' : 'would-link' };
  mkdirSync(skillsDir, { recursive: true });
  if (relink) unlinkSync(linkPath);
  symlinkSync(canonicalDir, linkPath, IS_WIN ? 'junction' : 'dir');
  return { target: linkPath, status: relink ? 'relinked' : 'linked' };
}

function linkAllSkills(canonicalDir) {
  const targets = [
    join(HOME, '.claude', 'skills'),
    join(HOME, '.codex', 'skills'),
    join(HOME, '.agents', 'skills'),
    ...discoverAntigravityConfigDirs().map((dir) => join(dir, 'skills')),
  ];
  const optional = [
    [join(HOME, '.gemini'), join(HOME, '.gemini', 'config', 'skills')],
    [join(HOME, '.grok'), join(HOME, '.grok', 'skills')],
    [join(HOME, '.config', 'opencode'), join(HOME, '.config', 'opencode', 'skills')],
    [join(HOME, '.hermes'), join(HOME, '.hermes', 'skills')],
  ];
  for (const [parent, skillsDir] of optional) if (existsSync(parent)) targets.push(skillsDir);

  const seen = new Set();
  const results = [];
  for (const dir of targets) {
    const key = IS_WIN ? resolve(dir).toLowerCase() : resolve(dir);
    if (seen.has(key)) continue;
    seen.add(key);
    try {
      results.push(linkSkill(dir, canonicalDir));
    } catch (error) {
      results.push({ target: join(dir, NAME), status: errorStatus(error) });
    }
  }
  return results;
}

// ---------------------------------------------------------------------------
// MCP registration
// ---------------------------------------------------------------------------

function desiredEntry(includeType) {
  return { ...(includeType ? { type: 'stdio' } : {}), command: NODE_BIN, args: [CLI_PATH, 'mcp'] };
}

/** Sets only mcpServers[NAME]; every other key keeps its value and position. */
function mergeJsonMcpConfig(file, includeType) {
  const stats = lstatSync(file, { throwIfNoEntry: false });
  let doc = {};
  if (stats !== undefined) {
    if (!stats.isFile()) return { file, status: 'error: not a regular file (left untouched)' };
    const raw = readFileSync(file, 'utf8');
    if (raw.trim() !== '') {
      try {
        doc = JSON.parse(raw);
      } catch {
        // The parse error quotes the file's text, so it is never shown.
        return { file, status: 'error: not valid JSON (left untouched)' };
      }
      if (!isPlainObject(doc)) return { file, status: 'error: not a JSON object (left untouched)' };
      if (doc.mcpServers !== undefined && !isPlainObject(doc.mcpServers)) {
        return { file, status: 'error: mcpServers is not an object (left untouched)' };
      }
    }
  }

  const desired = desiredEntry(includeType);
  const current = doc.mcpServers?.[NAME];
  if (isDeepStrictEqual(current, desired)) return { file, status: 'unchanged' };
  if (DRY_RUN) return { file, status: current === undefined ? 'would-add' : 'would-update' };

  const next = { ...doc, mcpServers: { ...(doc.mcpServers ?? {}), [NAME]: desired } };
  let backup;
  if (stats !== undefined) {
    backup = `${file}.bak-${NAME}-${new Date().toISOString().replace(/[:.]/g, '-')}`;
    copyFileSync(file, backup, fsConstants.COPYFILE_EXCL);
    if (!IS_WIN) chmodSync(backup, 0o600);
  } else {
    mkdirSync(dirname(file), { recursive: true });
  }
  atomicWrite(file, `${JSON.stringify(next, null, 2)}\n`, stats === undefined || IS_WIN ? 0o600 : stats.mode & 0o777);
  return { file, status: current === undefined ? 'added' : 'updated', ...(backup !== undefined ? { backup } : {}) };
}

function safeMerge(provider, file, includeType) {
  try {
    return { provider, ...mergeJsonMcpConfig(file, includeType) };
  } catch (error) {
    return { provider, file, status: errorStatus(error) };
  }
}

function findNativeExeOnPath(exeName) {
  const rawPath = process.env.PATH || process.env.Path || '';
  for (const rawDir of rawPath.split(';')) {
    const dir = rawDir.trim().replace(/^"(.*)"$/, '$1');
    if (!dir || !isAbsolute(dir)) continue;
    const candidate = join(dir, exeName);
    try {
      if (statSync(candidate).isFile()) return candidate;
    } catch {
      // Not in this PATH entry.
    }
  }
  return undefined;
}

function runCodex(command, args, extra = {}) {
  execFileSync(command, args, { stdio: 'ignore', timeout: 15_000, ...extra });
}

/** `codex mcp add` owns ~/.codex/config.toml; Windows needs codex.exe or PowerShell to reach the .cmd shim. */
function registerCodexMcp() {
  const addArgs = ['mcp', 'add', NAME, '--', NODE_BIN, CLI_PATH, 'mcp'];
  const nativeExe = IS_WIN ? findNativeExeOnPath('codex.exe') : 'codex';
  try {
    if (nativeExe !== undefined) {
      try {
        runCodex(nativeExe, ['mcp', 'remove', NAME]);
      } catch {
        // Not registered yet.
      }
      runCodex(nativeExe, addArgs);
      return { provider: 'codex', status: IS_WIN ? 'configured-via-exe' : 'configured-via-cli' };
    }
    // Paths travel in environment variables, so nothing needs PowerShell quoting.
    const env = { ...process.env, T3GW_NODE: NODE_BIN, T3GW_CLI: CLI_PATH, T3GW_NAME: NAME };
    const ps = (script) => ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script];
    try {
      runCodex('powershell.exe', ps('Get-Command codex -ErrorAction Stop | Out-Null; & codex mcp remove $env:T3GW_NAME | Out-Null; exit $LASTEXITCODE'), { env });
    } catch {
      // Not registered yet.
    }
    runCodex(
      'powershell.exe',
      ps("Get-Command codex -ErrorAction Stop | Out-Null; & codex mcp add $env:T3GW_NAME '--' $env:T3GW_NODE $env:T3GW_CLI mcp; exit $LASTEXITCODE"),
      { env },
    );
    return { provider: 'codex', status: 'configured-via-powershell' };
  } catch (error) {
    return { provider: 'codex', status: `skipped (codex mcp add failed: ${errorStatus(error).slice('error: '.length)})` };
  }
}

function registerAllMcpServers() {
  const results = [];
  const claudeJson = join(HOME, '.claude.json');
  if (existsSync(join(HOME, '.claude')) || existsSync(claudeJson)) results.push(safeMerge('claude', claudeJson, true));

  if (options.home !== undefined) {
    results.push({ provider: 'codex', status: 'skipped (--home override never runs codex)' });
  } else if (existsSync(join(HOME, '.codex'))) {
    results.push(DRY_RUN ? { provider: 'codex', status: 'would-configure' } : registerCodexMcp());
  }

  const antigravityFiles = [
    ...(existsSync(join(HOME, '.gemini')) ? [join(HOME, '.gemini', 'config', 'mcp_config.json')] : []),
    ...discoverAntigravityConfigDirs().map((dir) => join(dir, 'mcp_config.json')),
  ];
  for (const file of antigravityFiles) results.push(safeMerge('antigravity', file, false));
  return results;
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

const nodeMajor = Number(process.versions.node.split('.')[0]);
if (!Number.isInteger(nodeMajor) || nodeMajor < MIN_NODE_MAJOR) {
  process.stderr.write(`install-t3: run this with Node ${MIN_NODE_MAJOR}+ (this is ${process.versions.node}); the MCP server runs src/cli.ts directly.\n`);
  process.exit(1);
}
if (!existsSync(CLI_PATH) || !existsSync(join(SOURCE_SKILL_DIR, 'SKILL.md'))) {
  process.stderr.write(`install-t3: could not find src/cli.ts and skills/${NAME}/SKILL.md under ${REPO_ROOT}\n`);
  process.exit(1);
}

const { canonicalDir, hubCopy } = installHubCopy();
const skillLinks = linkAllSkills(canonicalDir);
const mcpRegistrations = registerAllMcpServers();
const failed = [hubCopy, ...skillLinks, ...mcpRegistrations].some((item) => item !== null && item.status.startsWith('error'));

process.stdout.write(
  `${JSON.stringify(
    {
      repoRoot: REPO_ROOT,
      cliPath: CLI_PATH,
      nodeBin: NODE_BIN,
      home: HOME,
      dryRun: DRY_RUN,
      canonicalSkillDir: canonicalDir,
      ...(hubCopy !== null ? { hubCopy } : {}),
      skillLinks,
      mcpRegistrations,
    },
    null,
    2,
  )}\n`,
);
process.exitCode = failed ? 1 : 0;
