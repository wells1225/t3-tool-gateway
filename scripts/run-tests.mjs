#!/usr/bin/env node
/**
 * Cross-platform check runner (Windows, macOS, Linux).
 * Runs TypeScript typecheck and node:test with worker concurrency strictly capped at 2.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(SCRIPT_DIR, '..');
const args = process.argv.slice(2);
const skipTypecheck = args.includes('--no-typecheck');
const explicitFiles = args.filter((arg) => !arg.startsWith('--'));

if (!skipTypecheck) {
  const tscEntry = join(REPO_ROOT, 'node_modules', 'typescript', 'bin', 'tsc');
  if (!existsSync(tscEntry)) {
    process.stderr.write('Error: TypeScript not installed. Run `npm install --no-audit --no-fund`.\n');
    process.exit(1);
  }
  execFileSync(process.execPath, [tscEntry, '--noEmit'], {
    cwd: REPO_ROOT,
    stdio: 'inherit',
  });
}

const testDir = join(REPO_ROOT, 'test');
let testFiles = explicitFiles;
if (testFiles.length === 0 && existsSync(testDir)) {
  testFiles = readdirSync(testDir)
    .filter((name) => name.endsWith('.test.ts'))
    .sort()
    .map((name) => join('test', name));
}

if (testFiles.length === 0) {
  process.stdout.write('No test files found under test/.\n');
  process.exit(0);
}

execFileSync(process.execPath, ['--test', '--test-concurrency=2', ...testFiles], {
  cwd: REPO_ROOT,
  stdio: 'inherit',
});
