/**
 * Curated external MCP server presets for one-click registration, with local install detection.
 */
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { delimiter as hostDelimiter, join } from 'node:path';
import { DEFAULT_MCP_IDLE_TTL_MS } from '../contracts/limits.ts';
import { unsafePackId } from '../contracts/types.ts';
import type { ExternalMcpServerConfig, ExternalMcpTransport, Platform, RiskTier, ToolCategory } from '../contracts/types.ts';

export type ExternalPreset = Omit<ExternalMcpServerConfig, 'cachedTools' | 'lastSyncedAt'>;

export interface ExternalPresetInfo {
  readonly preset: ExternalPreset;
  readonly detected: boolean;
  readonly detectedReason: string;
  readonly recommendedForPlatform: boolean;
  readonly installHint: string;
}

export interface ListPresetOptions {
  readonly homeDir?: string;
  readonly platform?: Platform;
  readonly nodeBin?: string;
  /** PATH value used to find launcher binaries (default: the current process PATH). */
  readonly pathEnv?: string;
  readonly fileExists?: (path: string) => boolean;
}

interface PresetContext {
  readonly home: string;
  readonly platform: Platform;
  readonly nodeBin: string;
  readonly exists: (path: string) => boolean;
  /** Finds a launcher on PATH. `viaShell` also accepts .cmd/.bat shims, which spawn cannot run directly. */
  readonly which: (name: string, viaShell?: boolean) => string | null;
}

function hostPlatform(): Platform {
  return process.platform === 'win32' || process.platform === 'darwin' ? process.platform : 'linux';
}

function makeWhich(platform: Platform, pathEnv: string, exists: (p: string) => boolean): PresetContext['which'] {
  const sep = platform === 'win32' ? ';' : platform === hostPlatform() ? hostDelimiter : ':';
  const dirs = pathEnv.split(sep).filter((d) => d.trim() !== '');
  return (name, viaShell = false) => {
    const exts = platform !== 'win32' ? [''] : viaShell ? ['.exe', '.cmd', '.bat'] : ['.exe', '.com'];
    for (const dir of dirs) {
      for (const ext of exts) {
        const candidate = join(dir, `${name}${ext}`);
        if (exists(candidate)) return candidate;
      }
    }
    return null;
  };
}

/** Windows cannot spawn `npx` (a .cmd shim) without a shell, so route it through cmd.exe. */
function npxTransport(ctx: PresetContext, pkgArgs: readonly string[]): ExternalMcpTransport {
  return ctx.platform === 'win32'
    ? { kind: 'stdio', command: 'cmd.exe', args: ['/d', '/s', '/c', 'npx', '-y', ...pkgArgs] }
    : { kind: 'stdio', command: 'npx', args: ['-y', ...pkgArgs] };
}

function base(
  id: string,
  title: string,
  description: string,
  category: ToolCategory,
  defaultRisk: RiskTier,
  transport: ExternalMcpTransport,
): ExternalPreset {
  return { id: unsafePackId(id), title, description, category, enabled: true, transport, idleTtlMs: DEFAULT_MCP_IDLE_TTL_MS, defaultRisk };
}

function detectBinary(ctx: PresetContext, name: string, viaShell = false): { detected: boolean; detectedReason: string } {
  const found = ctx.which(name, viaShell);
  return found
    ? { detected: true, detectedReason: `Found ${name} at ${found}` }
    : { detected: false, detectedReason: `${name} was not found on PATH` };
}

function npxPreset(
  ctx: PresetContext,
  preset: ExternalPreset,
  platforms: readonly Platform[],
  installHint: string,
): ExternalPresetInfo {
  return { preset, ...detectBinary(ctx, 'npx', true), recommendedForPlatform: platforms.includes(ctx.platform), installHint };
}

type PresetBuilder = (ctx: PresetContext) => ExternalPresetInfo;

const PRESET_BUILDERS: readonly PresetBuilder[] = [
  (ctx) => {
    const cli = join(ctx.home, '.t3', 'projects', 'repo-warden', 'src', 'cli.ts');
    const detected = ctx.exists(cli);
    return {
      // `write`, not `read-only`: unmatched names such as warden_draft_fix or warden_init_repo change the repo.
      preset: base('repo-warden', 'Repo Warden', 'Code review, PR walkthroughs, pre-merge checks, and security scans.', 'external-mcp', 'write', {
        kind: 'stdio',
        command: ctx.nodeBin,
        args: [cli, 'mcp'],
      }),
      detected,
      detectedReason: detected ? `Found ${cli}` : `${cli} does not exist`,
      recommendedForPlatform: true,
      installHint: 'Clone repo-warden into ~/.t3/projects/repo-warden (needs Node 24+).',
    };
  },
  (ctx) => {
    const dir = join(ctx.home, '.t3', 'projects', 't3-agent-hub');
    const cli = join(dir, 'src', 'cli', 'main.ts');
    const detected = ctx.exists(cli);
    return {
      preset: base('t3-agent-hub', 'T3 Agent Hub', 'Local tmux, Mac/Linux computer control, and pooled Chromium hub daemon for T3 sessions.', 'external-mcp', 'write', {
        kind: 'stdio',
        command: ctx.nodeBin,
        args: [cli, 'mcp'],
      }),
      detected,
      detectedReason: detected ? `Found ${cli}` : `${cli} does not exist`,
      recommendedForPlatform: ctx.platform !== 'win32',
      installHint: 'Clone t3-agent-hub into ~/.t3/projects/t3-agent-hub (macOS/Linux).',
    };
  },
  (ctx) => ({
    preset: base('cua-driver', 'Cua Driver', 'Background cross-OS desktop driver (trycua/cua) for computer-use automation.', 'desktop', 'input-control', {
      kind: 'stdio',
      command: 'cua-driver',
      args: ['mcp'],
    }),
    ...detectBinary(ctx, 'cua-driver'),
    recommendedForPlatform: true,
    installHint: 'Install cua-driver from https://cua.ai/docs (trycua/cua), then confirm `cua-driver mcp` runs.',
  }),
  (ctx) =>
    npxPreset(
      ctx,
      base('playwright', 'Playwright', 'Browser automation through accessibility snapshots (Microsoft Playwright MCP).', 'browser', 'input-control', npxTransport(ctx, ['@playwright/mcp@latest'])),
      ['win32', 'darwin', 'linux'],
      'Install Node.js with npx; the package downloads on first use.',
    ),
  (ctx) =>
    npxPreset(
      ctx,
      base('chrome-devtools', 'Chrome DevTools', 'Inspect and drive Chrome through the DevTools protocol (network, console, performance).', 'browser', 'input-control', npxTransport(ctx, ['chrome-devtools-mcp@latest'])),
      ['win32', 'darwin', 'linux'],
      'Install Node.js with npx and Google Chrome.',
    ),
  (ctx) =>
    npxPreset(
      ctx,
      base('peekaboo', 'Peekaboo', 'macOS 15+ background screen capture and GUI automation (Swift).', 'desktop', 'input-control', npxTransport(ctx, ['@steipete/peekaboo'])),
      ['darwin'],
      'macOS 15+ only; grant Screen Recording and Accessibility permissions to the host terminal.',
    ),
  (ctx) =>
    npxPreset(
      ctx,
      base('terminator', 'Terminator', 'Windows background UI Automation desktop control (Rust).', 'desktop', 'input-control', npxTransport(ctx, ['terminator-mcp-agent@latest'])),
      ['win32'],
      'Windows only; install Node.js with npx.',
    ),
  (ctx) => ({
    preset: base('cap', 'Cap', 'Cap screen recorder MCP for recording, uploading, and reading transcripts.', 'screen', 'screen-record', {
      kind: 'stdio',
      command: 'cap',
      args: ['serve'],
    }),
    ...detectBinary(ctx, 'cap'),
    recommendedForPlatform: true,
    installHint: 'Install the Cap desktop app and its CLI from https://cap.so.',
  }),
];

export function listExternalPresets(opts: ListPresetOptions = {}): readonly ExternalPresetInfo[] {
  const platform = opts.platform ?? hostPlatform();
  const home = opts.homeDir ?? homedir();
  const exists = opts.fileExists ?? existsSync;
  const bundledNode = join(home, '.local', 'node26', platform === 'win32' ? 'node.exe' : join('bin', 'node'));
  const nodeBin = opts.nodeBin ?? (exists(bundledNode) ? bundledNode : process.execPath);
  const which = makeWhich(platform, opts.pathEnv ?? process.env['PATH'] ?? '', exists);
  const ctx: PresetContext = { home, platform, nodeBin, exists, which };
  return PRESET_BUILDERS.map((build) => build(ctx));
}
