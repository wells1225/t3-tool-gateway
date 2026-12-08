#!/usr/bin/env node
/**
 * t3-tool-gateway CLI. Flags take the "--flag value" form only: an unknown flag or
 * `--flag=value` exits 2, so a typo never leaves a default silently in place.
 * Exit codes: 0 ok, 1 the operation failed, 2 usage error.
 */
import { realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import {
  APPROVAL_MODES,
  DEFAULT_DAEMON_PORT,
  DEFAULT_MCP_IDLE_TTL_MS,
  MAX_SEARCH_LIMIT,
  RISK_ORDER,
  isApprovalMode,
  isRiskTier,
  parsePackId,
} from './contracts/index.ts';
import type { ApprovalMode, ExternalMcpServerConfig, ExternalMcpTransport } from './contracts/index.ts';
import { GatewayEngine } from './gateway/index.ts';
import {
  TOOL_CATEGORIES,
  dispatchGatewayMcpTool,
  dispatchViaDaemon,
  isDaemonRunning,
  isToolCategory,
  readDaemonRuntimeInfo,
  requestDaemonApi,
  requestDaemonEmergencyStop,
  runStdioMcpServer,
  threadIdFromEnv,
} from './mcp/index.ts';
import type { GatewayDispatchResult } from './mcp/index.ts';
import { redactJsonValue, redactSecrets, resolveStateDir } from './security/index.ts';

export interface CliIo {
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
}

const PROCESS_IO: CliIo = {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
};

class UsageError extends Error {
  override name = 'UsageError';
}

interface CommandSpec {
  readonly usage: string;
  readonly minPositionals: number;
  readonly maxPositionals: number;
  readonly values: readonly string[];
  readonly repeated: readonly string[];
  readonly booleans: readonly string[];
}

function spec(usage: string, positionals: readonly [number, number], flags: Partial<Pick<CommandSpec, 'values' | 'repeated' | 'booleans'>> = {}): CommandSpec {
  return {
    usage,
    minPositionals: positionals[0],
    maxPositionals: positionals[1],
    values: ['state-dir', ...(flags.values ?? [])],
    repeated: flags.repeated ?? [],
    booleans: flags.booleans ?? [],
  };
}

const MODES = APPROVAL_MODES.join('|');

const COMMANDS: Readonly<Record<string, CommandSpec>> = {
  mcp: spec('mcp [--standalone]                 stdio MCP server (--standalone never contacts the daemon)', [0, 0], { booleans: ['standalone'] }),
  app: spec('app [--port <port>] [--ensure]     loopback approval UI and daemon; attaches to a live one', [0, 0], {
    values: ['port'],
    booleans: ['ensure'],
  }),
  search: spec('search <query> [--category <cat>] [--risk-max <risk>] [--limit <n>]', [1, Number.POSITIVE_INFINITY], {
    values: ['category', 'risk-max', 'limit'],
  }),
  describe: spec('describe <toolId>                  full input schema and approval hint', [1, 1]),
  call: spec('call <toolId> [--args <json>] [--reason <text>]', [1, 1], { values: ['args', 'reason'] }),
  status: spec('status                             health, approval mode, leases, capabilities', [0, 0]),
  policy: spec(`policy [--approval-mode <${MODES}> | --toggle]`, [0, 0], { values: ['approval-mode'], booleans: ['toggle'] }),
  pack: spec('pack <packId> --enable | --disable', [1, 1], { booleans: ['enable', 'disable'] }),
  presets: spec('presets                            curated external MCP servers and detection', [0, 0]),
  'mcp-add': spec(
    'mcp-add --id <packId> --title <title> (--command <cmd> [--arg <value> ...] | --url <http-url>)\n' +
      '          [--category <cat>] [--default-risk <risk>] [--sync]\n' +
      '  mcp-add --preset <presetId> [--sync]',
    [0, 0],
    { values: ['id', 'title', 'command', 'url', 'category', 'default-risk', 'preset'], repeated: ['arg'], booleans: ['sync'] },
  ),
  'mcp-sync': spec('mcp-sync <packId>                  refresh the tool catalog of an external server', [1, 1]),
  'mcp-remove': spec('mcp-remove <packId>', [1, 1]),
  stop: spec('stop                               emergency stop on the running daemon', [0, 0]),
  service: spec('service <install|uninstall|status> [--port <port>] [--node-bin <path>] [--dry-run]', [1, 1], {
    values: ['port', 'node-bin'],
    booleans: ['dry-run'],
  }),
  help: spec('help', [0, 0]),
};

function usageText(): string {
  const lines = Object.values(COMMANDS).map((command) => `  ${command.usage}`);
  return [
    'Usage: t3-tool-gateway <command> [--state-dir <dir>] [options]   (flags take "--flag value")',
    '',
    ...lines,
    '',
    'State lives in --state-dir, else $T3_TOOL_GATEWAY_HOME, else ~/.t3-tool-gateway.',
    'call, status, stop and policy use a running daemon when one answers; other commands edit the state dir.',
    'app reports a daemon already serving that port (any port with --ensure) instead of starting another.',
    'policy --toggle flips between risk-tiered and auto-allow-guarded, like the dashboard switch.',
    '',
  ].join('\n');
}

interface ParsedArgs {
  readonly command: string;
  readonly positionals: readonly string[];
  readonly values: ReadonlyMap<string, string>;
  readonly repeated: ReadonlyMap<string, readonly string[]>;
  readonly booleans: ReadonlySet<string>;
}

function displayFlag(token: string): string {
  return JSON.stringify(redactSecrets(token.slice(0, 40)).text);
}

function parseArgs(argv: readonly string[]): ParsedArgs {
  const first = argv[0];
  const command = first === undefined || first === '--help' || first === '-h' ? 'help' : first;
  const commandSpec = COMMANDS[command];
  if (commandSpec === undefined) throw new UsageError(`Unknown command ${displayFlag(command)}.`);

  const positionals: string[] = [];
  const values = new Map<string, string>();
  const repeated = new Map<string, string[]>();
  const booleans = new Set<string>();
  for (let i = 1; i < argv.length; i += 1) {
    const token = argv[i] ?? '';
    if (token === '--help' || token === '-h') return { command: 'help', positionals: [], values, repeated, booleans };
    if (!token.startsWith('-') || token === '-') {
      positionals.push(token);
      continue;
    }
    const eq = token.indexOf('=');
    if (eq !== -1) throw new UsageError(`Use "${token.slice(0, Math.min(eq, 40))} <value>", not the --flag=value form.`);
    const name = token.startsWith('--') ? token.slice(2) : '';
    if (commandSpec.values.includes(name) || commandSpec.repeated.includes(name)) {
      const value = argv[i + 1];
      if (value === undefined) throw new UsageError(`--${name} needs a value.`);
      i += 1;
      if (commandSpec.repeated.includes(name)) {
        repeated.set(name, [...(repeated.get(name) ?? []), value]);
      } else {
        if (values.has(name)) throw new UsageError(`--${name} was given twice.`);
        values.set(name, value);
      }
    } else if (commandSpec.booleans.includes(name)) {
      booleans.add(name);
    } else {
      throw new UsageError(`Unknown flag ${displayFlag(token)} for "${command}".`);
    }
  }
  if (positionals.length < commandSpec.minPositionals || positionals.length > commandSpec.maxPositionals) {
    throw new UsageError(`Usage: t3-tool-gateway ${commandSpec.usage.split('\n')[0]}`);
  }
  return { command, positionals, values, repeated, booleans };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function printJson(io: CliIo, value: unknown): void {
  io.stdout(`${JSON.stringify(redactJsonValue(value), null, 2)}\n`);
}

function stateDirOf(args: ParsedArgs): string {
  return resolveStateDir(args.values.get('state-dir'));
}

async function withEngine<T>(args: ParsedArgs, run: (engine: GatewayEngine) => Promise<T> | T): Promise<T> {
  const engine = new GatewayEngine({ stateDir: stateDirOf(args) });
  try {
    return await run(engine);
  } finally {
    await engine.dispose();
  }
}

function requirePackId(raw: string | undefined): NonNullable<ReturnType<typeof parsePackId>> {
  const packId = parsePackId(raw);
  if (packId === null) throw new UsageError(`Invalid pack id ${displayFlag(raw ?? '')}.`);
  return packId;
}

function parseInteger(name: string, raw: string, min: number, max: number): number {
  const value = Number(raw);
  if (!/^\d+$/.test(raw) || !Number.isSafeInteger(value) || value < min || value > max) {
    throw new UsageError(`--${name} must be an integer from ${min} to ${max}.`);
  }
  return value;
}

async function dispatchPreferDaemon(args: ParsedArgs, tool: string, toolArgs: Readonly<Record<string, unknown>>): Promise<GatewayDispatchResult> {
  const threadId = threadIdFromEnv();
  const context = { clientSessionId: 'cli', projectPath: process.cwd(), ...(threadId !== undefined ? { threadId } : {}) };
  const viaDaemon = await dispatchViaDaemon(stateDirOf(args), { tool, args: toolArgs, ...context });
  if (viaDaemon.reachable) return viaDaemon;
  return withEngine(args, (engine) => dispatchGatewayMcpTool(engine, tool, toolArgs, context));
}

function report(io: CliIo, outcome: GatewayDispatchResult): number {
  printJson(io, outcome.result);
  return outcome.isError ? 1 : 0;
}

/** Bracket an IPv6 host so the printed URL parses. */
function urlHost(host: string): string {
  return host.includes(':') ? `[${host}]` : host;
}

/** The dashboard switch's move: approvals on (risk-tiered) and off (auto-allow-guarded). Strict turns off. */
function toggledMode(current: ApprovalMode): ApprovalMode {
  return current === 'auto-allow-guarded' ? 'risk-tiered' : 'auto-allow-guarded';
}

const CORRUPT_POLICY_NOTE = 'The policy file is corrupt, so every call is denied. Pick a mode with --approval-mode to rewrite it.';

async function togglePolicy(args: ParsedArgs, io: CliIo): Promise<number> {
  const stateDir = stateDirOf(args);
  const live = await requestDaemonApi(stateDir, 'GET', '/api/v1/policy');
  if (!live.reachable) {
    return withEngine(args, async (engine) => {
      const policy = engine.getPolicy();
      if (policy.corrupt === true) {
        printJson(io, { ok: false, updated: false, error: CORRUPT_POLICY_NOTE });
        return 1;
      }
      const updated = engine.setApprovalMode(toggledMode(policy.approvalMode));
      printJson(io, { policyPath: engine.policyPath, approvalMode: updated.approvalMode, previousMode: policy.approvalMode, updated: true });
      return 0;
    });
  }
  if (!live.ok) {
    printJson(io, { viaDaemon: true, ok: false, ...(live.status !== undefined ? { status: live.status } : {}), result: live.result });
    return 1;
  }
  const policy = typeof live.result === 'object' && live.result !== null ? (live.result as Readonly<Record<string, unknown>>) : {};
  if (policy['corrupt'] === true) {
    printJson(io, { viaDaemon: true, ok: false, updated: false, error: CORRUPT_POLICY_NOTE });
    return 1;
  }
  const current = policy['approvalMode'];
  if (typeof current !== 'string' || !isApprovalMode(current)) {
    printJson(io, { viaDaemon: true, ok: false, updated: false, error: 'The daemon did not report a valid approval mode.' });
    return 1;
  }
  const next = toggledMode(current);
  const set = await requestDaemonApi(stateDir, 'POST', '/api/v1/policy/approval-mode', { approvalMode: next });
  if (!set.reachable || !set.ok) {
    printJson(io, {
      viaDaemon: true,
      ok: false,
      updated: false,
      ...(set.reachable ? { ...(set.status !== undefined ? { status: set.status } : {}), result: set.result } : { error: 'The daemon stopped before the change was sent. Nothing was changed.' }),
    });
    return 1;
  }
  printJson(io, { approvalMode: next, previousMode: current, updated: true, viaDaemon: true });
  return 0;
}

const SERVICE_ACTIONS = ['install', 'uninstall', 'status'] as const;
type ServiceAction = (typeof SERVICE_ACTIONS)[number];

function isServiceAction(value: string | undefined): value is ServiceAction {
  return (SERVICE_ACTIONS as readonly (string | undefined)[]).includes(value);
}

function waitForSignal(): Promise<void> {
  return new Promise((resolve) => {
    const done = (): void => {
      process.removeListener('SIGINT', done);
      process.removeListener('SIGTERM', done);
      resolve();
    };
    process.once('SIGINT', done);
    process.once('SIGTERM', done);
  });
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

type Handler = (args: ParsedArgs, io: CliIo) => Promise<number>;

async function addExternalServer(args: ParsedArgs, io: CliIo): Promise<number> {
  const presetId = args.values.get('preset');
  const custom = ['id', 'title', 'command', 'url', 'category', 'default-risk'].filter((name) => args.values.has(name));
  if (presetId !== undefined && (custom.length > 0 || args.repeated.has('arg'))) {
    throw new UsageError('--preset takes only --sync and --state-dir.');
  }

  return withEngine(args, async (engine) => {
    let config: ExternalMcpServerConfig;
    if (presetId !== undefined) {
      const preset = engine.listPresets().find((info) => info.preset.id === presetId);
      if (preset === undefined) {
        throw new UsageError(`Unknown preset. Run "t3-tool-gateway presets" (known: ${engine.listPresets().map((p) => p.preset.id).join(', ')}).`);
      }
      config = { ...preset.preset, cachedTools: [] };
    } else {
      const id = requirePackId(args.values.get('id'));
      const title = args.values.get('title');
      if (title === undefined || title.trim() === '') throw new UsageError('mcp-add needs --title (or use --preset).');
      const command = args.values.get('command');
      const url = args.values.get('url');
      if ((command === undefined) === (url === undefined)) throw new UsageError('mcp-add needs exactly one of --command or --url.');
      if (url !== undefined && args.repeated.has('arg')) throw new UsageError('--arg works only with --command.');
      const category = args.values.get('category') ?? 'external-mcp';
      if (!isToolCategory(category)) throw new UsageError(`--category must be one of: ${TOOL_CATEGORIES.join(', ')}.`);
      const defaultRisk = args.values.get('default-risk') ?? 'write';
      if (!isRiskTier(defaultRisk)) throw new UsageError(`--default-risk must be one of: ${RISK_ORDER.join(', ')}.`);
      const transport: ExternalMcpTransport =
        command !== undefined ? { kind: 'stdio', command, args: args.repeated.get('arg') ?? [] } : { kind: 'http', url: url ?? '' };
      config = {
        id,
        title: title.trim(),
        description: title.trim(),
        category,
        enabled: true,
        transport,
        idleTtlMs: DEFAULT_MCP_IDLE_TTL_MS,
        defaultRisk,
        cachedTools: [],
      };
    }

    const liveAdd = await requestDaemonApi(stateDirOf(args), 'POST', '/api/v1/servers', config);
    if (liveAdd.reachable) {
      if (!liveAdd.ok) {
        printJson(io, { viaDaemon: true, ok: false, ...(liveAdd.status !== undefined ? { status: liveAdd.status } : {}), result: liveAdd.result });
        return 1;
      }
      const summary = { packId: config.id, title: config.title, transport: config.transport.kind, defaultRisk: config.defaultRisk, registered: true, viaDaemon: true };
      if (!args.booleans.has('sync')) {
        printJson(io, { ...summary, toolCount: 0, hint: `Run "t3-tool-gateway mcp-sync ${config.id}" to load its tools.` });
        return 0;
      }
      const liveSync = await requestDaemonApi(stateDirOf(args), 'POST', `/api/v1/servers/${encodeURIComponent(config.id)}/sync`, {}, 60_000);
      if (!liveSync.reachable || !liveSync.ok) {
        printJson(io, { ...summary, toolCount: 0, syncError: liveSync.reachable ? liveSync.result : 'Daemon unreachable during sync' });
        return 1;
      }
      printJson(io, { ...summary, ...(typeof liveSync.result === 'object' && liveSync.result !== null ? liveSync.result : { result: liveSync.result }) });
      return 0;
    }

    const saved = engine.upsertExternalServer(config);
    const summary = { packId: saved.id, title: saved.title, transport: saved.transport.kind, defaultRisk: saved.defaultRisk, registered: true };
    if (!args.booleans.has('sync')) {
      printJson(io, { ...summary, toolCount: 0, hint: `Run "t3-tool-gateway mcp-sync ${saved.id}" to load its tools.` });
      return 0;
    }
    try {
      const synced = await engine.syncExternalServer(saved.id);
      printJson(io, { ...summary, ...synced });
      return 0;
    } catch (error) {
      printJson(io, { ...summary, toolCount: 0, syncError: error instanceof Error ? error.message : String(error) });
      return 1;
    }
  });
}

const HANDLERS: Readonly<Record<string, Handler>> = {
  help: async (_args, io) => {
    io.stdout(usageText());
    return 0;
  },

  mcp: async (args) => {
    await runStdioMcpServer({ stateDir: stateDirOf(args), preferDaemon: !args.booleans.has('standalone') });
    return 0;
  },

  app: async (args, io) => {
    const rawPort = args.values.get('port');
    const port = rawPort === undefined ? undefined : parseInteger('port', rawPort, 0, 65_535);
    const stateDir = stateDirOf(args);
    // Port 0 asks for a fresh server on any free port, so only --ensure attaches to a live one then.
    const requestedPort = port ?? DEFAULT_DAEMON_PORT;
    const live = readDaemonRuntimeInfo(stateDir);
    if (live !== null && (args.booleans.has('ensure') || (requestedPort !== 0 && live.port === requestedPort)) && (await isDaemonRunning(stateDir))) {
      io.stdout(`T3 Tool Gateway UI: http://${urlHost(live.host)}:${live.port}/ (already running; pid ${live.pid})\n`);
      return 0;
    }
    const { startGatewayAppServer } = await import('./app/server.ts');
    const handle = await startGatewayAppServer({ stateDir, ...(port !== undefined ? { port } : {}) });
    // Built from host and port only: handle.url or the handle's tokens must never reach the terminal.
    io.stdout(`T3 Tool Gateway UI: http://${urlHost(handle.host)}:${handle.port}/\nPress Ctrl+C to stop.\n`);
    await waitForSignal();
    await handle.close();
    return 0;
  },

  search: async (args, io) => {
    const category = args.values.get('category');
    if (category !== undefined && !isToolCategory(category)) throw new UsageError(`--category must be one of: ${TOOL_CATEGORIES.join(', ')}.`);
    const riskMax = args.values.get('risk-max');
    if (riskMax !== undefined && !isRiskTier(riskMax)) throw new UsageError(`--risk-max must be one of: ${RISK_ORDER.join(', ')}.`);
    const rawLimit = args.values.get('limit');
    const limit = rawLimit === undefined ? undefined : parseInteger('limit', rawLimit, 1, MAX_SEARCH_LIMIT);
    const toolArgs = {
      query: args.positionals.join(' '),
      ...(category !== undefined ? { category } : {}),
      ...(riskMax !== undefined ? { riskMax } : {}),
      ...(limit !== undefined ? { limit } : {}),
    };
    return report(io, await withEngine(args, (engine) => dispatchGatewayMcpTool(engine, 'tool_search', toolArgs)));
  },

  describe: async (args, io) =>
    report(io, await withEngine(args, (engine) => dispatchGatewayMcpTool(engine, 'tool_describe', { toolId: args.positionals[0] }))),

  call: async (args, io) => {
    const rawJson = args.values.get('args');
    let callArgs: unknown;
    if (rawJson !== undefined) {
      try {
        callArgs = JSON.parse(rawJson);
      } catch {
        throw new UsageError('--args must be a JSON object.');
      }
      if (typeof callArgs !== 'object' || callArgs === null || Array.isArray(callArgs)) throw new UsageError('--args must be a JSON object.');
    }
    const reason = args.values.get('reason');
    return report(
      io,
      await dispatchPreferDaemon(args, 'tool_call', {
        toolId: args.positionals[0],
        ...(callArgs !== undefined ? { args: callArgs } : {}),
        ...(reason !== undefined ? { reason } : {}),
      }),
    );
  },

  status: async (args, io) => report(io, await dispatchPreferDaemon(args, 'tool_status', {})),

  policy: async (args, io) => {
    const mode = args.values.get('approval-mode');
    if (mode !== undefined && args.booleans.has('toggle')) throw new UsageError('Use --approval-mode or --toggle, not both.');
    if (args.booleans.has('toggle')) return togglePolicy(args, io);
    if (mode !== undefined && !isApprovalMode(mode)) throw new UsageError(`--approval-mode must be one of: ${APPROVAL_MODES.join(', ')}.`);
    if (mode !== undefined) {
      const live = await requestDaemonApi(stateDirOf(args), 'POST', '/api/v1/policy/approval-mode', { approvalMode: mode });
      if (live.reachable) {
        if (!live.ok) {
          printJson(io, { viaDaemon: true, ok: false, ...(live.status !== undefined ? { status: live.status } : {}), result: live.result });
          return 1;
        }
        printJson(io, { approvalMode: mode, updated: true, viaDaemon: true });
        return 0;
      }
    }
    return withEngine(args, async (engine) => {
      if (mode === undefined) {
        printJson(io, { policyPath: engine.policyPath, ...engine.getPolicy() });
        return 0;
      }
      const updated = engine.setApprovalMode(mode);
      printJson(io, { policyPath: engine.policyPath, approvalMode: updated.approvalMode, updated: true });
      return 0;
    });
  },

  pack: async (args, io) => {
    const enable = args.booleans.has('enable');
    if (enable === args.booleans.has('disable')) throw new UsageError('pack needs exactly one of --enable or --disable.');
    const packId = requirePackId(args.positionals[0]);
    const live = await requestDaemonApi(stateDirOf(args), 'POST', `/api/v1/packs/${encodeURIComponent(packId)}/enabled`, { enabled: enable });
    if (live.reachable) {
      if (!live.ok) {
        printJson(io, { viaDaemon: true, ok: false, ...(live.status !== undefined ? { status: live.status } : {}), result: live.result });
        return 1;
      }
      printJson(io, { packId, enabled: enable, viaDaemon: true });
      return 0;
    }
    return withEngine(args, async (engine) => {
      const known =
        engine.listAllToolsWithState().some((tool) => tool.packId === packId) || engine.listExternalServers().some((s) => s.id === packId);
      if (!known) {
        io.stderr(`t3-tool-gateway: unknown pack "${packId}". Run "t3-tool-gateway search <query>" or "status" to list packs.\n`);
        return 1;
      }
      engine.setPackEnabled(packId, enable);
      printJson(io, { packId, enabled: enable });
      return 0;
    });
  },

  presets: async (args, io) =>
    withEngine(args, (engine) => {
      const registered = new Set(engine.listExternalServers().map((server) => server.id));
      printJson(
        io,
        engine.listPresets().map((info) => ({
          id: info.preset.id,
          title: info.preset.title,
          description: info.preset.description,
          category: info.preset.category,
          defaultRisk: info.preset.defaultRisk,
          transport: info.preset.transport,
          detected: info.detected,
          detectedReason: info.detectedReason,
          recommendedForPlatform: info.recommendedForPlatform,
          installHint: info.installHint,
          registered: registered.has(info.preset.id),
        })),
      );
      return 0;
    }),

  'mcp-add': addExternalServer,

  'mcp-sync': async (args, io) => {
    const packId = requirePackId(args.positionals[0]);
    const live = await requestDaemonApi(stateDirOf(args), 'POST', `/api/v1/servers/${encodeURIComponent(packId)}/sync`, {}, 60_000);
    if (live.reachable) {
      if (!live.ok) {
        printJson(io, { viaDaemon: true, ok: false, ...(live.status !== undefined ? { status: live.status } : {}), result: live.result });
        return 1;
      }
      printJson(io, { packId, viaDaemon: true, ...(typeof live.result === 'object' && live.result !== null ? live.result : { result: live.result }) });
      return 0;
    }
    return withEngine(args, async (engine) => {
      if (engine.listExternalServers().every((server) => server.id !== packId)) {
        io.stderr(`t3-tool-gateway: external server "${packId}" is not registered.\n`);
        return 1;
      }
      printJson(io, { packId, ...(await engine.syncExternalServer(packId)) });
      return 0;
    });
  },

  'mcp-remove': async (args, io) => {
    const packId = requirePackId(args.positionals[0]);
    const live = await requestDaemonApi(stateDirOf(args), 'DELETE', `/api/v1/servers/${encodeURIComponent(packId)}`);
    if (live.reachable) {
      if (!live.ok) {
        printJson(io, { viaDaemon: true, ok: false, ...(live.status !== undefined ? { status: live.status } : {}), result: live.result });
        return 1;
      }
      printJson(io, { packId, removed: true, viaDaemon: true });
      return 0;
    }
    return withEngine(args, async (engine) => {
      if (!(await engine.removeExternalServer(packId))) {
        io.stderr(`t3-tool-gateway: external server "${packId}" is not registered.\n`);
        return 1;
      }
      printJson(io, { packId, removed: true });
      return 0;
    });
  },

  service: async (args, io) => {
    const action = args.positionals[0];
    if (!isServiceAction(action)) throw new UsageError(`service needs one of: ${SERVICE_ACTIONS.join(', ')}.`);
    const rawPort = args.values.get('port');
    const port = rawPort === undefined ? undefined : parseInteger('port', rawPort, 1, 65_535);
    const nodeBin = args.values.get('node-bin');
    if (nodeBin !== undefined && nodeBin.trim() === '') throw new UsageError('--node-bin needs a path.');
    const service = await import('./service/index.ts');
    const options = {
      stateDir: stateDirOf(args),
      dryRun: args.booleans.has('dry-run'),
      ...(port !== undefined ? { port } : {}),
      ...(nodeBin !== undefined ? { nodeBin } : {}),
    };
    const run = { install: service.installGatewayService, uninstall: service.uninstallGatewayService, status: service.getGatewayServiceStatus }[action];
    const result = await run(options);
    printJson(io, result);
    return result.ok ? 0 : 1;
  },

  stop: async (args, io) => {
    const outcome = await requestDaemonEmergencyStop(stateDirOf(args), 'Owner ran t3-tool-gateway stop');
    if (!outcome.reachable) {
      printJson(io, { daemonRunning: false, stopped: false, note: 'No T3 Tool Gateway daemon is running, so there is nothing to stop.' });
      return 0;
    }
    printJson(io, { daemonRunning: true, stopped: outcome.ok, ...(outcome.status !== undefined ? { status: outcome.status } : {}), result: outcome.result });
    return outcome.ok ? 0 : 1;
  },
};

export async function runCli(argv: readonly string[], io: CliIo = PROCESS_IO): Promise<number> {
  try {
    const args = parseArgs(argv);
    const handler = HANDLERS[args.command];
    if (handler === undefined) throw new UsageError(`Unknown command "${args.command}".`);
    return await handler(args, io);
  } catch (error) {
    const message = redactSecrets(error instanceof Error ? error.message : String(error)).text;
    if (error instanceof UsageError) {
      io.stderr(`t3-tool-gateway: ${message}\n\n${usageText()}`);
      return 2;
    }
    io.stderr(`t3-tool-gateway: ${message}\n`);
    return 1;
  }
}

function isDirectExecution(): boolean {
  const entry = process.argv[1];
  if (entry === undefined) return false;
  try {
    const self = new URL(import.meta.url).href;
    const invoked = pathToFileURL(realpathSync(entry)).href;
    return process.platform === 'win32' ? self.toLowerCase() === invoked.toLowerCase() : self === invoked;
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  void runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
