/**
 * Tool catalog registry: built-in descriptors plus persisted external MCP servers and enable/disable state.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { BUILTIN_TOOL_DESCRIPTORS } from '../contracts/builtin-catalog.ts';
import { MAX_CONFIG_FILE_BYTES } from '../contracts/limits.ts';
import { compareRisk, isRiskTier, parsePackId, parseToolId } from '../contracts/types.ts';
import type {
  CachedRemoteTool,
  ExternalMcpServerConfig,
  ExternalMcpTransport,
  PackId,
  Platform,
  RegistryConfig,
  RiskTier,
  ToolCategory,
  ToolDescriptor,
  ToolId,
  ToolSearchHit,
} from '../contracts/types.ts';
import { searchCatalog, tokenize } from './bm25.ts';
import type { CatalogSearchQuery } from './bm25.ts';

// ---------------------------------------------------------------------------
// Risk inference
// ---------------------------------------------------------------------------

interface RiskRule {
  readonly risk: RiskTier;
  /** Matched against whole tokens of the tool name. */
  readonly nameWords: readonly string[];
  /** Matched against the snake_cased tool name as a token sequence. */
  readonly namePhrases: readonly string[];
  /** Matched against description tokens. Only escalating, unambiguous words belong here. */
  readonly descriptionWords: readonly string[];
}

const RISK_RULES: readonly RiskRule[] = [
  {
    risk: 'destructive',
    nameWords: ['delete', 'remove', 'drop', 'destroy', 'kill', 'rm', 'exec', 'execute', 'shell', 'eval', 'evaluate', 'terminate'],
    namePhrases: ['run_command'],
    // No `drop` here: "drag and drop" is input, not destruction.
    descriptionWords: ['delete', 'remove', 'destroy', 'kill', 'rm', 'exec', 'execute', 'shell', 'eval', 'terminate'],
  },
  {
    risk: 'input-control',
    nameWords: ['click', 'type', 'hotkey', 'mouse', 'scroll', 'drag', 'focus', 'launch', 'press', 'fill', 'hover'],
    namePhrases: ['key_combo'],
    descriptionWords: ['click', 'hotkey', 'mouse', 'scroll', 'drag', 'keystroke'],
  },
  {
    risk: 'screen-record',
    nameWords: ['screencast'],
    namePhrases: ['record_start', 'record_stop'],
    descriptionWords: ['screencast'],
  },
  {
    risk: 'screen-read',
    nameWords: ['screenshot', 'capture', 'snapshot'],
    namePhrases: ['clipboard_read'],
    descriptionWords: ['screenshot'],
  },
  {
    risk: 'read-only',
    nameWords: ['read', 'get', 'list', 'search', 'status', 'describe', 'walkthrough', 'inspect', 'check', 'audit', 'premerge'],
    namePhrases: [],
    descriptionWords: [],
  },
];

function maxRisk(a: RiskTier, b: RiskTier): RiskTier {
  return compareRisk(a, b) >= 0 ? a : b;
}

export function inferRemoteToolRisk(
  toolName: string,
  description: string,
  defaultRisk: RiskTier,
  overrides?: Readonly<Record<string, RiskTier>>,
): RiskTier {
  const override = overrides?.[toolName];
  if (override !== undefined && isRiskTier(override)) return override;

  const nameTokens = tokenize(toolName);
  const nameSet = new Set(nameTokens);
  const snake = `_${nameTokens.join('_')}_`;
  const fromName = RISK_RULES.find(
    (rule) => rule.nameWords.some((w) => nameSet.has(w)) || rule.namePhrases.some((p) => snake.includes(`_${p}_`)),
  )?.risk;

  // The description is remote-controlled prose: it may escalate risk but never lower it.
  const descSet = new Set(tokenize(description));
  const fromDescription = RISK_RULES.find((rule) => rule.descriptionWords.some((w) => descSet.has(w)))?.risk;

  const base = fromName ?? defaultRisk;
  return fromDescription === undefined ? base : maxRisk(base, fromDescription);
}

// ---------------------------------------------------------------------------
// Config parsing
// ---------------------------------------------------------------------------

const TOOL_CATEGORIES: readonly ToolCategory[] = [
  'screen', 'desktop', 'window', 'ocr', 'clipboard', 'media', 'notify', 'terminal', 'browser', 'external-mcp',
];
const ALL_PLATFORMS: readonly Platform[] = ['win32', 'darwin', 'linux'];
const BUILTIN_PACK_IDS: ReadonlySet<string> = new Set(BUILTIN_TOOL_DESCRIPTORS.map((t) => t.packId));
const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const MAX_REMOTE_SUMMARY_CHARS = 200;

export function defaultRegistryConfig(): RegistryConfig {
  return { version: 1, disabledPacks: [], disabledTools: [], externalServers: [] };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function fail(path: string, message: string): never {
  throw new Error(`Invalid registry config at ${path}: ${message}`);
}

function parseStringArray(value: unknown, path: string): string[] {
  if (!Array.isArray(value) || !value.every((v) => typeof v === 'string')) fail(path, 'expected an array of strings');
  return [...(value as string[])];
}

function parseString(value: unknown, path: string, allowEmpty = true): string {
  if (typeof value !== 'string' || (!allowEmpty && value.trim() === '')) fail(path, 'expected a non-empty string');
  return value;
}

function parseRisk(value: unknown, path: string): RiskTier {
  if (!isRiskTier(value)) fail(path, 'expected a risk tier');
  return value;
}

function parseTransport(value: unknown, path: string): ExternalMcpTransport {
  if (!isRecord(value)) fail(path, 'expected an object');
  if (value['kind'] === 'stdio') {
    const command = parseString(value['command'], `${path}.command`, false);
    const args = parseStringArray(value['args'], `${path}.args`);
    const cwd = value['cwd'] === undefined ? undefined : parseString(value['cwd'], `${path}.cwd`, false);
    const envAllowlist =
      value['envAllowlist'] === undefined ? undefined : parseStringArray(value['envAllowlist'], `${path}.envAllowlist`);
    if (envAllowlist && !envAllowlist.every((name) => ENV_NAME_RE.test(name))) {
      fail(`${path}.envAllowlist`, 'contains an invalid environment variable name');
    }
    return {
      kind: 'stdio',
      command,
      args,
      ...(cwd === undefined ? {} : { cwd }),
      ...(envAllowlist === undefined ? {} : { envAllowlist }),
    };
  }
  if (value['kind'] === 'http') {
    const url = parseString(value['url'], `${path}.url`, false);
    if (!/^https?:\/\//i.test(url)) fail(`${path}.url`, 'expected an http(s) URL');
    const authEnvVar =
      value['authEnvVar'] === undefined ? undefined : parseString(value['authEnvVar'], `${path}.authEnvVar`, false);
    if (authEnvVar !== undefined && !ENV_NAME_RE.test(authEnvVar)) fail(`${path}.authEnvVar`, 'invalid variable name');
    return { kind: 'http', url, ...(authEnvVar === undefined ? {} : { authEnvVar }) };
  }
  return fail(`${path}.kind`, 'expected "stdio" or "http"');
}

function parseCachedTool(value: unknown, path: string): CachedRemoteTool {
  if (!isRecord(value)) fail(path, 'expected an object');
  const inputSchema = value['inputSchema'];
  if (!isRecord(inputSchema)) fail(`${path}.inputSchema`, 'expected an object');
  return {
    remoteName: parseString(value['remoteName'], `${path}.remoteName`, false),
    description: parseString(value['description'], `${path}.description`),
    inputSchema,
    inferredRisk: parseRisk(value['inferredRisk'], `${path}.inferredRisk`),
  };
}

export function parseExternalServerConfig(value: unknown, path = 'server'): ExternalMcpServerConfig {
  if (!isRecord(value)) fail(path, 'expected an object');
  const id = parsePackId(value['id']);
  if (!id) fail(`${path}.id`, 'expected a valid pack id');
  if (BUILTIN_PACK_IDS.has(id)) fail(`${path}.id`, `"${id}" is reserved for a built-in pack`);
  const category = value['category'];
  if (typeof category !== 'string' || !(TOOL_CATEGORIES as readonly string[]).includes(category)) {
    fail(`${path}.category`, 'expected a tool category');
  }
  if (typeof value['enabled'] !== 'boolean') fail(`${path}.enabled`, 'expected a boolean');
  const idleTtlMs = value['idleTtlMs'];
  if (typeof idleTtlMs !== 'number' || !Number.isFinite(idleTtlMs) || idleTtlMs <= 0) {
    fail(`${path}.idleTtlMs`, 'expected a positive number');
  }
  let riskOverrides: Record<string, RiskTier> | undefined;
  if (value['riskOverrides'] !== undefined) {
    const raw = value['riskOverrides'];
    if (!isRecord(raw)) fail(`${path}.riskOverrides`, 'expected an object');
    riskOverrides = {};
    for (const [name, risk] of Object.entries(raw)) riskOverrides[name] = parseRisk(risk, `${path}.riskOverrides.${name}`);
  }
  const cachedRaw = value['cachedTools'];
  if (!Array.isArray(cachedRaw)) fail(`${path}.cachedTools`, 'expected an array');
  const lastSyncedAt =
    value['lastSyncedAt'] === undefined ? undefined : parseString(value['lastSyncedAt'], `${path}.lastSyncedAt`);
  return {
    id,
    title: parseString(value['title'], `${path}.title`, false),
    description: parseString(value['description'], `${path}.description`),
    category: category as ToolCategory,
    enabled: value['enabled'],
    transport: parseTransport(value['transport'], `${path}.transport`),
    idleTtlMs,
    defaultRisk: parseRisk(value['defaultRisk'], `${path}.defaultRisk`),
    ...(riskOverrides === undefined ? {} : { riskOverrides }),
    cachedTools: cachedRaw.map((tool, i) => parseCachedTool(tool, `${path}.cachedTools[${i}]`)),
    ...(lastSyncedAt === undefined ? {} : { lastSyncedAt }),
  };
}

/** Parses persisted registry JSON. `null` (no file) yields defaults; corrupt or invalid input throws. */
export function parseRegistryConfig(rawJson: string | null): RegistryConfig {
  if (rawJson === null) return defaultRegistryConfig();
  if (rawJson.length > MAX_CONFIG_FILE_BYTES) throw new Error('Registry config exceeds the maximum config file size');
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error('Registry config is not valid JSON');
  }
  if (!isRecord(parsed)) fail('$', 'expected an object');
  if (parsed['version'] !== 1) fail('$.version', 'expected 1');
  const servers = parsed['externalServers'];
  if (!Array.isArray(servers)) fail('$.externalServers', 'expected an array');
  const externalServers = servers.map((s, i) => parseExternalServerConfig(s, `$.externalServers[${i}]`));
  const ids = new Set<string>();
  for (const server of externalServers) {
    if (ids.has(server.id)) fail('$.externalServers', `duplicate server id "${server.id}"`);
    ids.add(server.id);
  }
  return {
    version: 1,
    disabledPacks: parseStringArray(parsed['disabledPacks'], '$.disabledPacks'),
    disabledTools: parseStringArray(parsed['disabledTools'], '$.disabledTools'),
    externalServers,
  };
}

// ---------------------------------------------------------------------------
// Remote tool projection
// ---------------------------------------------------------------------------

function sanitizeRemoteName(remoteName: string): string {
  const cleaned = remoteName.replace(/[^a-zA-Z0-9._-]/g, '_').replace(/^[^a-zA-Z0-9]+/, '').slice(0, 96);
  return cleaned === '' ? 'tool' : cleaned;
}

function summarize(server: ExternalMcpServerConfig, tool: CachedRemoteTool): string {
  const text = tool.description.replace(/\s+/g, ' ').trim();
  if (text === '') return `${server.title} tool ${tool.remoteName}`.slice(0, MAX_REMOTE_SUMMARY_CHARS);
  return text.length <= MAX_REMOTE_SUMMARY_CHARS ? text : `${text.slice(0, MAX_REMOTE_SUMMARY_CHARS - 3)}...`;
}

function projectServerTools(server: ExternalMcpServerConfig): ToolDescriptor[] {
  const used = new Set<string>();
  const out: ToolDescriptor[] = [];
  for (const tool of server.cachedTools) {
    const base = sanitizeRemoteName(tool.remoteName);
    let local = base;
    for (let n = 2; used.has(local); n += 1) {
      const suffix = `_${n}`;
      local = `${base.slice(0, 96 - suffix.length)}${suffix}`;
    }
    const id = parseToolId(`${server.id}.${local}`);
    if (!id) continue;
    used.add(local);
    out.push({
      id,
      packId: server.id,
      name: tool.remoteName,
      summary: summarize(server, tool),
      keywords: [server.title],
      category: server.category,
      risk: tool.inferredRisk,
      platforms: ALL_PLATFORMS,
      inputSchema: tool.inputSchema,
      backend:
        server.transport.kind === 'stdio'
          ? { kind: 'mcp-stdio', serverId: server.id, remoteToolName: tool.remoteName }
          : { kind: 'mcp-http', serverId: server.id, remoteToolName: tool.remoteName },
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

export interface ToolCatalogRegistryOptions {
  /** Where the registry JSON lives. Without it the registry is in-memory only. */
  readonly configPath?: string;
  readonly readFile?: (path: string) => string;
  readonly writeFile?: (path: string, data: string) => void;
  readonly builtinTools?: readonly ToolDescriptor[];
}

function defaultReadFile(path: string): string {
  return readFileSync(path, 'utf8');
}

function defaultWriteFile(path: string, data: string): void {
  writeFileSync(path, data, { encoding: 'utf8', mode: 0o600 });
}

function isMissingFile(error: unknown): boolean {
  return isRecord(error) && error['code'] === 'ENOENT';
}

export class ToolCatalogRegistry {
  readonly #configPath: string | undefined;
  readonly #writeFile: (path: string, data: string) => void;
  readonly #builtins: readonly ToolDescriptor[];
  #config: RegistryConfig;
  /** Set when the persisted file exists but could not be parsed; mutations refuse to overwrite it. */
  readonly loadError: string | null;

  constructor(options: ToolCatalogRegistryOptions = {}) {
    this.#configPath = options.configPath;
    this.#writeFile = options.writeFile ?? defaultWriteFile;
    this.#builtins = options.builtinTools ?? BUILTIN_TOOL_DESCRIPTORS;
    let config = defaultRegistryConfig();
    let loadError: string | null = null;
    if (this.#configPath !== undefined) {
      const read = options.readFile ?? defaultReadFile;
      let raw: string | null = null;
      try {
        raw = read(this.#configPath);
      } catch (error) {
        if (!isMissingFile(error)) loadError = 'Registry config could not be read';
      }
      if (loadError === null) {
        try {
          config = parseRegistryConfig(raw);
        } catch (error) {
          loadError = error instanceof Error ? error.message : 'Registry config is invalid';
        }
      }
    }
    this.#config = config;
    this.loadError = loadError;
  }

  get config(): RegistryConfig {
    return this.#config;
  }

  listAllTools(opts: { includeDisabled?: boolean; platform?: Platform } = {}): ToolDescriptor[] {
    const tools: ToolDescriptor[] = [...this.#builtins];
    for (const server of this.#config.externalServers) {
      if (!opts.includeDisabled && !server.enabled) continue;
      tools.push(...projectServerTools(server));
    }
    return tools.filter(
      (tool) =>
        (opts.includeDisabled || (!this.isPackDisabled(tool.packId) && !this.isToolDisabled(tool.id))) &&
        (opts.platform === undefined || tool.platforms.includes(opts.platform)),
    );
  }

  /** Looks a tool up regardless of enabled state, so callers can report why it is unavailable. */
  getTool(toolId: ToolId): ToolDescriptor | undefined {
    return this.listAllTools({ includeDisabled: true }).find((tool) => tool.id === toolId);
  }

  search(params: CatalogSearchQuery): ToolSearchHit[] {
    const tools = this.listAllTools(params.platform === undefined ? {} : { platform: params.platform });
    return searchCatalog(tools, params);
  }

  isPackDisabled(packId: string): boolean {
    if (this.#config.disabledPacks.includes(packId)) return true;
    const server = this.getExternalServer(packId as PackId);
    return server !== undefined && !server.enabled;
  }

  isToolDisabled(toolId: string): boolean {
    return this.#config.disabledTools.includes(toolId);
  }

  /** For an external server this flips its own `enabled` flag; built-in packs use `disabledPacks`. */
  setPackEnabled(packId: PackId, enabled: boolean): void {
    const disabledPacks = toggle(this.#config.disabledPacks, packId, false);
    const server = this.getExternalServer(packId);
    if (server) {
      this.#update({
        disabledPacks,
        externalServers: this.#config.externalServers.map((s) => (s.id === packId ? { ...s, enabled } : s)),
      });
      return;
    }
    this.#update({ disabledPacks: toggle(disabledPacks, packId, !enabled) });
  }

  setToolEnabled(toolId: ToolId, enabled: boolean): void {
    this.#update({ disabledTools: toggle(this.#config.disabledTools, toolId, !enabled) });
  }

  upsertExternalServer(config: ExternalMcpServerConfig): void {
    const parsed = parseExternalServerConfig(config);
    const others = this.#config.externalServers.filter((s) => s.id !== parsed.id);
    const index = this.#config.externalServers.findIndex((s) => s.id === parsed.id);
    const next = [...others];
    next.splice(index === -1 ? next.length : index, 0, parsed);
    this.#update({ externalServers: next });
  }

  removeExternalServer(id: PackId): boolean {
    const next = this.#config.externalServers.filter((s) => s.id !== id);
    if (next.length === this.#config.externalServers.length) return false;
    this.#update({ externalServers: next });
    return true;
  }

  updateCachedTools(id: PackId, tools: readonly CachedRemoteTool[], syncedAtIso: string = new Date().toISOString()): boolean {
    const current = this.getExternalServer(id);
    if (!current) return false;
    this.upsertExternalServer({ ...current, cachedTools: tools, lastSyncedAt: syncedAtIso });
    return true;
  }

  getExternalServer(id: PackId): ExternalMcpServerConfig | undefined {
    return this.#config.externalServers.find((s) => s.id === id);
  }

  listExternalServers(): readonly ExternalMcpServerConfig[] {
    return this.#config.externalServers;
  }

  #update(patch: Partial<Omit<RegistryConfig, 'version'>>): void {
    if (this.loadError !== null) {
      throw new Error(`Refusing to overwrite unreadable registry config: ${this.loadError}`);
    }
    const next: RegistryConfig = { ...this.#config, ...patch };
    if (this.#configPath !== undefined) this.#writeFile(this.#configPath, `${JSON.stringify(next, null, 2)}\n`);
    this.#config = next;
  }
}

function toggle(list: readonly string[], value: string, present: boolean): string[] {
  const without = list.filter((v) => v !== value);
  return present ? [...without, value] : without;
}
