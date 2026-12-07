/**
 * Authoritative runtime limits, security defaults, and filesystem constants for T3 Tool Gateway.
 */

export const GATEWAY_VERSION = '0.1.0';
export const MCP_PROTOCOL_VERSION = '2024-11-05';

export const DEFAULT_DAEMON_HOST = '127.0.0.1';
export const DEFAULT_DAEMON_PORT = 47920;

export const MAX_MCP_FRAME_BYTES = 4 * 1024 * 1024;
export const MAX_HTTP_BODY_BYTES = 1 * 1024 * 1024;
export const MAX_CONFIG_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_INLINE_OUTPUT_CHARS = 8_000;
export const MAX_SEARCH_QUERY_CHARS = 500;
export const DEFAULT_SEARCH_LIMIT = 8;
export const MAX_SEARCH_LIMIT = 25;

export const DEFAULT_TOOL_TIMEOUT_MS = 30_000;
export const MAX_TOOL_TIMEOUT_MS = 300_000;
export const DEFAULT_APPROVAL_TIMEOUT_MS = 120_000;
export const MIN_APPROVAL_TIMEOUT_MS = 5_000;
export const MAX_APPROVAL_TIMEOUT_MS = 300_000;
export const DEFAULT_PACK_LEASE_MS = 15 * 60 * 1000;
export const MAX_PACK_LEASE_MS = 4 * 60 * 60 * 1000;
export const DEFAULT_MCP_IDLE_TTL_MS = 5 * 60 * 1000;
export const MAX_CONCURRENT_PENDING_APPROVALS = 32;
export const MAX_AUDIT_RETAINED_EVENTS = 500;

export const DEFAULT_PRIVATE_APPS: readonly string[] = [
  '1password',
  'bitwarden',
  'keepass',
  'keepassxc',
  'lastpass',
  'dashlane',
  'proton pass',
  'authy',
  'keychain access',
  'passwords',
  'credential manager',
  'enpass',
  't3 tool gateway',
];

export const HARD_GUARD_PATH_PATTERNS: readonly string[] = [
  '.env',
  '.pem',
  '.key',
  '.p12',
  '.pfx',
  'id_rsa',
  'id_ed25519',
  '/.ssh/',
  '\\.ssh\\',
  '/.aws/',
  '\\.aws\\',
  '/.gnupg/',
  '\\.gnupg\\',
  '/.t3-tool-gateway/auth.token',
  '\\.t3-tool-gateway\\auth.token',
  '/.t3-tool-gateway/policy.json',
  '\\.t3-tool-gateway\\policy.json',
  '/.duohelm/',
  '\\.duohelm\\',
  '/.t3-agent-hub/owner.token',
  '/.t3-agent-hub/auth.token',
];

export const STATE_DIR_ENV = 'T3_TOOL_GATEWAY_HOME';
export const DEFAULT_STATE_DIR_NAME = '.t3-tool-gateway';
