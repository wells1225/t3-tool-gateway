import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import {
  DEFAULT_APPROVAL_TIMEOUT_MS,
  DEFAULT_DAEMON_PORT,
  DEFAULT_PACK_LEASE_MS,
  DEFAULT_PRIVATE_APPS,
  DEFAULT_STATE_DIR_NAME,
  MAX_CONCURRENT_PENDING_APPROVALS,
  MAX_PACK_LEASE_MS,
  MIN_APPROVAL_TIMEOUT_MS,
  RISK_ORDER,
  STATE_DIR_ENV,
  unsafePackId,
  unsafeToolId,
} from '../src/contracts/index.ts';
import type {
  ApprovalMode,
  ApprovalRecord,
  ApprovalRequestId,
  LeaseId,
  PackLease,
  PolicyConfig,
  PolicyRule,
  PolicyVerdict,
  RiskTier,
} from '../src/contracts/index.ts';
import {
  ApprovalGate,
  applySecurityHeaders,
  assertNoSymlinkPath,
  constantTimeEquals,
  containsGatewayDashboardUrl,
  containsHardGuardPath,
  defaultPolicyConfig,
  ensurePrivateDir,
  evaluateToolCall,
  guardLoopbackRequest,
  isLoopbackAddress,
  isPrivateAppMatch,
  isSecretClipboardText,
  loadOrCreateToken,
  parsePolicyConfig,
  readBoundedJsonBody,
  redactJsonValue,
  redactSecrets,
  resolveStateDir,
  safeReadFile,
  safeWriteFile,
  serializePolicyConfig,
  summarizeRedactedArgs,
  verifyBearerToken,
  verifyCsrfToken,
  verifyHostHeader,
  verifyOriginHeaders,
} from '../src/security/index.ts';
import type { ApprovalGateEvent, LoopbackGuardResult } from '../src/security/index.ts';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const NOW = Date.parse('2026-12-07T12:00:00.000Z');

interface CallExtras {
  readonly projectPath?: string;
  readonly activeLeases?: readonly PackLease[];
  readonly nowMs?: number;
  readonly gatewayPort?: number;
}

function call(
  policy: PolicyConfig,
  toolId: string,
  risk: RiskTier,
  args: Record<string, unknown> = {},
  extras: CallExtras = {},
): PolicyVerdict {
  const packId = toolId.split('.')[0] ?? '';
  return evaluateToolCall(policy, {
    tool: { id: unsafeToolId(toolId), packId: unsafePackId(packId), risk },
    args,
    activeLeases: extras.activeLeases ?? [],
    nowMs: extras.nowMs ?? NOW,
    ...(extras.projectPath !== undefined ? { projectPath: extras.projectPath } : {}),
    ...(extras.gatewayPort !== undefined ? { gatewayPort: extras.gatewayPort } : {}),
  });
}

function withMode(approvalMode: ApprovalMode, overrides: Partial<PolicyConfig> = {}): PolicyConfig {
  return { ...defaultPolicyConfig(), approvalMode, ...overrides };
}

function lease(pack: string, maxRisk: RiskTier, expiresInMs: number = 60_000): PackLease {
  return {
    id: `lease_${pack}_${maxRisk}` as LeaseId,
    packId: unsafePackId(pack),
    maxRisk,
    grantedAt: new Date(NOW - 1000).toISOString(),
    expiresAt: new Date(NOW + expiresInMs).toISOString(),
    reason: 'test lease',
  };
}

function rule(partial: Partial<PolicyRule> & Pick<PolicyRule, 'id' | 'effect'>): PolicyRule {
  return { scope: 'global', ...partial };
}

function assertDeny(verdict: PolicyVerdict, code: string, message?: string): void {
  assert.equal(verdict.kind, 'deny', message ?? `expected deny, got ${JSON.stringify(verdict)}`);
  if (verdict.kind === 'deny') assert.equal(verdict.code, code, message);
}

/** A lease and an allow rule that would allow anything, to prove a guard is not bypassable. */
const EVERY_BYPASS: CallExtras = {
  activeLeases: RISK_ORDER.length > 0 ? ['screen', 'window', 'desktop', 'ocr', 'clipboard', 'notify', 'media'].map((p) => lease(p, 'destructive')) : [],
};
const ALLOW_EVERYTHING: PolicyRule = rule({ id: 'allow-everything', effect: 'allow' });

// ---------------------------------------------------------------------------
// Policy parser
// ---------------------------------------------------------------------------

test('defaultPolicyConfig is risk-tiered with the documented prompts', () => {
  const policy = defaultPolicyConfig();
  assert.equal(policy.version, 1);
  assert.equal(policy.approvalMode, 'risk-tiered');
  assert.equal(policy.approvalTimeoutMs, DEFAULT_APPROVAL_TIMEOUT_MS);
  assert.equal(policy.defaultPackLeaseMs, DEFAULT_PACK_LEASE_MS);
  assert.deepEqual(policy.privateApps, [...DEFAULT_PRIVATE_APPS]);
  assert.deepEqual(policy.disabledPacks, []);
  assert.deepEqual(policy.disabledTools, []);
  assert.deepEqual(policy.rules, []);
  assert.deepEqual(policy.riskPrompts, {
    'read-only': 'allow',
    'screen-read': 'allow',
    write: 'ask',
    'screen-record': 'ask',
    'input-control': 'ask',
    destructive: 'ask',
  });
  assert.equal(policy.corrupt, undefined);
});

test('parsePolicyConfig(null) yields the defaults, not a corrupt policy', () => {
  assert.deepEqual(parsePolicyConfig(null), defaultPolicyConfig());
});

test('parsePolicyConfig fills missing fields with defaults and keeps valid ones', () => {
  assert.deepEqual(parsePolicyConfig('{"version":1}'), defaultPolicyConfig());
  const parsed = parsePolicyConfig(
    JSON.stringify({
      version: 1,
      approvalMode: 'auto-allow-guarded',
      privateApps: ['  MyVault  ', ''],
      disabledPacks: ['media'],
      riskPrompts: { write: 'deny' },
      rules: [{ id: 'r1', effect: 'deny', scope: 'project', projectPath: 'C:/work/app', toolId: 'screen.record_start' }],
    }),
  );
  assert.equal(parsed.corrupt, undefined);
  assert.equal(parsed.approvalMode, 'auto-allow-guarded');
  assert.deepEqual(parsed.privateApps, ['MyVault']);
  assert.deepEqual(parsed.disabledPacks, ['media']);
  assert.equal(parsed.riskPrompts.write, 'deny');
  assert.equal(parsed.riskPrompts.destructive, 'ask');
  assert.equal(parsed.rules.length, 1);
  assert.equal(parsed.rules[0]?.toolId, 'screen.record_start');
});

test('parsePolicyConfig clamps timeouts and lease durations into their limits', () => {
  const parsed = parsePolicyConfig('{"version":1,"approvalTimeoutMs":1,"defaultPackLeaseMs":999999999999}');
  assert.equal(parsed.corrupt, undefined);
  assert.equal(parsed.approvalTimeoutMs, MIN_APPROVAL_TIMEOUT_MS);
  assert.equal(parsed.defaultPackLeaseMs, MAX_PACK_LEASE_MS);
});

const CORRUPT_POLICIES: ReadonlyArray<readonly [string, string]> = [
  ['not JSON', '{version: 1'],
  ['empty text', ''],
  ['JSON null', 'null'],
  ['an array', '[]'],
  ['a string', '"risk-tiered"'],
  ['missing version', '{}'],
  ['unknown version', '{"version":2}'],
  ['version as string', '{"version":"1"}'],
  ['invalid approvalMode', '{"version":1,"approvalMode":"allow-all"}'],
  ['approvalMode of wrong type', '{"version":1,"approvalMode":true}'],
  ['unknown top-level field', '{"version":1,"disabledPack":["screen"]}'],
  ['corrupt flag in the file', '{"version":1,"corrupt":false}'],
  ['disabledPacks not a list', '{"version":1,"disabledPacks":"screen"}'],
  ['disabledTools with a non-string', '{"version":1,"disabledTools":[1]}'],
  ['privateApps not a list', '{"version":1,"privateApps":{}}'],
  ['riskPrompts not an object', '{"version":1,"riskPrompts":[]}'],
  ['riskPrompts with a bad value', '{"version":1,"riskPrompts":{"write":"maybe"}}'],
  ['riskPrompts with an unknown tier', '{"version":1,"riskPrompts":{"nuclear":"allow"}}'],
  ['approvalTimeoutMs not a number', '{"version":1,"approvalTimeoutMs":"soon"}'],
  ['rules not a list', '{"version":1,"rules":{}}'],
  ['rule not an object', '{"version":1,"rules":["allow"]}'],
  ['rule without id', '{"version":1,"rules":[{"effect":"allow","scope":"global"}]}'],
  ['rule with bad effect', '{"version":1,"rules":[{"id":"a","effect":"permit","scope":"global"}]}'],
  ['rule with bad scope', '{"version":1,"rules":[{"id":"a","effect":"allow","scope":"everywhere"}]}'],
  ['project rule without projectPath', '{"version":1,"rules":[{"id":"a","effect":"allow","scope":"project"}]}'],
  ['rule with bad riskAtLeast', '{"version":1,"rules":[{"id":"a","effect":"deny","scope":"global","riskAtLeast":"high"}]}'],
  ['rule with mistyped field', '{"version":1,"rules":[{"id":"a","effect":"allow","scope":"global","tooId":"screen.displays"}]}'],
  ['one bad rule among good ones', '{"version":1,"rules":[{"id":"a","effect":"deny","scope":"global"},{"id":"b"}]}'],
];

test('a broken policy file is marked corrupt and denies every call (POLICY_CORRUPT)', async (t) => {
  for (const [label, raw] of CORRUPT_POLICIES) {
    await t.test(label, () => {
      const policy = parsePolicyConfig(raw);
      assert.equal(policy.corrupt, true, `${label} must be corrupt`);
      // Apart from the flag it is the defaults: nothing from the broken file is kept.
      const { corrupt: _corrupt, ...rest } = policy;
      assert.deepEqual(rest, defaultPolicyConfig());
      for (const risk of RISK_ORDER) {
        assertDeny(call(policy, 'screen.displays', risk, {}, EVERY_BYPASS), 'POLICY_CORRUPT');
      }
    });
  }
});

test('a corrupt policy denies in every approval mode, even with allow rules and leases', () => {
  for (const mode of ['risk-tiered', 'auto-allow-guarded', 'strict-prompt'] as const) {
    const policy: PolicyConfig = { ...withMode(mode, { rules: [ALLOW_EVERYTHING] }), corrupt: true };
    assertDeny(call(policy, 'screen.displays', 'read-only', {}, EVERY_BYPASS), 'POLICY_CORRUPT');
  }
});

test('serializePolicyConfig strips the corrupt flag and round-trips through the parser', () => {
  const policy: PolicyConfig = {
    ...defaultPolicyConfig(),
    approvalMode: 'strict-prompt',
    disabledTools: ['clipboard.read'],
    rules: [
      rule({ id: 'g1', effect: 'ask', packId: 'media', riskAtLeast: 'write', reason: 'check media writes' }),
      { id: 'p1', effect: 'allow', scope: 'project', projectPath: '/home/u/proj', toolId: 'screen.screenshot' },
    ],
  };
  const text = serializePolicyConfig({ ...policy, corrupt: true });
  assert.equal(text.includes('corrupt'), false);
  assert.deepEqual(parsePolicyConfig(text), policy);
});

// ---------------------------------------------------------------------------
// Hard guards
// ---------------------------------------------------------------------------

test('isPrivateAppMatch is a case-insensitive substring match that ignores blank entries', () => {
  const apps = ['1password', '  Bitwarden ', '', '   ', 'keychain access', 'proton pass'];
  assert.equal(isPrivateAppMatch('1Password 8 - Personal Vault', apps), true);
  assert.equal(isPrivateAppMatch('BITWARDEN', apps), true);
  assert.equal(isPrivateAppMatch('Keychain Access', apps), true);
  assert.equal(isPrivateAppMatch('Keychain   Access', apps), true, 'extra spacing');
  assert.equal(isPrivateAppMatch('KeychainAccess.app', apps), true, 'no separator');
  assert.equal(isPrivateAppMatch('proton-pass', apps), true, 'other separator');
  assert.equal(isPrivateAppMatch('1Pass\u200bword', apps), true, 'zero-width character');
  assert.equal(isPrivateAppMatch('\uff11Password', apps), true, 'full-width digit');
  assert.equal(isPrivateAppMatch('Notepad', apps), false);
  assert.equal(isPrivateAppMatch('', apps), false);
  assert.equal(isPrivateAppMatch('anything', ['', '  ']), false, 'blank entries never match');
  assert.equal(isPrivateAppMatch('anything', []), false);
});

test('containsHardGuardPath finds protected paths in any string, at any depth', () => {
  const hits: ReadonlyArray<Record<string, unknown>> = [
    { path: '.env' },
    { path: '/srv/app/.env.production' },
    { path: 'C:\\proj\\.ENV' },
    { path: 'C:\\Users\\me\\.ssh\\id_ed25519' },
    { path: '~/.ssh/id_ed25519' },
    { path: '~/.ssh' },
    { path: '.ssh/config' },
    { text: 'cat ~/.aws/credentials' },
    { path: '/home/me/.gnupg/secring.gpg' },
    { path: 'server.pem' },
    { path: 'tls/private.key' },
    { path: 'backup/id_rsa.bak' },
    { path: 'auth.token' },
    { path: '/home/me/.t3-tool-gateway/auth.token' },
    { path: 'C:\\Users\\me\\.t3-tool-gateway\\policy.json' },
    { path: '/home/me/.t3-agent-hub/owner.token' },
    { path: '/home/me/.duohelm/state.db' },
    { path: 'file:///home/me/%2Eenv' },
    { path: '/home/me/.t3-tool-gateway//./auth.token' },
    { nested: { list: [1, 'ok', { deep: ['x', '/work/.env'] }] } },
    { '/home/me/.ssh/id_rsa': true },
    { path: 'C:\\proj\\.e\u200bnv' },
  ];
  for (const args of hits) {
    assert.notEqual(containsHardGuardPath(args), null, `expected a hit for ${JSON.stringify(args)}`);
  }
  const clean: ReadonlyArray<Record<string, unknown>> = [
    {},
    { imagePath: 'C:/path/to/screenshot.png' },
    { app: 'notepad.exe' },
    { text: 'npm test', windowTitle: 'Terminal' },
    { keys: ['Control', 's'] },
    { x: 1, y: 2, flag: true, nothing: null },
  ];
  for (const args of clean) {
    assert.equal(containsHardGuardPath(args), null, `expected no hit for ${JSON.stringify(args)}`);
  }
});

test('containsHardGuardPath fails closed on arguments it cannot scan', () => {
  const cyclic: Record<string, unknown> = { a: 1 };
  cyclic['self'] = cyclic;
  assert.notEqual(containsHardGuardPath(cyclic), null);

  let deep: unknown = 'leaf';
  for (let i = 0; i < 200; i += 1) deep = [deep];
  assert.notEqual(containsHardGuardPath({ deep }), null);

  assert.notEqual(containsHardGuardPath({ when: new Date() }), null);
  assert.notEqual(containsHardGuardPath({ fn: () => 'x' }), null);

  const throwing: Record<string, unknown> = {};
  Object.defineProperty(throwing, 'bad', { enumerable: true, get: () => { throw new Error('boom'); } });
  assert.notEqual(containsHardGuardPath(throwing), null);
});

// ---------------------------------------------------------------------------
// Approval switch OFF (auto-allow-guarded)
// ---------------------------------------------------------------------------

test('auto-allow-guarded allows screen-record and input-control calls without asking', () => {
  const policy = withMode('auto-allow-guarded');
  const cases: ReadonlyArray<readonly [string, RiskTier, Record<string, unknown>]> = [
    ['screen.record_start', 'screen-record', { displayIndex: 0 }],
    ['desktop.click', 'input-control', { x: 10, y: 20, windowTitle: 'Notepad' }],
    ['desktop.type', 'input-control', { text: 'npm test' }],
    ['window.launch_app', 'input-control', { app: 'notepad.exe' }],
    ['clipboard.write', 'write', { text: 'hello' }],
    ['screen.displays', 'read-only', {}],
    ['media.clip', 'destructive', { videoPath: 'C:/clips/a.mp4' }],
  ];
  for (const [toolId, risk, args] of cases) {
    const verdict = call(policy, toolId, risk, args);
    assert.equal(verdict.kind, 'allow', `${toolId}: ${JSON.stringify(verdict)}`);
    assert.match(verdict.reason, /auto-allow-guarded; hard guards passed/);
  }
});

test('auto-allow-guarded still denies private apps, with leases and allow rules in place', () => {
  const policy = withMode('auto-allow-guarded', { rules: [ALLOW_EVERYTHING] });
  const cases: ReadonlyArray<readonly [string, RiskTier, Record<string, unknown>]> = [
    ['window.launch_app', 'input-control', { app: '1Password' }],
    ['window.focus', 'input-control', { titleContains: 'Bitwarden - Vault' }],
    ['desktop.click', 'input-control', { x: 1, y: 2, windowTitle: 'Keychain Access' }],
    ['window.list', 'read-only', { filter: 'KeePassXC' }],
    ['ocr.capture_and_read', 'screen-read', { windowTitle: 'Credential Manager' }],
    ['screen.screenshot', 'screen-read', { windowTitle: 'LastPass' }],
    ['desktop.type', 'input-control', { text: 'open 1password' }],
    ['desktop.hotkey', 'input-control', { keys: ['Enter'], windowTitle: 'Passwords' }],
    ['custom.run', 'write', { targetApp: 'Dashlane' }],
    ['custom.run', 'write', { options: { app: ['Enpass'] } }],
  ];
  for (const [toolId, risk, args] of cases) {
    assertDeny(call(policy, toolId, risk, args, EVERY_BYPASS), 'HARD_GUARD', `${toolId} ${JSON.stringify(args)}`);
  }
});

test('a private-app name in a non-target argument of a non-screen pack is not a hard-guard hit', () => {
  const verdict = call(withMode('auto-allow-guarded'), 'notify.send', 'write', { title: 'Sync', message: 'Bitwarden finished' });
  assert.equal(verdict.kind, 'allow');
});

test('auto-allow-guarded still denies hard-guard paths, with leases and allow rules in place', () => {
  const policy = withMode('auto-allow-guarded', { rules: [ALLOW_EVERYTHING] });
  const paths = ['.env', 'C:\\proj\\.env.local', '~/.ssh/id_ed25519', 'auth.token', '/home/u/.aws/credentials', 'cert.pem'];
  for (const target of paths) {
    assertDeny(call(policy, 'ocr.extract', 'read-only', { imagePath: target }, EVERY_BYPASS), 'HARD_GUARD', target);
    assertDeny(call(policy, 'desktop.type', 'input-control', { text: `type ${target}` }, EVERY_BYPASS), 'HARD_GUARD', target);
  }
});

test('auto-allow-guarded still denies explicit deny rules, with a lease in place', () => {
  const policy = withMode('auto-allow-guarded', {
    rules: [
      ALLOW_EVERYTHING,
      rule({ id: 'no-recording', effect: 'deny', toolId: 'screen.record_start', reason: 'No recording here' }),
      { id: 'no-typing-in-proj', effect: 'deny', scope: 'project', projectPath: 'C:/work/secret-proj', packId: 'desktop' },
    ],
  });
  const global = call(policy, 'screen.record_start', 'screen-record', {}, EVERY_BYPASS);
  assertDeny(global, 'EXPLICIT_DENY');
  if (global.kind === 'deny') {
    assert.equal(global.matchedRuleId, 'no-recording');
    assert.equal(global.reason, 'No recording here');
  }
  const project = call(policy, 'desktop.type', 'input-control', { text: 'hi' }, { ...EVERY_BYPASS, projectPath: 'C:\\work\\secret-proj\\src' });
  assertDeny(project, 'EXPLICIT_DENY');
  // The project deny rule does not reach other projects.
  assert.equal(call(policy, 'desktop.type', 'input-control', { text: 'hi' }, { projectPath: 'C:/work/other' }).kind, 'allow');
});

test('auto-allow-guarded still denies disabled packs and disabled tools, with a lease in place', () => {
  const policy = withMode('auto-allow-guarded', {
    disabledPacks: ['screen'],
    disabledTools: ['clipboard.read'],
    rules: [ALLOW_EVERYTHING],
  });
  assertDeny(call(policy, 'screen.displays', 'read-only', {}, EVERY_BYPASS), 'PACK_DISABLED');
  assertDeny(call(policy, 'screen.record_start', 'screen-record', {}, EVERY_BYPASS), 'PACK_DISABLED');
  assertDeny(call(policy, 'clipboard.read', 'screen-read', {}, EVERY_BYPASS), 'PACK_DISABLED');
  assert.equal(call(policy, 'clipboard.write', 'write', { text: 'x' }).kind, 'allow');
});

// ---------------------------------------------------------------------------
// risk-tiered and strict-prompt
// ---------------------------------------------------------------------------

test('risk-tiered auto-allows read-only and screen-read and asks for the rest', () => {
  const policy = withMode('risk-tiered');
  assert.equal(call(policy, 'screen.displays', 'read-only').kind, 'allow');
  assert.equal(call(policy, 'screen.screenshot', 'screen-read').kind, 'allow');
  for (const risk of ['write', 'screen-record', 'input-control', 'destructive'] as const) {
    const verdict = call(policy, 'custom.tool', risk);
    assert.equal(verdict.kind, 'ask', risk);
    if (verdict.kind === 'ask') {
      assert.equal(verdict.risk, risk);
      assert.equal(verdict.suggestedScope, risk === 'destructive' ? 'once' : 'pack-lease');
    }
  }
});

test('risk-tiered denies a tier set to deny (CRITICAL_DENY)', () => {
  const policy = withMode('risk-tiered', {
    riskPrompts: { ...defaultPolicyConfig().riskPrompts, 'input-control': 'deny' },
  });
  assertDeny(call(policy, 'desktop.click', 'input-control', { x: 1, y: 1 }), 'CRITICAL_DENY');
});

test('strict-prompt allows only read-only and asks for screen-read and above', () => {
  const policy = withMode('strict-prompt');
  assert.equal(call(policy, 'screen.displays', 'read-only').kind, 'allow');
  for (const risk of ['screen-read', 'write', 'screen-record', 'input-control', 'destructive'] as const) {
    assert.equal(call(policy, 'custom.tool', risk).kind, 'ask', risk);
  }
});

// ---------------------------------------------------------------------------
// Pack leases
// ---------------------------------------------------------------------------

test('an active pack lease allows its pack up to maxRisk and nothing else', () => {
  const policy = withMode('risk-tiered');
  const leases = [lease('desktop', 'input-control')];
  const allowed = call(policy, 'desktop.click', 'input-control', { x: 1, y: 1 }, { activeLeases: leases });
  assert.equal(allowed.kind, 'allow');
  if (allowed.kind === 'allow') assert.equal(allowed.viaLeaseId, 'lease_desktop_input-control');
  assert.equal(call(policy, 'desktop.note', 'write', {}, { activeLeases: leases }).kind, 'allow', 'lower risk, same pack');

  assert.equal(call(policy, 'window.focus', 'input-control', { titleContains: 'Notepad' }, { activeLeases: leases }).kind, 'ask', 'other pack');
  const lower = [lease('desktop', 'write')];
  assert.equal(call(policy, 'desktop.click', 'input-control', { x: 1, y: 1 }, { activeLeases: lower }).kind, 'ask', 'above maxRisk');
});

test('a lease stops working the moment it expires', () => {
  const policy = withMode('risk-tiered');
  const leases = [lease('desktop', 'input-control', 60_000)];
  const args = { x: 1, y: 1 };
  assert.equal(call(policy, 'desktop.click', 'input-control', args, { activeLeases: leases, nowMs: NOW + 59_999 }).kind, 'allow');
  assert.equal(call(policy, 'desktop.click', 'input-control', args, { activeLeases: leases, nowMs: NOW + 60_000 }).kind, 'ask');
  assert.equal(call(policy, 'desktop.click', 'input-control', args, { activeLeases: leases, nowMs: NOW + 600_000 }).kind, 'ask');
});

test('a lease covers destructive calls only when it was granted for destructive', () => {
  const policy = withMode('risk-tiered');
  const args = { videoPath: 'C:/clips/a.mp4' };
  assert.equal(call(policy, 'media.wipe', 'destructive', args, { activeLeases: [lease('media', 'input-control')] }).kind, 'ask');
  const explicit = call(policy, 'media.wipe', 'destructive', args, { activeLeases: [lease('media', 'destructive')] });
  assert.equal(explicit.kind, 'allow');
});

test('malformed leases are ignored, never honoured', () => {
  const policy = withMode('risk-tiered');
  const good = lease('desktop', 'input-control');
  const broken = [
    { ...good, expiresAt: 'not a date' },
    { ...good, maxRisk: 'everything' },
    { ...good, id: '' },
    { ...good, packId: 'DESKTOP' },
    null,
    'lease',
  ] as unknown as PackLease[];
  assert.equal(call(policy, 'desktop.click', 'input-control', { x: 1, y: 1 }, { activeLeases: broken }).kind, 'ask');
});

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

test('allow and ask rules apply project-first, strictest-first', () => {
  const projectAllow: PolicyRule = { id: 'p-allow', effect: 'allow', scope: 'project', projectPath: '/home/u/proj', packId: 'desktop' };
  const globalAsk = rule({ id: 'g-ask', effect: 'ask', packId: 'desktop' });
  const policy = withMode('risk-tiered', { rules: [globalAsk, projectAllow] });
  const args = { x: 1, y: 1 };

  const inProject = call(policy, 'desktop.click', 'input-control', args, { projectPath: '/home/u/proj/sub' });
  assert.equal(inProject.kind, 'allow');
  if (inProject.kind === 'allow') assert.equal(inProject.matchedRuleId, 'p-allow');

  const elsewhere = call(policy, 'desktop.click', 'input-control', args, { projectPath: '/home/u/project-two' });
  assert.equal(elsewhere.kind, 'ask', 'a sibling folder with the same prefix is not the project');
  if (elsewhere.kind === 'ask') assert.equal(elsewhere.matchedRuleId, 'g-ask');

  const both = withMode('risk-tiered', {
    rules: [rule({ id: 'g-allow', effect: 'allow', packId: 'desktop' }), rule({ id: 'g-ask', effect: 'ask', toolId: 'desktop.click' })],
  });
  assert.equal(call(both, 'desktop.click', 'input-control', args).kind, 'ask', 'ask beats allow in the same scope');
});

test('an allow rule lets a read-only global ask be skipped only where it matches exactly', () => {
  const policy = withMode('strict-prompt', {
    rules: [{ id: 'p-allow', effect: 'allow', scope: 'project', projectPath: '/home/u/proj', toolId: 'screen.screenshot' }],
  });
  assert.equal(call(policy, 'screen.screenshot', 'screen-read', {}, { projectPath: '/home/u/proj' }).kind, 'allow');
  // A path that climbs out with ".." never matches an allow rule.
  assert.equal(call(policy, 'screen.screenshot', 'screen-read', {}, { projectPath: '/home/u/proj/../evil' }).kind, 'ask');
  assert.equal(call(policy, 'screen.screenshot', 'screen-read', {}, { projectPath: '/home/u/proj/../proj' }).kind, 'ask');
  assert.equal(call(policy, 'screen.screenshot', 'screen-read', {}, { projectPath: '/HOME/U/PROJ' }).kind, 'ask');
  assert.equal(call(policy, 'screen.screenshot', 'screen-read', {}).kind, 'ask', 'no project path given');
});

test('a deny rule matches loosely: case and ".." do not escape it', () => {
  const policy = withMode('auto-allow-guarded', {
    rules: [{ id: 'p-deny', effect: 'deny', scope: 'project', projectPath: 'C:\\Work\\Proj', toolId: 'screen.record_start' }],
  });
  for (const projectPath of ['c:/work/proj', 'C:/WORK/PROJ/src', 'C:/work/other/../proj', 'C:\\Work\\Proj\\']) {
    assertDeny(call(policy, 'screen.record_start', 'screen-record', {}, { projectPath }), 'EXPLICIT_DENY', projectPath);
  }
  assert.equal(call(policy, 'screen.record_start', 'screen-record', {}, { projectPath: 'C:/work/proj2' }).kind, 'allow');
});

test('an allow rule on a destructive tool degrades to ask outside auto-allow-guarded', () => {
  const rules = [rule({ id: 'allow-wipe', effect: 'allow', toolId: 'media.wipe' })];
  for (const mode of ['risk-tiered', 'strict-prompt'] as const) {
    const verdict = call(withMode(mode, { rules }), 'media.wipe', 'destructive');
    assert.equal(verdict.kind, 'ask', mode);
    if (verdict.kind === 'ask') assert.equal(verdict.matchedRuleId, 'allow-wipe');
  }
  assert.equal(call(withMode('auto-allow-guarded', { rules }), 'media.wipe', 'destructive').kind, 'allow');
  // The same rule on a lower tier allows.
  const write = [rule({ id: 'allow-clip', effect: 'allow', toolId: 'media.clip' })];
  assert.equal(call(withMode('strict-prompt', { rules: write }), 'media.clip', 'write').kind, 'allow');
});

test('riskAtLeast limits a rule to its tier and above', () => {
  const policy = withMode('auto-allow-guarded', {
    rules: [rule({ id: 'deny-high', effect: 'deny', packId: 'desktop', riskAtLeast: 'input-control' })],
  });
  assert.equal(call(policy, 'desktop.capabilities', 'read-only').kind, 'allow');
  assertDeny(call(policy, 'desktop.click', 'input-control', { x: 1, y: 1 }), 'EXPLICIT_DENY');
});

// ---------------------------------------------------------------------------
// Hardening: the gateway's own dashboard, tier denies, ask rules and leases
// ---------------------------------------------------------------------------

const DASHBOARD = `127.0.0.1:${DEFAULT_DAEMON_PORT}`;

test('the gateway dashboard on loopback is a hard guard in every mode, whatever the lease or rule', () => {
  const targets = [
    `http://${DASHBOARD}`,
    `https://${DASHBOARD}/api/v1/approvals`,
    `http://localhost:${DEFAULT_DAEMON_PORT}/`,
    `http://[::1]:${DEFAULT_DAEMON_PORT}`,
    DASHBOARD,
    `localhost:${DEFAULT_DAEMON_PORT}`,
    `HTTP://LOCALHOST:${DEFAULT_DAEMON_PORT}/#approvals`,
    `curl -X POST http://${DASHBOARD}/api/v1/policy/approval-mode`,
    `http%3A%2F%2F127.0.0.1%3A${DEFAULT_DAEMON_PORT}%2F`,
    `ws://user@${DASHBOARD}/events`,
    `http://127.0.0.1\u200b:${DEFAULT_DAEMON_PORT}`,
  ];
  for (const mode of ['auto-allow-guarded', 'risk-tiered', 'strict-prompt'] as const) {
    const policy = withMode(mode, { rules: [ALLOW_EVERYTHING] });
    const extras = { ...EVERY_BYPASS, activeLeases: [...(EVERY_BYPASS.activeLeases ?? []), lease('custom', 'destructive')] };
    for (const target of targets) {
      const label = `${mode} ${target}`;
      assertDeny(call(policy, 'custom.fetch', 'read-only', { url: target }, extras), 'HARD_GUARD', label);
      assertDeny(call(policy, 'desktop.type', 'input-control', { text: `open ${target} now` }, extras), 'HARD_GUARD', label);
      assertDeny(call(policy, 'custom.fetch', 'read-only', { options: { targets: ['https://example.com', target] } }, extras), 'HARD_GUARD', label);
      assertDeny(call(policy, 'custom.fetch', 'read-only', { [target]: true }, extras), 'HARD_GUARD', label);
    }
  }
});

test('the dashboard guard follows gatewayPort and always keeps the default port', () => {
  const policy = withMode('auto-allow-guarded');
  const other = 51234;
  const fetchUrl = (url: string, gatewayPort?: number): PolicyVerdict =>
    call(policy, 'custom.fetch', 'read-only', { url }, gatewayPort !== undefined ? { gatewayPort } : {});

  assertDeny(fetchUrl(`http://127.0.0.1:${other}/`, other), 'HARD_GUARD');
  assertDeny(fetchUrl(`localhost:${other}`, other), 'HARD_GUARD');
  assertDeny(fetchUrl(`http://[::1]:${other}`, other), 'HARD_GUARD');
  assertDeny(fetchUrl(`http://${DASHBOARD}/`, other), 'HARD_GUARD', 'the default port stays guarded');
  assert.equal(fetchUrl(`http://127.0.0.1:${other}/`).kind, 'allow', 'another port is not guarded until it is the gateway port');

  // Other loopback ports, other hosts and longer port numbers are not the dashboard.
  const harmless = [
    'http://127.0.0.1:3000/',
    'http://localhost:8080',
    `http://127.0.0.1:${DEFAULT_DAEMON_PORT}1/`,
    `http://127.0.0.1:${String(DEFAULT_DAEMON_PORT).slice(0, 4)}`,
    `https://example.com:${DEFAULT_DAEMON_PORT}/`,
    `listening on port ${DEFAULT_DAEMON_PORT}`,
    'http://127.0.0.1/',
  ];
  for (const url of harmless) assert.equal(fetchUrl(url, other).kind, 'allow', url);

  for (const bad of [0, -1, 65536, 47920.5, Number.NaN, Number.POSITIVE_INFINITY, '47920', null]) {
    assertDeny(fetchUrl('https://example.com', bad as unknown as number), 'GUARD_ERROR', `gatewayPort ${String(bad)}`);
  }
});

test('containsGatewayDashboardUrl reports the matched address and fails closed', () => {
  assert.equal(containsGatewayDashboardUrl({ url: `http://${DASHBOARD}/` }), DASHBOARD);
  assert.equal(containsGatewayDashboardUrl({ a: { b: [`see localhost:${DEFAULT_DAEMON_PORT}`] } }), `localhost:${DEFAULT_DAEMON_PORT}`);
  assert.equal(containsGatewayDashboardUrl({ url: 'http://[::1]:5000/' }, 5000), '[::1]:5000');
  assert.equal(containsGatewayDashboardUrl({ url: 'http://127.0.0.1:5000/' }), null);
  assert.equal(containsGatewayDashboardUrl({ url: 'https://example.com' }, 5000), null);
  assert.equal(containsGatewayDashboardUrl({}), null);

  const cyclic: Record<string, unknown> = {};
  cyclic['self'] = cyclic;
  assert.notEqual(containsGatewayDashboardUrl(cyclic), null, 'unscannable arguments count as a hit');
  assert.notEqual(containsGatewayDashboardUrl({ url: 'https://example.com' }, 0), null, 'an invalid port counts as a hit');
});

test('a risk tier set to deny is denied in every approval mode (CRITICAL_DENY)', () => {
  const riskPrompts = { ...defaultPolicyConfig().riskPrompts, 'input-control': 'deny' as const };
  const leases = [lease('desktop', 'destructive')];
  for (const mode of ['auto-allow-guarded', 'risk-tiered', 'strict-prompt'] as const) {
    const plain = withMode(mode, { riskPrompts });
    assertDeny(call(plain, 'desktop.click', 'input-control', { x: 1, y: 1 }), 'CRITICAL_DENY', mode);
    assertDeny(call(plain, 'desktop.click', 'input-control', { x: 1, y: 1 }, { activeLeases: leases }), 'CRITICAL_DENY', `${mode} with a lease`);

    // An allow rule does not reopen a denied tier.
    const allowed = withMode(mode, { riskPrompts, rules: [ALLOW_EVERYTHING, rule({ id: 'allow-click', effect: 'allow', toolId: 'desktop.click' })] });
    assertDeny(call(allowed, 'desktop.click', 'input-control', { x: 1, y: 1 }, { activeLeases: leases }), 'CRITICAL_DENY', `${mode} with an allow rule`);

    // An explicit deny rule keeps its own code and rule id.
    const denied = withMode(mode, { riskPrompts, rules: [rule({ id: 'no-click', effect: 'deny', toolId: 'desktop.click' })] });
    const explicit = call(denied, 'desktop.click', 'input-control', { x: 1, y: 1 });
    assertDeny(explicit, 'EXPLICIT_DENY', mode);
    if (explicit.kind === 'deny') assert.equal(explicit.matchedRuleId, 'no-click');
  }

  // Other tiers are untouched.
  assert.equal(call(withMode('auto-allow-guarded', { riskPrompts }), 'desktop.note', 'write').kind, 'allow');
  assert.equal(call(withMode('risk-tiered', { riskPrompts }), 'desktop.note', 'write', {}, { activeLeases: leases }).kind, 'allow');

  const noReads = { ...defaultPolicyConfig().riskPrompts, 'read-only': 'deny' as const };
  assertDeny(call(withMode('strict-prompt', { riskPrompts: noReads }), 'screen.displays', 'read-only'), 'CRITICAL_DENY');
  assertDeny(call(withMode('auto-allow-guarded', { riskPrompts: noReads }), 'screen.displays', 'read-only'), 'CRITICAL_DENY');

  const noDestructive = { ...defaultPolicyConfig().riskPrompts, destructive: 'deny' as const };
  for (const mode of ['auto-allow-guarded', 'risk-tiered', 'strict-prompt'] as const) {
    const verdict = call(withMode(mode, { riskPrompts: noDestructive }), 'media.wipe', 'destructive', {}, { activeLeases: [lease('media', 'destructive')] });
    assertDeny(verdict, 'CRITICAL_DENY', mode);
  }
});

test('an explicit ask rule is never skipped by a pack lease', () => {
  const leases = [lease('desktop', 'input-control')];
  const args = { x: 1, y: 1 };
  const assertAsk = (verdict: PolicyVerdict, ruleId: string, label: string): void => {
    assert.equal(verdict.kind, 'ask', `${label}: ${JSON.stringify(verdict)}`);
    if (verdict.kind !== 'ask') return;
    assert.equal(verdict.matchedRuleId, ruleId, label);
    assert.equal(verdict.suggestedScope, 'once', `${label}: a lease would not cover the next call`);
  };

  for (const mode of ['auto-allow-guarded', 'risk-tiered', 'strict-prompt'] as const) {
    const byTool = withMode(mode, { rules: [rule({ id: 'ask-click', effect: 'ask', toolId: 'desktop.click' })] });
    assertAsk(call(byTool, 'desktop.click', 'input-control', args, { activeLeases: leases }), 'ask-click', `${mode} toolId`);
    assertAsk(call(byTool, 'desktop.click', 'input-control', args), 'ask-click', `${mode} toolId, no lease`);
    // The lease still covers the rest of the pack.
    const sibling = call(byTool, 'desktop.type', 'input-control', { text: 'hi' }, { activeLeases: leases });
    assert.equal(sibling.kind, 'allow', mode);
    if (sibling.kind === 'allow' && mode !== 'auto-allow-guarded') assert.equal(sibling.viaLeaseId, 'lease_desktop_input-control');

    const byPack = withMode(mode, { rules: [rule({ id: 'ask-desktop', effect: 'ask', packId: 'desktop' })] });
    assertAsk(call(byPack, 'desktop.type', 'input-control', { text: 'hi' }, { activeLeases: leases }), 'ask-desktop', `${mode} packId`);

    const byTier = withMode(mode, { rules: [rule({ id: 'ask-input', effect: 'ask', riskAtLeast: 'input-control' })] });
    assertAsk(call(byTier, 'desktop.click', 'input-control', args, { activeLeases: leases }), 'ask-input', `${mode} riskAtLeast`);
    assert.equal(call(byTier, 'desktop.note', 'write', {}, { activeLeases: leases }).kind, 'allow', `${mode} below the rule's tier`);

    const byProject = withMode(mode, {
      rules: [{ id: 'ask-in-proj', effect: 'ask', scope: 'project', projectPath: 'C:/work/careful', packId: 'desktop' }],
    });
    const inside = call(byProject, 'desktop.click', 'input-control', args, { activeLeases: leases, projectPath: 'C:\\Work\\Careful\\src' });
    assertAsk(inside, 'ask-in-proj', `${mode} projectPath`);
    assert.equal(call(byProject, 'desktop.click', 'input-control', args, { activeLeases: leases, projectPath: 'C:/work/other' }).kind, 'allow', mode);
  }
});

test('a lease still works where no ask rule decides the call', () => {
  const args = { x: 1, y: 1 };
  const leases = [lease('desktop', 'input-control')];

  // A project allow rule outranks the global ask, so the ask no longer decides the call.
  const overridden = withMode('risk-tiered', {
    rules: [
      rule({ id: 'g-ask', effect: 'ask', packId: 'desktop' }),
      { id: 'p-allow', effect: 'allow', scope: 'project', projectPath: '/home/u/proj', packId: 'desktop' },
    ],
  });
  assert.equal(call(overridden, 'desktop.click', 'input-control', args, { activeLeases: leases, projectPath: '/home/u/proj' }).kind, 'allow');
  const outside = call(overridden, 'desktop.click', 'input-control', args, { activeLeases: leases, projectPath: '/home/u/elsewhere' });
  assert.equal(outside.kind, 'ask');
  if (outside.kind === 'ask') assert.equal(outside.matchedRuleId, 'g-ask');

  // An allow rule on a destructive tool still degrades to ask, and a destructive lease still covers it.
  const wipe = withMode('risk-tiered', { rules: [rule({ id: 'allow-wipe', effect: 'allow', toolId: 'media.wipe' })] });
  assert.equal(call(wipe, 'media.wipe', 'destructive').kind, 'ask');
  const viaLease = call(wipe, 'media.wipe', 'destructive', {}, { activeLeases: [lease('media', 'destructive')] });
  assert.equal(viaLease.kind, 'allow');
  if (viaLease.kind === 'allow') assert.equal(viaLease.viaLeaseId, 'lease_media_destructive');

  // Tier asks (no rule) keep suggesting a pack lease.
  const tierAsk = call(withMode('risk-tiered'), 'desktop.click', 'input-control', args);
  assert.equal(tierAsk.kind, 'ask');
  if (tierAsk.kind === 'ask') assert.equal(tierAsk.suggestedScope, 'pack-lease');
});

// ---------------------------------------------------------------------------
// Fail-closed evaluation
// ---------------------------------------------------------------------------

test('evaluateToolCall never fails open on unexpected input', () => {
  const policy = withMode('auto-allow-guarded');
  const tool = { id: unsafeToolId('screen.displays'), packId: unsafePackId('screen'), risk: 'read-only' as RiskTier };
  const evalRaw = (p: unknown, input: unknown): PolicyVerdict => evaluateToolCall(p as PolicyConfig, input as Parameters<typeof evaluateToolCall>[1]);

  assertDeny(evalRaw(policy, { tool: { ...tool, risk: 'harmless' }, args: {}, activeLeases: [lease('screen', 'destructive')] }), 'GUARD_ERROR');
  assertDeny(evalRaw(policy, { tool: { ...tool, id: '' }, args: {}, activeLeases: [] }), 'GUARD_ERROR');
  assertDeny(evalRaw(policy, { tool, args: null, activeLeases: [] }), 'GUARD_ERROR');
  assertDeny(evalRaw(policy, { tool, args: ['.env'], activeLeases: [] }), 'GUARD_ERROR');
  assertDeny(evalRaw(policy, { tool, args: {}, activeLeases: undefined }), 'GUARD_ERROR');
  assertDeny(evalRaw(policy, { tool, args: {}, activeLeases: [], nowMs: Number.NaN }), 'GUARD_ERROR');
  assertDeny(evalRaw(policy, { tool, args: {}, activeLeases: [], projectPath: 42 }), 'GUARD_ERROR');
  assertDeny(evalRaw(policy, null), 'GUARD_ERROR');
  assertDeny(evalRaw(policy, { args: {}, activeLeases: [] }), 'GUARD_ERROR');

  assertDeny(evalRaw(null, { tool, args: {}, activeLeases: [] }), 'POLICY_CORRUPT');
  assertDeny(evalRaw({ ...policy, approvalMode: 'yolo' }, { tool, args: {}, activeLeases: [] }), 'POLICY_CORRUPT');
  assertDeny(evalRaw({ ...policy, version: 2 }, { tool, args: {}, activeLeases: [] }), 'POLICY_CORRUPT');
  assertDeny(evalRaw({ ...policy, disabledPacks: 'none' }, { tool, args: {}, activeLeases: [] }), 'POLICY_CORRUPT');
  assertDeny(evalRaw({ ...policy, privateApps: [1] }, { tool, args: {}, activeLeases: [] }), 'POLICY_CORRUPT');
  assertDeny(evalRaw({ ...policy, corrupt: 'yes' }, { tool, args: {}, activeLeases: [] }), 'POLICY_CORRUPT');
  assertDeny(evalRaw({ ...policy, rules: [{ id: 'x', effect: 'permit', scope: 'global' }] }, { tool, args: {}, activeLeases: [] }), 'GUARD_ERROR');
  assertDeny(
    evalRaw({ ...withMode('risk-tiered'), riskPrompts: { 'read-only': 'sure' } }, { tool, args: {}, activeLeases: [] }),
    'GUARD_ERROR',
  );

  const cyclic: Record<string, unknown> = {};
  cyclic['self'] = cyclic;
  assertDeny(evalRaw(policy, { tool, args: cyclic, activeLeases: [] }), 'HARD_GUARD');

  const throwing: Record<string, unknown> = {};
  Object.defineProperty(throwing, 'bad', { enumerable: true, get: () => { throw new Error('boom'); } });
  assertDeny(evalRaw(policy, { tool, args: throwing, activeLeases: [] }), 'HARD_GUARD');

  const exploding = new Proxy(policy, { get: () => { throw new Error('boom'); } });
  assertDeny(evalRaw(exploding, { tool, args: {}, activeLeases: [] }), 'GUARD_ERROR');
});

// ---------------------------------------------------------------------------
// Approval gate
// ---------------------------------------------------------------------------

function requestParams(overrides: { risk?: RiskTier; toolId?: string; timeoutMs?: number } = {}) {
  const toolId = overrides.toolId ?? 'desktop.click';
  return {
    toolId: unsafeToolId(toolId),
    packId: unsafePackId(toolId.split('.')[0] ?? ''),
    risk: overrides.risk ?? ('input-control' as RiskTier),
    reason: 'Risk tier requires approval',
    summaryArgs: { keys: ['x', 'y'] },
    clientSessionId: 'session-1',
    ...(overrides.timeoutMs !== undefined ? { timeoutMs: overrides.timeoutMs } : {}),
  };
}

function newGate(t: { after: (fn: () => void) => void }, options: ConstructorParameters<typeof ApprovalGate>[0] = {}): ApprovalGate {
  const gate = new ApprovalGate(options);
  t.after(() => gate.dispose());
  return gate;
}

test('createRequest opens a pending request with a random id and a deadline', (t) => {
  let now = NOW;
  const gate = newGate(t, { now: () => now });
  const { record } = gate.createRequest(requestParams({ timeoutMs: 30_000 }));
  assert.equal(record.status, 'pending');
  assert.match(record.id, /^apr_[0-9a-f]{24}$/);
  assert.equal(record.createdAt, new Date(NOW).toISOString());
  assert.equal(record.expiresAt, new Date(NOW + 30_000).toISOString());
  assert.equal(gate.listPending().length, 1);
  assert.equal(Object.isFrozen(record), true);

  const second = gate.createRequest(requestParams());
  assert.notEqual(second.record.id, record.id);
  assert.equal(second.record.expiresAt, new Date(NOW + DEFAULT_APPROVAL_TIMEOUT_MS).toISOString());
  now += 1;
});

test('an approval resolves once: a replayed decision is rejected and changes nothing', async (t) => {
  const gate = newGate(t, { now: () => NOW });
  const { record, promise } = gate.createRequest(requestParams());

  const first = gate.decide(record.id, { action: 'approve-once' });
  assert.equal(first.ok, true);
  const resolved = await promise;
  assert.equal(resolved.status, 'approved');
  if (resolved.status === 'approved') assert.equal(resolved.scope, 'once');
  assert.equal(gate.listPending().length, 0);

  for (const replay of [{ action: 'approve-once' }, { action: 'approve-pack-lease' }, { action: 'deny' }] as const) {
    assert.deepEqual(gate.decide(record.id, replay), { ok: false, error: 'Approval already resolved or expired' });
  }
  assert.equal(gate.listActiveLeases().length, 0, 'a replayed lease approval grants nothing');
  assert.deepEqual(gate.listRecent(), [resolved]);

  // A denied request cannot be flipped to approved either.
  const other = gate.createRequest(requestParams());
  const denied = gate.decide(other.record.id, { action: 'deny', reason: 'Not now' });
  assert.equal(denied.ok, true);
  const deniedRecord = await other.promise;
  assert.equal(deniedRecord.status, 'denied');
  if (deniedRecord.status === 'denied') assert.equal(deniedRecord.denialReason, 'Not now');
  assert.equal(gate.decide(other.record.id, { action: 'approve-once' }).ok, false);
  assert.equal(gate.decide('apr_does_not_exist' as ApprovalRequestId, { action: 'approve-once' }).ok, false);
});

test('an unknown decision approves nothing and leaves the request pending', async (t) => {
  const gate = newGate(t, { now: () => NOW });
  const { record, promise } = gate.createRequest(requestParams());
  type Decision = Parameters<ApprovalGate['decide']>[1];
  for (const bad of [{ action: 'approve' }, { action: 'APPROVE-ONCE' }, {}, null, 'approve-once', { action: 'approve-pack-lease', maxRisk: 'all' }]) {
    const result = gate.decide(record.id, bad as unknown as Decision);
    assert.equal(result.ok, false, JSON.stringify(bad));
  }
  assert.equal(gate.listPending().length, 1);
  assert.equal(gate.listActiveLeases().length, 0);
  assert.equal(gate.decide(record.id, { action: 'deny' }).ok, true);
  assert.equal((await promise).status, 'denied');
});

test('a request that times out expires and can no longer be approved', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let now = NOW;
  const gate = newGate(t, { now: () => now });
  const { record, promise } = gate.createRequest(requestParams({ timeoutMs: MIN_APPROVAL_TIMEOUT_MS }));

  now += MIN_APPROVAL_TIMEOUT_MS - 1;
  t.mock.timers.tick(MIN_APPROVAL_TIMEOUT_MS - 1);
  assert.equal(gate.listPending().length, 1, 'still pending just before the deadline');

  now += 1;
  t.mock.timers.tick(1);
  const expired = await promise;
  assert.equal(expired.status, 'expired');
  assert.equal(gate.listPending().length, 0);
  assert.deepEqual(gate.decide(record.id, { action: 'approve-once' }), { ok: false, error: 'Approval already resolved or expired' });
  assert.deepEqual(gate.decide(record.id, { action: 'approve-pack-lease' }), { ok: false, error: 'Approval already resolved or expired' });
  assert.equal(gate.listActiveLeases().length, 0);
});

test('a decision that arrives after the deadline is refused even if the timer has not fired', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] }); // the timer never fires in this test
  let now = NOW;
  const gate = newGate(t, { now: () => now });
  const { record, promise } = gate.createRequest(requestParams({ timeoutMs: 10_000 }));
  now = NOW + 10_000;
  assert.deepEqual(gate.decide(record.id, { action: 'approve-once' }), { ok: false, error: 'Approval already resolved or expired' });
  assert.equal((await promise).status, 'expired');

  const late = gate.createRequest(requestParams({ timeoutMs: 10_000 }));
  now += 10_001;
  assert.equal(gate.listPending().length, 0, 'listing sweeps overdue requests');
  assert.equal((await late.promise).status, 'expired');
});

test('a timeout below the minimum or above the maximum is clamped, never unlimited', (t) => {
  const gate = newGate(t, { now: () => NOW });
  const short = gate.createRequest(requestParams({ timeoutMs: 1 }));
  assert.equal(short.record.expiresAt, new Date(NOW + MIN_APPROVAL_TIMEOUT_MS).toISOString());
  for (const huge of [Number.POSITIVE_INFINITY, Number.NaN, 1e15]) {
    const { record } = gate.createRequest(requestParams({ timeoutMs: huge }));
    const windowMs = Date.parse(record.expiresAt) - NOW;
    assert.ok(windowMs >= MIN_APPROVAL_TIMEOUT_MS && windowMs <= 300_000, `timeout ${huge} gave ${windowMs}`);
  }
});

test('a full pending queue denies new requests instead of throwing or allowing', async (t) => {
  const gate = newGate(t, { now: () => NOW });
  const pending = Array.from({ length: MAX_CONCURRENT_PENDING_APPROVALS }, () => gate.createRequest(requestParams()));
  assert.equal(gate.listPending().length, MAX_CONCURRENT_PENDING_APPROVALS);

  const overflow = gate.createRequest(requestParams());
  assert.equal(overflow.record.status, 'denied');
  if (overflow.record.status === 'denied') assert.equal(overflow.record.denialReason, 'Pending approval queue full');
  assert.equal((await overflow.promise).status, 'denied');
  assert.equal(gate.listPending().length, MAX_CONCURRENT_PENDING_APPROVALS);
  assert.equal(gate.decide(overflow.record.id, { action: 'approve-once' }).ok, false);

  // Resolving one frees one slot.
  const firstPending = pending[0];
  assert.ok(firstPending);
  assert.equal(gate.decide(firstPending.record.id, { action: 'deny' }).ok, true);
  assert.equal(gate.createRequest(requestParams()).record.status, 'pending');

  const small = newGate(t, { maxPending: 1, now: () => NOW });
  assert.equal(small.createRequest(requestParams()).record.status, 'pending');
  assert.equal(small.createRequest(requestParams()).record.status, 'denied');
  const raised = newGate(t, { maxPending: 10_000, now: () => NOW });
  for (let i = 0; i < MAX_CONCURRENT_PENDING_APPROVALS; i += 1) raised.createRequest(requestParams());
  assert.equal(raised.createRequest(requestParams()).record.status, 'denied', 'the cap cannot be raised above the limit');
});

test('approving with a pack lease creates a bounded lease that the policy then honours', async (t) => {
  const gate = newGate(t, { now: () => NOW });
  const { record, promise } = gate.createRequest(requestParams({ risk: 'input-control' }));
  const result = gate.decide(record.id, { action: 'approve-pack-lease', leaseDurationMs: 1 });
  assert.equal(result.ok, true);
  if (!result.ok) return;
  const granted = result.lease;
  assert.ok(granted);
  assert.match(granted.id, /^lease_[0-9a-f]{24}$/);
  assert.equal(granted.packId, 'desktop');
  assert.equal(granted.maxRisk, 'input-control', 'defaults to the request risk');
  assert.equal(Date.parse(granted.expiresAt) - NOW, 60_000, 'duration is clamped up to one minute');
  const approved = await promise;
  assert.equal(approved.status, 'approved');
  if (approved.status === 'approved') {
    assert.equal(approved.scope, 'pack-lease');
    assert.equal(approved.leaseId, granted.id);
    assert.equal(approved.leaseExpiresAt, granted.expiresAt);
  }
  assert.deepEqual(gate.listActiveLeases(), [granted]);

  const policy = withMode('risk-tiered');
  const viaLease = call(policy, 'desktop.type', 'input-control', { text: 'hi' }, { activeLeases: gate.listActiveLeases() });
  assert.equal(viaLease.kind, 'allow');
  if (viaLease.kind === 'allow') assert.equal(viaLease.viaLeaseId, granted.id);

  const long = gate.createRequest(requestParams());
  const longResult = gate.decide(long.record.id, { action: 'approve-pack-lease', leaseDurationMs: Number.POSITIVE_INFINITY });
  assert.equal(longResult.ok, true);
  if (longResult.ok && longResult.lease) {
    assert.equal(Date.parse(longResult.lease.expiresAt) - NOW, DEFAULT_PACK_LEASE_MS, 'a non-finite duration falls back to the default');
  }
  const max = gate.createRequest(requestParams());
  const maxResult = gate.decide(max.record.id, { action: 'approve-pack-lease', leaseDurationMs: 1e12 });
  if (maxResult.ok && maxResult.lease) assert.equal(Date.parse(maxResult.lease.expiresAt) - NOW, MAX_PACK_LEASE_MS);
});

test('a lease reaches destructive only when the decision names it', (t) => {
  const gate = newGate(t, { now: () => NOW });
  const policy = withMode('risk-tiered');

  const implicit = gate.createRequest(requestParams({ risk: 'destructive', toolId: 'media.wipe' }));
  const implicitResult = gate.decide(implicit.record.id, { action: 'approve-pack-lease' });
  assert.equal(implicitResult.ok, true);
  if (implicitResult.ok) assert.equal(implicitResult.lease?.maxRisk, 'input-control');
  assert.equal(call(policy, 'media.wipe', 'destructive', {}, { activeLeases: gate.listActiveLeases() }).kind, 'ask');

  const explicit = gate.createRequest(requestParams({ risk: 'destructive', toolId: 'media.wipe' }));
  const explicitResult = gate.decide(explicit.record.id, { action: 'approve-pack-lease', maxRisk: 'destructive' });
  if (explicitResult.ok) assert.equal(explicitResult.lease?.maxRisk, 'destructive');
  assert.equal(call(policy, 'media.wipe', 'destructive', {}, { activeLeases: gate.listActiveLeases() }).kind, 'allow');
});

test('leases expire, can be revoked, and grantPackLease refuses bad input', (t) => {
  let now = NOW;
  const gate = newGate(t, { now: () => now });
  const granted = gate.grantPackLease(unsafePackId('screen'), 'screen-record', 5 * 60_000, 'manual');
  assert.match(granted.id, /^lease_[0-9a-f]{24}$/);
  assert.equal(Date.parse(granted.expiresAt) - NOW, 5 * 60_000);
  assert.equal(Date.parse(gate.grantPackLease(unsafePackId('ocr'), 'screen-read', 1e12, 'x').expiresAt) - NOW, MAX_PACK_LEASE_MS);
  assert.equal(gate.listActiveLeases().length, 2);

  assert.equal(gate.revokeLease(granted.id), true);
  assert.equal(gate.revokeLease(granted.id), false);
  assert.equal(gate.listActiveLeases().length, 1);

  now += MAX_PACK_LEASE_MS;
  assert.equal(gate.listActiveLeases().length, 0, 'expired leases are pruned');

  assert.throws(() => gate.grantPackLease(unsafePackId('screen'), 'everything' as RiskTier, 60_000, 'x'));
  assert.throws(() => gate.grantPackLease(unsafePackId('screen'), 'write', Number.NaN, 'x'));
  assert.throws(() => gate.grantPackLease('' as ReturnType<typeof unsafePackId>, 'write', 60_000, 'x'));
  assert.equal(gate.listActiveLeases().length, 0);
});

test('emergencyStop denies every pending request and revokes every lease', async (t) => {
  const gate = newGate(t, { now: () => NOW });
  const events: ApprovalGateEvent[] = [];
  gate.subscribe((event) => events.push(event));
  const requests = [gate.createRequest(requestParams()), gate.createRequest(requestParams()), gate.createRequest(requestParams())];
  gate.grantPackLease(unsafePackId('desktop'), 'input-control', 600_000, 'a');
  gate.grantPackLease(unsafePackId('screen'), 'destructive', 600_000, 'b');

  const result = gate.emergencyStop('Panic button');
  assert.deepEqual(result, { deniedCount: 3, revokedLeasesCount: 2 });
  assert.equal(gate.listPending().length, 0);
  assert.equal(gate.listActiveLeases().length, 0);
  for (const request of requests) {
    const record = await request.promise;
    assert.equal(record.status, 'denied');
    if (record.status === 'denied') assert.equal(record.denialReason, 'Panic button');
    assert.equal(gate.decide(request.record.id, { action: 'approve-once' }).ok, false);
  }
  const stop = events.find((event) => event.type === 'emergency-stop');
  assert.deepEqual(stop, { type: 'emergency-stop', reason: 'Panic button', deniedCount: 3, revokedLeasesCount: 2 });
  assert.equal(events.filter((event) => event.type === 'lease-revoked').length, 2);
  assert.deepEqual(gate.emergencyStop(), { deniedCount: 0, revokedLeasesCount: 0 });
});

test('subscribers see each transition, and a throwing subscriber changes no outcome', async (t) => {
  const gate = newGate(t, { now: () => NOW });
  const seen: string[] = [];
  gate.subscribe(() => { throw new Error('listener failure'); });
  const unsubscribe = gate.subscribe((event) => seen.push(event.type));

  const { record, promise } = gate.createRequest(requestParams());
  const result = gate.decide(record.id, { action: 'approve-pack-lease' });
  assert.equal(result.ok, true);
  assert.equal((await promise).status, 'approved');
  assert.deepEqual(seen, ['approval-created', 'approval-resolved', 'lease-granted']);

  unsubscribe();
  gate.createRequest(requestParams());
  assert.equal(seen.length, 3);
});

test('dispose denies pending requests and the gate refuses everything afterwards', async (t) => {
  const gate = newGate(t, { now: () => NOW });
  const { record, promise } = gate.createRequest(requestParams());
  gate.grantPackLease(unsafePackId('desktop'), 'input-control', 600_000, 'a');
  gate.dispose();
  const settled: ApprovalRecord = await promise;
  assert.equal(settled.status, 'denied');
  assert.equal(gate.listActiveLeases().length, 0);
  assert.equal(gate.decide(record.id, { action: 'approve-once' }).ok, false);
  const after = gate.createRequest(requestParams());
  assert.equal(after.record.status, 'denied');
  assert.equal((await after.promise).status, 'denied');
  assert.throws(() => gate.grantPackLease(unsafePackId('desktop'), 'write', 60_000, 'x'));
  gate.dispose(); // idempotent
});

test('cancelRequest denies a pending request once and leaves the others alone', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const gate = newGate(t, { now: () => NOW });
  const events: ApprovalGateEvent[] = [];
  gate.subscribe((event) => events.push(event));
  const first = gate.createRequest(requestParams({ timeoutMs: MIN_APPROVAL_TIMEOUT_MS }));
  const second = gate.createRequest(requestParams({ timeoutMs: MIN_APPROVAL_TIMEOUT_MS }));

  assert.equal(gate.cancelRequest(first.record.id, '  Client went away  '), true);
  const cancelled = await first.promise;
  assert.equal(cancelled.status, 'denied');
  if (cancelled.status === 'denied') {
    assert.equal(cancelled.denialReason, 'Client went away');
    assert.equal(cancelled.decidedAt, new Date(NOW).toISOString());
  }
  assert.deepEqual(gate.listPending().map((record) => record.id), [second.record.id]);
  assert.deepEqual(gate.listRecent(), [cancelled]);
  const resolved = events.filter((event) => event.type === 'approval-resolved');
  assert.equal(resolved.length, 1);
  assert.deepEqual(resolved[0], { type: 'approval-resolved', record: cancelled });

  // Cancelled is final: no second cancel, no approval, no lease, no later expiry.
  assert.equal(gate.cancelRequest(first.record.id), false);
  assert.deepEqual(gate.decide(first.record.id, { action: 'approve-once' }), { ok: false, error: 'Approval already resolved or expired' });
  assert.deepEqual(gate.decide(first.record.id, { action: 'approve-pack-lease' }), { ok: false, error: 'Approval already resolved or expired' });
  assert.equal(gate.listActiveLeases().length, 0);
  t.mock.timers.tick(MIN_APPROVAL_TIMEOUT_MS);
  assert.equal((await second.promise).status, 'expired', 'the other request keeps its own deadline');
  assert.deepEqual(gate.listRecent(10).filter((record) => record.id === first.record.id), [cancelled]);
  assert.equal(events.filter((event) => event.type === 'approval-resolved').length, 2);
});

test('cancelRequest uses a default reason and refuses unknown, resolved and disposed requests', async (t) => {
  let now = NOW;
  const gate = newGate(t, { now: () => now });
  const plain = gate.createRequest(requestParams());
  assert.equal(gate.cancelRequest(plain.record.id), true);
  const record = await plain.promise;
  if (record.status === 'denied') assert.equal(record.denialReason, 'Caller disconnected');
  assert.equal(record.status, 'denied');

  const blank = gate.createRequest(requestParams());
  assert.equal(gate.cancelRequest(blank.record.id, '   '), true);
  const blankRecord = await blank.promise;
  if (blankRecord.status === 'denied') assert.equal(blankRecord.denialReason, 'Caller disconnected');

  assert.equal(gate.cancelRequest('apr_does_not_exist' as ApprovalRequestId), false);
  assert.equal(gate.cancelRequest(undefined as unknown as ApprovalRequestId), false);

  const approved = gate.createRequest(requestParams());
  assert.equal(gate.decide(approved.record.id, { action: 'approve-once' }).ok, true);
  assert.equal(gate.cancelRequest(approved.record.id), false, 'an approval is not undone by a late cancel');
  assert.equal((await approved.promise).status, 'approved');

  // Past its deadline a request is expired, not cancelled.
  const overdue = gate.createRequest(requestParams({ timeoutMs: 10_000 }));
  now += 10_000;
  assert.equal(gate.cancelRequest(overdue.record.id), false);
  assert.equal((await overdue.promise).status, 'expired');

  const last = gate.createRequest(requestParams());
  gate.dispose();
  assert.equal(gate.cancelRequest(last.record.id), false);
  assert.equal((await last.promise).status, 'denied');
});

test('revokeAllLeases revokes every active lease and nothing else', async (t) => {
  let now = NOW;
  const gate = newGate(t, { now: () => now });
  const events: ApprovalGateEvent[] = [];
  gate.subscribe((event) => events.push(event));
  const short = gate.grantPackLease(unsafePackId('ocr'), 'screen-read', 60_000, 'short');
  const desktop = gate.grantPackLease(unsafePackId('desktop'), 'input-control', 600_000, 'a');
  const screen = gate.grantPackLease(unsafePackId('screen'), 'destructive', 600_000, 'b');
  now += 60_000; // the short lease has run out
  const pending = gate.createRequest(requestParams());

  assert.equal(gate.revokeAllLeases('Approval mode tightened'), 2, 'only leases that were still active are counted');
  assert.equal(gate.listActiveLeases().length, 0);
  const revoked = events.filter((event) => event.type === 'lease-revoked');
  assert.deepEqual(revoked, [
    { type: 'lease-revoked', lease: short, reason: 'Expired' },
    { type: 'lease-revoked', lease: desktop, reason: 'Approval mode tightened' },
    { type: 'lease-revoked', lease: screen, reason: 'Approval mode tightened' },
  ]);
  assert.equal(gate.revokeLease(desktop.id), false, 'already revoked');
  assert.equal(events.some((event) => event.type === 'emergency-stop'), false);

  // The policy no longer sees a lease, and pending requests are untouched.
  const policy = withMode('risk-tiered');
  assert.equal(call(policy, 'desktop.click', 'input-control', { x: 1, y: 1 }, { activeLeases: gate.listActiveLeases(), nowMs: now }).kind, 'ask');
  assert.equal(gate.listPending().length, 1);
  assert.equal(gate.decide(pending.record.id, { action: 'approve-once' }).ok, true);
  assert.equal((await pending.promise).status, 'approved');

  assert.equal(gate.revokeAllLeases(), 0);
  const again = gate.grantPackLease(unsafePackId('desktop'), 'input-control', 600_000, 'again');
  assert.equal(gate.revokeAllLeases('   '), 1);
  assert.deepEqual(events.at(-1), { type: 'lease-revoked', lease: again, reason: 'Leases revoked' });

  gate.grantPackLease(unsafePackId('desktop'), 'input-control', 600_000, 'last');
  gate.dispose();
  assert.equal(gate.revokeAllLeases(), 0);
});

// ---------------------------------------------------------------------------
// Secret redactor
// ---------------------------------------------------------------------------

/**
 * Every token-shaped fixture is assembled at run time, so the source holds no
 * complete literal in a real provider's format (secret scanners would flag it).
 * All of them are made up.
 */
const fake = (...parts: string[]): string => parts.join('');
const BODY36 = '0123456789abcdefghijABCDEFGHIJ012345';
const ALNUM36 = 'abcdefghijklmnopqrstuvwxyz0123456789';
const githubToken = (kind: string): string => fake('gh', kind, '_', BODY36);
const GHP = githubToken('p');
const ANTHROPIC_KEY = fake('sk-', 'ant-', 'api03-', ALNUM36);
const AWS_KEY = fake('AKIA', 'IOSFODNN7', 'EXAMPLE');
const AWS_TEMP_KEY = fake('ASIA', 'IOSFODNN7', 'EXAMPLE');
const PEM_BEGIN = fake('-----BEGIN ', 'PRIVATE KEY-----');
const PEM_BLOCK = [fake('-----BEGIN RSA ', 'PRIVATE KEY-----'), 'MIIEowIBAAKCAQEAfakefakefakefake', 'c2VjcmV0LWtleS1ib2R5', fake('-----END RSA ', 'PRIVATE KEY-----')].join('\n');
const JWT = fake('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', '.', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', '.', 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c');

const SECRET_SAMPLES: ReadonlyArray<readonly [string, string, string]> = [
  ['PEM private key', `before\n${PEM_BLOCK}\nafter`, 'c2VjcmV0LWtleS1ib2R5'],
  ['OpenSSH private key', fake('-----BEGIN OPENSSH ', 'PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH ', 'PRIVATE KEY-----'), 'b3BlbnNzaC1rZXktdjEAAAAA'],
  ['unterminated PEM block', `${PEM_BEGIN}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC`, 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC'],
  ['Bearer token', 'Authorization: Bearer abc123DEF456ghi789', 'abc123DEF456ghi789'],
  ['Basic credentials', 'Authorization: Basic dXNlcjpwYXNzd29yZA==', 'dXNlcjpwYXNzd29yZA=='],
  ['URL credentials', 'git clone https://deploy:s3cr3tPass@git.example.com/repo.git', 's3cr3tPass'],
  ['URL credentials with @ in the password', 'postgres://admin:p@ss-w0rd@db.internal:5432/app', 'ss-w0rd'],
  ['AWS access key', `aws_access_key_id ${AWS_KEY}`, AWS_KEY],
  ['AWS temporary key', `key ${AWS_TEMP_KEY} here`, AWS_TEMP_KEY],
  ['GitHub classic token', `push with ${GHP}`, BODY36],
  ['GitHub OAuth token', githubToken('o'), BODY36],
  ['GitHub server token', githubToken('s'), BODY36],
  ['GitHub user token', githubToken('u'), BODY36],
  ['GitHub fine-grained token', fake('github_', 'pat_', '11ABCDEFG0abcdefghijkl_mnopqrstuvwxyz0123456789'), '11ABCDEFG0abcdefghijkl'],
  ['Anthropic key', `key=${ANTHROPIC_KEY}`, ALNUM36],
  ['OpenAI key', `use ${fake('sk-', 'proj-', 'abcdefghijklmnopqrstuvwxyz012345')} now`, 'abcdefghijklmnopqrstuvwxyz012345'],
  ['Stripe key', `stripe ${fake('sk_', 'live_', 'abcdefghijklmnopqrstuvwx')}`, 'abcdefghijklmnopqrstuvwx'],
  ['Slack token', `slack ${fake('xox', 'b-', '123456789012-abcdefghijklmnopqrstuvwx')}`, '123456789012'],
  ['Google key', `maps ${fake('AI', 'za', 'SyA0123456789abcdefghijklmnopqrstuv')}`, 'SyA0123456789abcdefghij'],
  ['xAI key', `grok ${fake('xai', '-', ALNUM36)}`, ALNUM36],
  ['JWT', `token is ${JWT}.`, 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'],
  ['password assignment', 'password=hunter2', 'hunter2'],
  ['password with colon', 'Password: hunter2', 'hunter2'],
  ['quoted password', 'passwd = "correct horse battery"', 'correct horse'],
  ['JSON password', '{"user":"bob","password":"hunter2"}', 'hunter2'],
  ['escaped JSON password', '{\\"password\\":\\"hunter2\\"}', 'hunter2'],
  ['secret assignment', 'client_secret: abcdef-123456', 'abcdef-123456'],
  ['token assignment', 'GITHUB_TOKEN=abcdefghij', 'abcdefghij'],
  ['api key assignment', 'api_key = zzz-999-yyy', 'zzz-999-yyy'],
  ['api-key assignment', 'x-api-key: zzz999yyy', 'zzz999yyy'],
  ['apiKey assignment', 'apiKey: "zzz999yyy"', 'zzz999yyy'],
  ['auth token assignment', 'auth_token=tok_abcdef', 'tok_abcdef'],
  ['auth-token assignment', 'auth-token: tok_abcdef', 'tok_abcdef'],
  ['private key assignment', 'private_key: MIIabcdef', 'MIIabcdef'],
  ['AWS secret key', fake('AWS_SECRET_ACCESS_', 'KEY=', 'wJalrXUtnFEMI', '/K7MDENG/bPxRfiCY'), 'wJalrXUtnFEMI'],
  ['password with a doubled quote', "password='it''s-a-secret'", 's-a-secret'],
  ['unterminated quoted password', 'password="half a secret', 'half a secret'],
  ['command-line password', 'mysql --password hunter2 -u root', 'hunter2'],
];

test('redactSecrets removes every kind of secret and is idempotent', async (t) => {
  for (const [label, input, leaked] of SECRET_SAMPLES) {
    await t.test(label, () => {
      const first = redactSecrets(input);
      assert.equal(first.text.includes(leaked), false, `secret survived: ${first.text}`);
      assert.ok(first.text.includes('<REDACTED>'));
      assert.ok(first.redactedCount >= 1);
      const second = redactSecrets(first.text);
      assert.equal(second.text, first.text, 'second pass must change nothing');
      assert.equal(second.redactedCount, 0);
      assert.deepEqual(redactSecrets(input), first, 'deterministic');
    });
  }
});

test('redactSecrets keeps the surrounding text and ordinary prose', () => {
  assert.equal(redactSecrets('password=hunter2 and more').text, 'password=<REDACTED> and more');
  assert.equal(redactSecrets('{"user":"bob","password":"hunter2"}').text, '{"user":"bob","password":"<REDACTED>"}');
  assert.equal(redactSecrets('Authorization: Bearer abc123DEF456ghi789').text, 'Authorization: <REDACTED>');
  assert.equal(redactSecrets('curl -H "X: Bearer abc123DEF456ghi789" x').text, 'curl -H "X: Bearer <REDACTED>" x');
  assert.equal(redactSecrets('https://u:p@host/path').text, 'https://<REDACTED>@host/path');
  assert.equal(redactSecrets(`a\n${PEM_BLOCK}\nb`).text, 'a\n<REDACTED>\nb');

  const plain = [
    'The quick brown fox opens http://localhost:8080/path?x=1 at 12:30.',
    'max_tokens: 4096 and {"total_tokens":120}',
    'Basic authentication is described in the docs.',
    'PWD=/home/user and compass: north',
    '',
  ];
  for (const text of plain) {
    assert.deepEqual(redactSecrets(text), { text, redactedCount: 0 }, text);
  }
});

test('redactSecrets stays idempotent on a mixed document', () => {
  const document = SECRET_SAMPLES.map(([, input]) => input).join('\n---\n');
  const first = redactSecrets(document);
  for (const [label, , leaked] of SECRET_SAMPLES) {
    assert.equal(first.text.includes(leaked), false, `${label} survived in the mixed document`);
  }
  assert.equal(redactSecrets(first.text).text, first.text);
});

test('redactSecrets is linear on adversarial input (ReDoS)', () => {
  const shapes = [
    'a', '-', ' ', ':', '"', "'", '\\', '=', '.', '/', '@',
    PEM_BEGIN, '-----BEGIN ', 'PRIVATE ', 'eyJ', 'eyJaaaaaa.', '://a', '://a:b',
    'password ', 'password=', 'password:"', 'password:"a\\"', 'token:\\"', 'Bearer ', 'Bearer\t', 'Basic ',
    '--', '-a', '--a-', '--pass ', 'sk-', 'ghp_', 'AKIA', 'xox', 'api', 'pass', 'secret', 'a.', 'A1',
  ];
  for (const shape of shapes) {
    const input = shape.repeat(Math.ceil(50_000 / shape.length));
    const started = performance.now();
    const first = redactSecrets(input);
    isSecretClipboardText(input);
    const elapsed = performance.now() - started;
    assert.ok(elapsed < 1500, `${JSON.stringify(shape)} x${input.length} took ${elapsed.toFixed(0)}ms`);
    assert.equal(redactSecrets(first.text).text, first.text, `not idempotent for ${JSON.stringify(shape)}`);
  }
});

test('redactJsonValue redacts strings and sensitive keys, and survives cycles and depth', () => {
  const input: Record<string, unknown> = {
    user: 'bob',
    password: 'hunter2',
    apiKey: 12345,
    nested: { note: 'token=abcdef', list: ['ok', `jwt ${JWT}`], credentials: { user: 'u', pass: 'p' } },
    max_tokens: 4096,
    enabled: true,
    nothing: null,
  };
  input['self'] = input;
  const output = redactJsonValue(input) as Record<string, unknown>;
  const text = JSON.stringify(output);
  for (const leaked of ['hunter2', '12345', 'abcdef', 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c', '"u"', '"p"']) {
    assert.equal(text.includes(leaked), false, `${leaked} survived: ${text}`);
  }
  assert.equal(output['user'], 'bob');
  assert.equal(output['password'], '<REDACTED>');
  assert.equal(output['apiKey'], '<REDACTED>');
  assert.equal(output['max_tokens'], 4096);
  assert.equal(output['enabled'], true);
  assert.equal(output['nothing'], null);
  assert.equal(output['self'], '[REDACTED: circular]');
  assert.equal(input['password'], 'hunter2', 'the input is not mutated');

  let deep: unknown = 'password=hunter2';
  for (let i = 0; i < 5000; i += 1) deep = { child: deep };
  const deepText = JSON.stringify(redactJsonValue(deep));
  assert.equal(deepText.includes('hunter2'), false);
  assert.ok(deepText.includes('[REDACTED: too deep]'));

  const polluted = redactJsonValue(JSON.parse('{"__proto__":{"isAdmin":"password=x1y2z3"}}')) as Record<string, unknown>;
  assert.equal(({} as Record<string, unknown>)['isAdmin'], undefined);
  assert.equal(Object.getPrototypeOf(polluted), Object.prototype);
  assert.equal(JSON.stringify(polluted).includes('x1y2z3'), false);

  assert.equal(redactJsonValue('api_key=abc123'), 'api_key=<REDACTED>');
  assert.equal(redactJsonValue(42), 42);
  assert.deepEqual(redactJsonValue(['token: abc', 7]), ['token: <REDACTED>', 7]);
});

test('isSecretClipboardText flags high-confidence secrets and gives stable answers', () => {
  const secrets = [
    PEM_BLOCK,
    GHP,
    ANTHROPIC_KEY,
    AWS_KEY,
    JWT,
    'password=hunter2',
    '{"api_key":"abc123"}',
    'https://user:pass@example.com',
    'Bearer abcdefghijklmnop1234',
  ];
  for (const text of secrets) {
    // Asked three times: a shared global regex would alternate between true and false.
    assert.deepEqual([isSecretClipboardText(text), isSecretClipboardText(text), isSecretClipboardText(text)], [true, true, true], text);
  }
  for (const text of ['', 'hello world', 'const x = 42;', 'https://example.com/docs', 'max_tokens: 4096', 'Basic authentication']) {
    assert.equal(isSecretClipboardText(text), false, text);
  }
});

test('summarizeRedactedArgs never includes typed or copied text', () => {
  const typed = 'hunter2 is my password; api_key=abc123';
  for (const toolId of ['desktop.type', 'clipboard.write', ' Desktop.Type ']) {
    const summary = summarizeRedactedArgs(toolId, { text: typed, windowTitle: 'Notepad' });
    const serialized = JSON.stringify(summary);
    assert.equal(serialized.includes('hunter2'), false, serialized);
    assert.equal(serialized.includes('abc123'), false, serialized);
    assert.ok(summary.preview?.includes(`[text omitted, ${typed.length} chars]`), serialized);
    assert.deepEqual(summary.keys, ['text', 'windowTitle']);
    assert.equal(summary.targetWindow, 'Notepad');
  }
  // Text hidden under another argument name, or nested, is omitted too.
  const sneaky = summarizeRedactedArgs('desktop.type', { content: 'hunter2', extra: { text: 'hunter2' }, text: 12345 });
  assert.equal(JSON.stringify(sneaky).includes('hunter2'), false);
  assert.ok(sneaky.preview?.includes('[text omitted]'));
});

test('summarizeRedactedArgs gives sanitized, redacted, bounded metadata', () => {
  const summary = summarizeRedactedArgs('window.launch_app', {
    app: 'note\u202epad.exe\u0007\n',
    windowTitle: `Deploy with ${GHP}`,
    imagePath: 'C:/shots/one.png',
    token: 'abcdef',
    count: 3,
  });
  assert.deepEqual(summary.keys, ['app', 'windowTitle', 'imagePath', 'token', 'count']);
  assert.equal(summary.targetApp, 'notepad.exe');
  assert.equal(summary.targetWindow, 'Deploy with <REDACTED>');
  assert.equal(summary.targetPath, 'C:/shots/one.png');
  assert.ok(summary.preview !== undefined && summary.preview.length <= 120);
  assert.equal(JSON.stringify(summary).includes('ghp_'), false);
  assert.equal(JSON.stringify(summary).includes('abcdef'), false);

  const long = summarizeRedactedArgs('notify.send', { title: 'x'.repeat(500), message: `see ${JWT} ${'y'.repeat(500)}` });
  assert.ok(long.preview !== undefined && long.preview.length <= 120, `preview is ${long.preview?.length} chars`);
  assert.equal(JSON.stringify(long).includes('SflKxwRJ'), false);
  assert.equal(long.targetApp, undefined);

  assert.deepEqual(summarizeRedactedArgs('screen.displays', {}), { keys: [] });
  assert.deepEqual(summarizeRedactedArgs('x.y', null as unknown as Record<string, unknown>), { keys: [] });
});

// ---------------------------------------------------------------------------
// Request guard
// ---------------------------------------------------------------------------

const PORT = 47920;
const API_TOKEN = 'a'.repeat(64);
const CSRF_TOKEN = 'c'.repeat(64);
const GUARD_OPTIONS = { port: PORT, csrfToken: CSRF_TOKEN, apiToken: API_TOKEN, requireAuthForApi: false };

interface Exchange {
  readonly req: http.IncomingMessage;
  readonly res: http.ServerResponse;
}

function exchange(
  t: { after: (fn: () => void) => void },
  init: { method: string; headers?: Record<string, string | string[]>; remoteAddress?: string | undefined },
): Exchange {
  const socket = new net.Socket();
  t.after(() => socket.destroy());
  const remoteAddress = 'remoteAddress' in init ? init.remoteAddress : '127.0.0.1';
  Object.defineProperty(socket, 'remoteAddress', { value: remoteAddress, configurable: true });
  const req = new http.IncomingMessage(socket);
  req.method = init.method;
  const headers: Record<string, string | string[]> = { host: `127.0.0.1:${PORT}`, ...(init.headers ?? {}) };
  for (const [name, value] of Object.entries(headers)) {
    (req.headers as Record<string, unknown>)[name.toLowerCase()] = value;
  }
  return { req, res: new http.ServerResponse(req) };
}

function guard(
  t: { after: (fn: () => void) => void },
  init: Parameters<typeof exchange>[1],
  options: Partial<typeof GUARD_OPTIONS> = {},
): LoopbackGuardResult {
  const { req, res } = exchange(t, init);
  return guardLoopbackRequest(req, res, { ...GUARD_OPTIONS, ...options });
}

function assertRejected(result: LoopbackGuardResult, status: number, message?: string): void {
  assert.equal(result.ok, false, message);
  if (!result.ok) assert.equal(result.status, status, message ?? result.error);
}

test('constantTimeEquals compares whole strings', () => {
  assert.equal(constantTimeEquals('abc', 'abc'), true);
  assert.equal(constantTimeEquals('abc', 'abd'), false);
  assert.equal(constantTimeEquals('abc', 'abcd'), false);
  assert.equal(constantTimeEquals('', 'a'), false);
  assert.equal(constantTimeEquals('a'.repeat(10_000), 'a'.repeat(10_000)), true);
  assert.equal(constantTimeEquals(undefined as unknown as string, undefined as unknown as string), false);
});

test('isLoopbackAddress accepts only the three loopback forms', () => {
  for (const address of ['127.0.0.1', '::1', '::ffff:127.0.0.1']) assert.equal(isLoopbackAddress(address), true, address);
  for (const address of [undefined, '', '127.0.0.2', '192.168.1.27', '10.0.0.1', '::ffff:192.168.1.27', '0.0.0.0', '::', 'localhost', '127.0.0.1 ']) {
    assert.equal(isLoopbackAddress(address), false, String(address));
  }
});

test('verifyHostHeader accepts only this server on loopback with its port', () => {
  for (const host of [`127.0.0.1:${PORT}`, `localhost:${PORT}`, `LOCALHOST:${PORT}`, `[::1]:${PORT}`]) {
    assert.equal(verifyHostHeader(host, PORT), true, host);
  }
  const bad = [undefined, '', '127.0.0.1', 'localhost', `127.0.0.1:${PORT + 1}`, `evil.example:${PORT}`, `127.0.0.1.evil.example:${PORT}`, `localhost.:${PORT}`, `127.0.0.1:${PORT} `, `::1:${PORT}`, `192.168.1.27:${PORT}`, `127.0.0.1:${PORT}, evil.example`];
  for (const host of bad) assert.equal(verifyHostHeader(host, PORT), false, String(host));
  assert.equal(verifyHostHeader('127.0.0.1:0', 0), false);
  assert.equal(verifyHostHeader('127.0.0.1:NaN', Number.NaN), false);
});

test('verifyBearerToken and verifyCsrfToken are strict and never match an empty token', () => {
  assert.equal(verifyBearerToken(`Bearer ${API_TOKEN}`, API_TOKEN), true);
  for (const header of [undefined, '', API_TOKEN, `bearer ${API_TOKEN}`, `Bearer  ${API_TOKEN}`, `Bearer ${API_TOKEN} `, `Bearer ${API_TOKEN}x`, `Basic ${API_TOKEN}`, 'Bearer ', 'Bearer']) {
    assert.equal(verifyBearerToken(header, API_TOKEN), false, String(header));
  }
  assert.equal(verifyBearerToken('Bearer ', ''), false);
  assert.equal(verifyBearerToken('Bearer x', ''), false);

  assert.equal(verifyCsrfToken(CSRF_TOKEN, CSRF_TOKEN), true);
  assert.equal(verifyCsrfToken(`${CSRF_TOKEN}x`, CSRF_TOKEN), false);
  assert.equal(verifyCsrfToken(undefined, CSRF_TOKEN), false);
  assert.equal(verifyCsrfToken([CSRF_TOKEN], CSRF_TOKEN), false);
  assert.equal(verifyCsrfToken([CSRF_TOKEN, CSRF_TOKEN], CSRF_TOKEN), false);
  assert.equal(verifyCsrfToken('', ''), false);
  assert.equal(verifyCsrfToken('', CSRF_TOKEN), false);
});

test('verifyOriginHeaders rejects other origins and cross-site fetch metadata', (t) => {
  const check = (headers: Record<string, string>): boolean => verifyOriginHeaders(exchange(t, { method: 'GET', headers }).req, PORT);
  assert.equal(check({}), true);
  assert.equal(check({ origin: `http://127.0.0.1:${PORT}` }), true);
  assert.equal(check({ origin: `http://127.0.0.1:${PORT}`, 'sec-fetch-site': 'same-origin' }), true);
  assert.equal(check({ 'sec-fetch-site': 'none' }), true);
  assert.equal(check({ host: `localhost:${PORT}`, origin: `http://localhost:${PORT}` }), true);
  for (const origin of ['https://evil.example', `http://evil.example:${PORT}`, 'null', `https://127.0.0.1:${PORT}`, `http://127.0.0.1:${PORT + 1}`, 'http://127.0.0.1', `http://localhost:${PORT}`, '']) {
    assert.equal(check({ origin }), false, origin);
  }
  for (const site of ['cross-site', 'same-site', 'CROSS-SITE', '']) {
    assert.equal(check({ 'sec-fetch-site': site }), false, site);
    assert.equal(check({ origin: `http://127.0.0.1:${PORT}`, 'sec-fetch-site': site }), false, site);
  }
});

test('the guard rejects non-loopback peers before anything else', (t) => {
  for (const remoteAddress of ['192.168.1.50', '10.0.0.5', '::ffff:192.168.1.50', '0.0.0.0', undefined]) {
    const result = guard(t, { method: 'POST', remoteAddress, headers: { authorization: `Bearer ${API_TOKEN}` } });
    assertRejected(result, 403, String(remoteAddress));
  }
  for (const remoteAddress of ['127.0.0.1', '::1', '::ffff:127.0.0.1']) {
    assert.equal(guard(t, { method: 'GET', remoteAddress }).ok, true, remoteAddress);
  }
});

test('the guard rejects a bad Host header on every method (DNS rebinding)', (t) => {
  for (const host of ['evil.example', `evil.example:${PORT}`, '127.0.0.1', `127.0.0.1:${PORT + 1}`]) {
    assertRejected(guard(t, { method: 'GET', headers: { host } }), 403, host);
    assertRejected(guard(t, { method: 'POST', headers: { host, authorization: `Bearer ${API_TOKEN}` } }), 403, host);
  }
  const { req, res } = exchange(t, { method: 'GET' });
  delete req.headers.host;
  assertRejected(guardLoopbackRequest(req, res, GUARD_OPTIONS), 403, 'missing Host');
});

test('the guard rejects cross-site Origin and Sec-Fetch-Site, even with valid credentials', (t) => {
  const credentials = { authorization: `Bearer ${API_TOKEN}` };
  assertRejected(guard(t, { method: 'GET', headers: { origin: 'https://evil.example' } }), 403);
  assertRejected(guard(t, { method: 'GET', headers: { 'sec-fetch-site': 'cross-site' } }), 403);
  assertRejected(guard(t, { method: 'GET', headers: { 'sec-fetch-site': 'same-site' } }), 403);
  assertRejected(guard(t, { method: 'POST', headers: { ...credentials, origin: 'https://evil.example' } }), 403);
  assertRejected(guard(t, { method: 'POST', headers: { ...credentials, 'sec-fetch-site': 'cross-site' } }), 403);
  assertRejected(guard(t, { method: 'POST', headers: { 'x-gateway-csrf': CSRF_TOKEN, origin: 'https://evil.example' } }), 403);
  assertRejected(guard(t, { method: 'POST', headers: { 'x-gateway-csrf': CSRF_TOKEN, origin: 'null' } }), 403);
});

test('the guard rejects OPTIONS with 405 and other unknown methods', (t) => {
  assertRejected(guard(t, { method: 'OPTIONS' }), 405);
  assertRejected(
    guard(t, { method: 'OPTIONS', headers: { origin: 'https://evil.example', 'access-control-request-method': 'POST', authorization: `Bearer ${API_TOKEN}` } }),
    405,
  );
  for (const method of ['TRACE', 'CONNECT', 'PROPFIND', '']) assertRejected(guard(t, { method }), 405, method);
});

test('a write needs the bearer token or the CSRF header: never neither', (t) => {
  const sameOrigin = { origin: `http://127.0.0.1:${PORT}`, 'sec-fetch-site': 'same-origin' };
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
    assertRejected(guard(t, { method }), 401, method);
    assertRejected(guard(t, { method, headers: sameOrigin }), 401, `${method} same-origin without a token`);

    const bearer = guard(t, { method, headers: { authorization: `Bearer ${API_TOKEN}` } });
    assert.deepEqual(bearer, { ok: true, authKind: 'bearer' }, method);

    const csrf = guard(t, { method, headers: { 'x-gateway-csrf': CSRF_TOKEN, ...sameOrigin } });
    assert.deepEqual(csrf, { ok: true, authKind: 'ui-same-origin' }, method);
  }

  assertRejected(guard(t, { method: 'POST', headers: { authorization: `Bearer ${'b'.repeat(64)}` } }), 401, 'wrong bearer');
  assertRejected(guard(t, { method: 'POST', headers: { authorization: `Bearer ${CSRF_TOKEN}` } }), 401, 'CSRF token as bearer');
  assertRejected(guard(t, { method: 'POST', headers: { authorization: API_TOKEN } }), 401, 'no scheme');
  assertRejected(
    guard(t, { method: 'POST', headers: { authorization: 'Bearer wrong', 'x-gateway-csrf': CSRF_TOKEN, ...sameOrigin } }),
    401,
    'a wrong bearer is not rescued by a valid CSRF header',
  );
  assertRejected(guard(t, { method: 'POST', headers: { 'x-gateway-csrf': 'wrong', ...sameOrigin } }), 403, 'wrong CSRF');
  assertRejected(guard(t, { method: 'POST', headers: { 'x-gateway-csrf': API_TOKEN, ...sameOrigin } }), 403, 'API token as CSRF');
  assertRejected(guard(t, { method: 'POST', headers: { 'x-gateway-csrf': [CSRF_TOKEN, CSRF_TOKEN], ...sameOrigin } }), 403, 'repeated CSRF header');
  assertRejected(guard(t, { method: 'POST', headers: { 'x-gateway-csrf': CSRF_TOKEN } }), 403, 'CSRF without same-origin evidence');
});

test('a CSRF write needs both its own Origin and Sec-Fetch-Site: same-origin', (t) => {
  const csrf = { 'x-gateway-csrf': CSRF_TOKEN };
  const origin = `http://127.0.0.1:${PORT}`;
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
    assert.deepEqual(
      guard(t, { method, headers: { ...csrf, origin, 'sec-fetch-site': 'same-origin' } }),
      { ok: true, authKind: 'ui-same-origin' },
      method,
    );
    assertRejected(guard(t, { method, headers: { ...csrf, origin } }), 403, `${method}: Origin without Sec-Fetch-Site`);
    assertRejected(guard(t, { method, headers: { ...csrf, 'sec-fetch-site': 'same-origin' } }), 403, `${method}: Sec-Fetch-Site without Origin`);
    assertRejected(guard(t, { method, headers: { ...csrf, origin, 'sec-fetch-site': 'none' } }), 403, `${method}: Sec-Fetch-Site none`);
    assertRejected(guard(t, { method, headers: { ...csrf, 'sec-fetch-site': 'none' } }), 403, `${method}: none without Origin`);
    assertRejected(guard(t, { method, headers: { ...csrf, origin, 'sec-fetch-site': 'same-site' } }), 403, `${method}: same-site`);
    assertRejected(guard(t, { method, headers: { ...csrf, origin, 'sec-fetch-site': '' } }), 403, `${method}: empty Sec-Fetch-Site`);
    assertRejected(
      guard(t, { method, headers: { ...csrf, origin, 'sec-fetch-site': ['same-origin', 'same-origin'] } }),
      403,
      `${method}: repeated Sec-Fetch-Site`,
    );
    assertRejected(guard(t, { method, headers: { ...csrf, origin: [origin, origin], 'sec-fetch-site': 'same-origin' } }), 403, `${method}: repeated Origin`);
    // Another name for the same loopback server is still another origin.
    assertRejected(
      guard(t, { method, headers: { ...csrf, origin: `http://localhost:${PORT}`, 'sec-fetch-site': 'same-origin' } }),
      403,
      `${method}: Origin differs from Host`,
    );
  }

  const viaLocalhost = { host: `localhost:${PORT}`, origin: `http://localhost:${PORT}`, 'sec-fetch-site': 'same-origin' };
  assert.deepEqual(guard(t, { method: 'POST', headers: { ...csrf, ...viaLocalhost } }), { ok: true, authKind: 'ui-same-origin' });
  const viaIpv6 = { host: `[::1]:${PORT}`, origin: `http://[::1]:${PORT}`, 'sec-fetch-site': 'same-origin' };
  assert.deepEqual(guard(t, { method: 'POST', headers: { ...csrf, ...viaIpv6 } }, {}), { ok: true, authKind: 'ui-same-origin' });
});

test('bearer writes need no browser headers, and browser page loads still pass', (t) => {
  const bearer = { authorization: `Bearer ${API_TOKEN}` };
  const origin = `http://127.0.0.1:${PORT}`;
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
    assert.deepEqual(guard(t, { method, headers: bearer }), { ok: true, authKind: 'bearer' }, method);
    assert.deepEqual(guard(t, { method, headers: { ...bearer, origin } }), { ok: true, authKind: 'bearer' }, method);
    assert.deepEqual(guard(t, { method, headers: { ...bearer, 'sec-fetch-site': 'same-origin' } }), { ok: true, authKind: 'bearer' }, method);
    assertRejected(guard(t, { method, headers: { ...bearer, origin: 'https://evil.example' } }), 403, method);
    assertRejected(guard(t, { method, headers: { ...bearer, 'sec-fetch-site': 'cross-site' } }), 403, method);
    assertRejected(guard(t, { method, headers: { ...bearer, origin, 'sec-fetch-site': 'same-site' } }), 403, method);
  }

  for (const method of ['GET', 'HEAD']) {
    assert.deepEqual(guard(t, { method }), { ok: true, authKind: 'ui-same-origin' }, `${method}: no fetch metadata`);
    for (const site of ['none', 'same-origin']) {
      assert.deepEqual(guard(t, { method, headers: { 'sec-fetch-site': site } }), { ok: true, authKind: 'ui-same-origin' }, `${method} ${site}`);
    }
    assertRejected(guard(t, { method, headers: { 'sec-fetch-site': 'cross-site' } }), 403, method);
    // A read that carries the CSRF header is not a write: it needs no Origin.
    const strictRead = guard(t, { method, headers: { 'x-gateway-csrf': CSRF_TOKEN, 'sec-fetch-site': 'same-origin' } }, { requireAuthForApi: true });
    assert.deepEqual(strictRead, { ok: true, authKind: 'ui-same-origin' }, method);
  }
});

test('empty configured tokens never authenticate anyone', (t) => {
  const empty = { apiToken: '', csrfToken: '' };
  assertRejected(guard(t, { method: 'POST', headers: { authorization: 'Bearer ' } }, empty), 401);
  assertRejected(guard(t, { method: 'POST', headers: { authorization: 'Bearer x' } }, empty), 401);
  assertRejected(guard(t, { method: 'POST', headers: { 'x-gateway-csrf': '', origin: `http://127.0.0.1:${PORT}` } }, empty), 403);
  assertRejected(guard(t, { method: 'POST' }, empty), 401);
});

test('reads pass without a token unless requireAuthForApi is set', (t) => {
  assert.deepEqual(guard(t, { method: 'GET' }), { ok: true, authKind: 'ui-same-origin' });
  assert.deepEqual(guard(t, { method: 'HEAD' }), { ok: true, authKind: 'ui-same-origin' });
  assert.deepEqual(guard(t, { method: 'GET', headers: { authorization: `Bearer ${API_TOKEN}` } }), { ok: true, authKind: 'bearer' });
  assertRejected(guard(t, { method: 'GET', headers: { authorization: 'Bearer wrong' } }), 401, 'a presented bad token is refused');

  const strict = { requireAuthForApi: true };
  assertRejected(guard(t, { method: 'GET' }, strict), 401);
  assert.deepEqual(guard(t, { method: 'GET', headers: { authorization: `Bearer ${API_TOKEN}` } }, strict), { ok: true, authKind: 'bearer' });
  assert.deepEqual(guard(t, { method: 'GET', headers: { 'x-gateway-csrf': CSRF_TOKEN } }, strict), { ok: true, authKind: 'ui-same-origin' });
  assertRejected(guard(t, { method: 'GET' }, { requireAuthForApi: undefined as unknown as boolean }), 401, 'unset means required');
  assertRejected(guard(t, { method: 'GET' }, { port: 0 }), 500, 'a bad port refuses');
});

test('the guard sets security headers and makes CORS headers impossible to send', (t) => {
  const { req, res } = exchange(t, { method: 'GET' });
  res.setHeader('Access-Control-Allow-Origin', '*');
  assert.equal(guardLoopbackRequest(req, res, GUARD_OPTIONS).ok, true);

  assert.equal(res.getHeader('x-content-type-options'), 'nosniff');
  assert.equal(res.getHeader('x-frame-options'), 'DENY');
  assert.equal(res.getHeader('referrer-policy'), 'no-referrer');
  assert.equal(res.getHeader('cache-control'), 'no-store');
  const csp = String(res.getHeader('content-security-policy'));
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self'(;|$)/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.equal(/https?:|\*|unsafe-inline|unsafe-eval/.test(csp), false, csp);

  assert.equal(res.getHeader('access-control-allow-origin'), undefined, 'an earlier CORS header is removed');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('access-control-allow-credentials', 'true');
  res.appendHeader('Access-Control-Allow-Headers', 'authorization');
  res.setHeaders(new Map([['Access-Control-Allow-Methods', 'POST'], ['X-Kept', 'yes']]));
  assert.equal(res.getHeaderNames().some((name) => name.startsWith('access-control-')), false);
  assert.equal(res.getHeader('x-kept'), 'yes');

  res.writeHead(200, { 'Access-Control-Allow-Origin': '*', 'Content-Type': 'application/json' });
  const head = (res as unknown as { _header: string })._header.toLowerCase();
  assert.equal(head.includes('access-control'), false, head);
  assert.ok(head.includes('content-type: application/json'));
  assert.ok(head.includes('x-frame-options: deny'));

  const second = exchange(t, { method: 'GET' });
  applySecurityHeaders(second.res, { nonce: 'abcdefghijklmnop1234' });
  assert.match(String(second.res.getHeader('content-security-policy')), /script-src 'self' 'nonce-abcdefghijklmnop1234'/);
  applySecurityHeaders(second.res, { nonce: "x' 'unsafe-inline" });
  assert.equal(String(second.res.getHeader('content-security-policy')).includes('unsafe-inline'), false, 'a malformed nonce is dropped');
  second.res.writeHead(200, ['Access-Control-Allow-Origin', '*', 'X-Flat', '1']);
  assert.equal((second.res as unknown as { _header: string })._header.toLowerCase().includes('access-control'), false);
});

function bodyStream(headers: Record<string, string> = {}): PassThrough & { headers: Record<string, string> } {
  return Object.assign(new PassThrough(), { headers });
}

test('readBoundedJsonBody parses small JSON bodies', async () => {
  const stream = bodyStream({ 'content-length': '13' });
  const pending = readBoundedJsonBody(stream as unknown as http.IncomingMessage);
  stream.write('{"a":');
  stream.end('[1,"b"]}');
  assert.deepEqual(await pending, { ok: true, data: { a: [1, 'b'] } });

  const empty = bodyStream();
  const emptyPending = readBoundedJsonBody(empty as unknown as http.IncomingMessage);
  empty.end();
  assert.deepEqual(await emptyPending, { ok: true, data: null });
});

test('readBoundedJsonBody refuses oversized bodies with 413 and stops reading', async () => {
  // Declared too large: refused before a single byte is read.
  const declared = bodyStream({ 'content-length': String(2 * 1024 * 1024) });
  const declaredResult = await readBoundedJsonBody(declared as unknown as http.IncomingMessage);
  assertRejected(declaredResult as LoopbackGuardResult, 413);
  assert.equal(declared.listenerCount('data'), 0);

  // No declared length (chunked): the byte counter trips and the stream is destroyed.
  const streamed = bodyStream();
  const streamedPending = readBoundedJsonBody(streamed as unknown as http.IncomingMessage, 1024);
  streamed.write(Buffer.alloc(600, 0x20));
  assert.equal(streamed.destroyed, false);
  streamed.write(Buffer.alloc(600, 0x20));
  assertRejected((await streamedPending) as LoopbackGuardResult, 413);
  assert.equal(streamed.destroyed, true);

  // A body that lies about its length is still counted.
  const liar = bodyStream({ 'content-length': '10' });
  const liarPending = readBoundedJsonBody(liar as unknown as http.IncomingMessage, 64);
  liar.write(Buffer.alloc(65, 0x31));
  assertRejected((await liarPending) as LoopbackGuardResult, 413);
  assert.equal(liar.destroyed, true);

  // The default limit is MAX_HTTP_BODY_BYTES (1 MiB).
  const big = bodyStream();
  const bigPending = readBoundedJsonBody(big as unknown as http.IncomingMessage);
  big.write(Buffer.alloc(1024 * 1024, 0x20));
  big.write(Buffer.alloc(1, 0x20));
  assertRejected((await bigPending) as LoopbackGuardResult, 413);
});

test('readBoundedJsonBody refuses malformed bodies with 400', async () => {
  const cases: ReadonlyArray<readonly [string, Buffer, Record<string, string>]> = [
    ['invalid JSON', Buffer.from('{"a":'), {}],
    ['invalid UTF-8', Buffer.from([0x7b, 0xff, 0xfe, 0x7d]), {}],
    ['bad Content-Length', Buffer.from('{}'), { 'content-length': '-5' }],
    ['non-numeric Content-Length', Buffer.from('{}'), { 'content-length': '2, 2' }],
  ];
  for (const [label, body, headers] of cases) {
    const stream = bodyStream(headers);
    const pending = readBoundedJsonBody(stream as unknown as http.IncomingMessage);
    stream.end(body);
    assertRejected((await pending) as LoopbackGuardResult, 400, label);
  }
  const aborted = bodyStream();
  const abortedPending = readBoundedJsonBody(aborted as unknown as http.IncomingMessage);
  aborted.write('{"a":1');
  aborted.destroy();
  assertRejected((await abortedPending) as LoopbackGuardResult, 400, 'aborted');
});

interface HttpReply {
  readonly status: number;
  readonly headers: http.IncomingHttpHeaders;
  readonly body: string;
}

function send(port: number, options: { method: string; headers?: Record<string, string>; body?: string }): Promise<HttpReply> {
  return new Promise((resolve, reject) => {
    const request = http.request(
      { host: '127.0.0.1', port, path: '/api/thing', method: options.method, headers: options.headers ?? {}, agent: false },
      (response) => {
        const chunks: Buffer[] = [];
        response.on('data', (chunk: Buffer) => chunks.push(chunk));
        response.on('end', () => resolve({ status: response.statusCode ?? 0, headers: response.headers, body: Buffer.concat(chunks).toString('utf8') }));
      },
    );
    request.on('error', reject);
    request.end(options.body);
  });
}

test('a real loopback server enforces the guard end to end', async (t) => {
  let port = 0;
  const server = http.createServer((req, res) => {
    void (async () => {
      const verdict = guardLoopbackRequest(req, res, { port, csrfToken: CSRF_TOKEN, apiToken: API_TOKEN, requireAuthForApi: false });
      if (!verdict.ok) {
        res.writeHead(verdict.status, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', Connection: 'close' });
        res.end(JSON.stringify({ error: verdict.error }));
        return;
      }
      if (req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ authKind: verdict.authKind }));
        return;
      }
      const body = await readBoundedJsonBody(req, 256);
      if (!body.ok) {
        res.writeHead(body.status, { 'Content-Type': 'application/json', Connection: 'close' });
        res.end(JSON.stringify({ error: body.error }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ authKind: verdict.authKind, echo: body.data }));
    })();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const address = server.address();
  assert.ok(typeof address === 'object' && address !== null);
  port = address.port;
  const bearer = { Authorization: `Bearer ${API_TOKEN}`, 'Content-Type': 'application/json' };

  const read = await send(port, { method: 'GET' });
  assert.equal(read.status, 200);
  assert.equal(read.headers['x-frame-options'], 'DENY');
  assert.equal(read.headers['x-content-type-options'], 'nosniff');
  assert.equal(read.headers['cache-control'], 'no-store');
  assert.equal(Object.keys(read.headers).some((name) => name.startsWith('access-control-')), false);

  const options = await send(port, { method: 'OPTIONS', headers: { Origin: 'https://evil.example', 'Access-Control-Request-Method': 'POST' } });
  assert.equal(options.status, 405);
  assert.equal(Object.keys(options.headers).some((name) => name.startsWith('access-control-')), false, 'no CORS on a refusal either');

  assert.equal((await send(port, { method: 'GET', headers: { Host: 'evil.example' } })).status, 403);
  assert.equal((await send(port, { method: 'GET', headers: { Host: `evil.example:${port}` } })).status, 403);
  assert.equal((await send(port, { method: 'GET', headers: { Origin: 'https://evil.example' } })).status, 403);
  assert.equal((await send(port, { method: 'GET', headers: { 'Sec-Fetch-Site': 'cross-site' } })).status, 403);
  assert.equal((await send(port, { method: 'POST', body: '{}' })).status, 401);
  assert.equal((await send(port, { method: 'POST', headers: { Authorization: 'Bearer nope' }, body: '{}' })).status, 401);
  assert.equal((await send(port, { method: 'POST', headers: { 'X-Gateway-CSRF': CSRF_TOKEN }, body: '{}' })).status, 403);
  const originOnly = { 'X-Gateway-CSRF': CSRF_TOKEN, Origin: `http://127.0.0.1:${port}` };
  assert.equal((await send(port, { method: 'POST', headers: originOnly, body: '{}' })).status, 403);
  const fetchSiteOnly = { 'X-Gateway-CSRF': CSRF_TOKEN, 'Sec-Fetch-Site': 'same-origin' };
  assert.equal((await send(port, { method: 'POST', headers: fetchSiteOnly, body: '{}' })).status, 403);

  const viaBearer = await send(port, { method: 'POST', headers: bearer, body: '{"hello":"world"}' });
  assert.equal(viaBearer.status, 200);
  assert.deepEqual(JSON.parse(viaBearer.body), { authKind: 'bearer', echo: { hello: 'world' } });

  const viaCsrf = await send(port, {
    method: 'POST',
    headers: { 'X-Gateway-CSRF': CSRF_TOKEN, Origin: `http://127.0.0.1:${port}`, 'Sec-Fetch-Site': 'same-origin', 'Content-Type': 'application/json' },
    body: '{"n":1}',
  });
  assert.equal(viaCsrf.status, 200);
  assert.deepEqual(JSON.parse(viaCsrf.body), { authKind: 'ui-same-origin', echo: { n: 1 } });

  const oversized = await send(port, { method: 'POST', headers: bearer, body: JSON.stringify({ pad: 'x'.repeat(1000) }) });
  assert.equal(oversized.status, 413);

  const malformed = await send(port, { method: 'POST', headers: bearer, body: '{"a":' });
  assert.equal(malformed.status, 400);
});

// ---------------------------------------------------------------------------
// Safe file IO
// ---------------------------------------------------------------------------

const IS_WINDOWS = process.platform === 'win32';

function tempDir(t: { after: (fn: () => void) => void }): string {
  // realpath: the ancestor walk must not trip over a system symlink such as macOS /var.
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 't3-gateway-sec-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Create a symbolic link, or report that this machine does not allow it. */
function tryLink(target: string, linkPath: string, type: 'file' | 'dir' | 'junction'): boolean {
  try {
    fs.symlinkSync(target, linkPath, type);
    return true;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'EPERM' || code === 'EACCES' || code === 'ENOSYS') return false;
    throw error;
  }
}

test('resolveStateDir honours the override, then the environment, then the home directory', (t) => {
  const previous = process.env[STATE_DIR_ENV];
  t.after(() => {
    if (previous === undefined) delete process.env[STATE_DIR_ENV];
    else process.env[STATE_DIR_ENV] = previous;
  });
  const base = tempDir(t);
  process.env[STATE_DIR_ENV] = path.join(base, 'from-env');
  assert.equal(resolveStateDir(path.join(base, 'override')), path.join(base, 'override'));
  assert.equal(resolveStateDir(), path.join(base, 'from-env'));
  assert.equal(resolveStateDir('   '), path.join(base, 'from-env'), 'a blank override is no override');
  process.env[STATE_DIR_ENV] = '';
  assert.equal(resolveStateDir(), path.join(os.homedir(), DEFAULT_STATE_DIR_NAME));
  delete process.env[STATE_DIR_ENV];
  assert.equal(resolveStateDir(), path.join(os.homedir(), DEFAULT_STATE_DIR_NAME));
});

test('ensurePrivateDir creates a private directory tree and refuses a file in its place', (t) => {
  const base = tempDir(t);
  const dir = path.join(base, 'state', 'nested');
  ensurePrivateDir(dir);
  assert.equal(fs.statSync(dir).isDirectory(), true);
  ensurePrivateDir(dir); // idempotent
  if (!IS_WINDOWS) {
    assert.equal(fs.statSync(dir).mode & 0o777, 0o700);
    fs.chmodSync(dir, 0o755);
    ensurePrivateDir(dir);
    assert.equal(fs.statSync(dir).mode & 0o777, 0o700, 'a loose mode is tightened');
  }
  const file = path.join(base, 'a-file');
  fs.writeFileSync(file, 'x');
  assert.throws(() => ensurePrivateDir(file));
  assert.throws(() => ensurePrivateDir(path.join(file, 'child')));
  assert.throws(() => ensurePrivateDir(''));
});

test('safeWriteFile and safeReadFile round-trip atomically with private permissions', (t) => {
  const base = tempDir(t);
  const file = path.join(base, 'policy.json');
  assert.equal(safeReadFile(file), null, 'a missing file reads as null');
  assert.equal(safeReadFile(path.join(base, 'no-dir', 'x.json')), null, 'a missing parent reads as null');

  safeWriteFile(file, '{"version":1}');
  assert.equal(safeReadFile(file), '{"version":1}');
  safeWriteFile(file, Buffer.from('second \u00e9'));
  assert.equal(safeReadFile(file), 'second \u00e9');
  assert.deepEqual(fs.readdirSync(base), ['policy.json'], 'no temp file is left behind');
  if (!IS_WINDOWS) {
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    safeWriteFile(path.join(base, 'shared.txt'), 'x', 0o644);
    assert.equal(fs.statSync(path.join(base, 'shared.txt')).mode & 0o777, 0o644);
  }

  assert.throws(() => safeWriteFile(path.join(base, 'missing-dir', 'x.json'), 'x'), 'the parent must exist');
  assert.throws(() => safeWriteFile(base, 'x'), 'a directory is not a file');
  assert.throws(() => safeWriteFile(file, 'x', 0o7777));
  assert.throws(() => safeWriteFile(file, 42 as unknown as string));
  assert.throws(() => safeReadFile(base), 'a directory is refused, not reported as missing');
  assert.equal(safeReadFile(file), 'second \u00e9', 'a refused write leaves the file untouched');
});

test('safeReadFile refuses files over the size limit', (t) => {
  const base = tempDir(t);
  const file = path.join(base, 'big.json');
  fs.writeFileSync(file, 'x'.repeat(2048));
  assert.throws(() => safeReadFile(file, 2047), /exceeds/);
  assert.equal(safeReadFile(file, 2048)?.length, 2048);
  fs.writeFileSync(file, Buffer.alloc(2 * 1024 * 1024 + 1, 0x61));
  assert.throws(() => safeReadFile(file), /exceeds/, 'the default limit is MAX_CONFIG_FILE_BYTES');
});

test('a corrupt policy file on disk fails closed end to end', (t) => {
  const base = tempDir(t);
  const file = path.join(base, 'policy.json');
  assert.equal(parsePolicyConfig(safeReadFile(file)).corrupt, undefined, 'no file yet: defaults');
  safeWriteFile(file, '{"version":1,"approvalMode":"auto-allow-guarded"');
  const policy = parsePolicyConfig(safeReadFile(file));
  assert.equal(policy.corrupt, true);
  assertDeny(call(policy, 'screen.displays', 'read-only'), 'POLICY_CORRUPT');
  safeWriteFile(file, serializePolicyConfig(defaultPolicyConfig()));
  assert.deepEqual(parsePolicyConfig(safeReadFile(file)), defaultPolicyConfig());
});

test('hard-linked files are refused', (t) => {
  const base = tempDir(t);
  const original = path.join(base, 'original.txt');
  const alias = path.join(base, 'alias.txt');
  fs.writeFileSync(original, 'secret');
  try {
    fs.linkSync(original, alias);
  } catch {
    t.skip('this filesystem does not support hard links');
    return;
  }
  assert.throws(() => assertNoSymlinkPath(alias), /hard-linked/);
  assert.throws(() => safeReadFile(alias), /hard-linked/);
  assert.throws(() => safeReadFile(original), /hard-linked/);
  assert.throws(() => safeWriteFile(alias, 'overwrite'), /hard-linked/);
  assert.equal(fs.readFileSync(original, 'utf8'), 'secret');
});

test('safeReadFile and safeWriteFile refuse a symbolic link as the target', async (t) => {
  const base = tempDir(t);
  const real = path.join(base, 'real.txt');
  fs.writeFileSync(real, 'real content');

  await t.test('link to an existing file', (st) => {
    const link = path.join(base, 'link.txt');
    if (!tryLink(real, link, 'file')) {
      st.skip('creating a file symbolic link needs a privilege this account does not have');
      return;
    }
    assert.throws(() => assertNoSymlinkPath(link), /symbolic link/);
    assert.throws(() => safeReadFile(link), /symbolic link/, 'refused, not read and not reported as missing');
    assert.throws(() => safeWriteFile(link, 'attacker content'), /symbolic link/);
    assert.throws(() => loadOrCreateToken(link), /symbolic link/);
    assert.equal(fs.readFileSync(real, 'utf8'), 'real content', 'the link target is untouched');
    assert.equal(fs.lstatSync(link).isSymbolicLink(), true, 'the link itself is not replaced');
  });

  await t.test('dangling link', (st) => {
    const dangling = path.join(base, 'dangling.txt');
    const nowhere = path.join(base, 'does-not-exist.txt');
    if (!tryLink(nowhere, dangling, 'file')) {
      st.skip('creating a file symbolic link needs a privilege this account does not have');
      return;
    }
    assert.throws(() => safeReadFile(dangling), /symbolic link/, 'a dangling link is not "missing"');
    assert.throws(() => safeWriteFile(dangling, 'x'), /symbolic link/);
    assert.equal(fs.existsSync(nowhere), false, 'nothing was created through the link');
  });
});

test('a symbolic link or junction in the parent path is refused everywhere', (t) => {
  const base = tempDir(t);
  const realDir = path.join(base, 'real-dir');
  fs.mkdirSync(realDir);
  fs.writeFileSync(path.join(realDir, 'existing.txt'), 'inside');
  const linkDir = path.join(base, 'link-dir');
  // A junction needs no privilege on Windows; elsewhere the type is ignored and a symlink is made.
  if (!tryLink(realDir, linkDir, 'junction')) {
    t.skip('this account cannot create a directory link');
    return;
  }
  assert.equal(fs.lstatSync(linkDir).isSymbolicLink(), true, 'lstat must report the link');

  assert.throws(() => assertNoSymlinkPath(linkDir), /symbolic link/);
  assert.throws(() => assertNoSymlinkPath(path.join(linkDir, 'existing.txt')), /symbolic link/);
  assert.throws(() => assertNoSymlinkPath(path.join(linkDir, 'not', 'yet', 'there')), /symbolic link/);
  assert.throws(() => ensurePrivateDir(linkDir), /symbolic link/);
  assert.throws(() => ensurePrivateDir(path.join(linkDir, 'sub')), /symbolic link/);
  assert.throws(() => safeReadFile(path.join(linkDir, 'existing.txt')), /symbolic link/);
  assert.throws(() => safeReadFile(path.join(linkDir, 'missing.txt')), /symbolic link/, 'not null: the path is refused');
  assert.throws(() => safeWriteFile(path.join(linkDir, 'new.txt'), 'x'), /symbolic link/);
  assert.throws(() => safeWriteFile(path.join(linkDir, 'existing.txt'), 'x'), /symbolic link/);
  assert.throws(() => loadOrCreateToken(path.join(linkDir, 'auth.token')), /symbolic link/);

  assert.deepEqual(fs.readdirSync(realDir), ['existing.txt'], 'nothing was created through the link');
  assert.equal(fs.readFileSync(path.join(realDir, 'existing.txt'), 'utf8'), 'inside');
  assertNoSymlinkPath(path.join(realDir, 'existing.txt')); // the real path is fine
});

test('loadOrCreateToken creates a 64-hex token once and replaces a malformed one', (t) => {
  const base = tempDir(t);
  const file = path.join(base, 'auth.token');
  const token = loadOrCreateToken(file);
  assert.match(token, /^[0-9a-f]{64}$/);
  assert.equal(loadOrCreateToken(file), token, 'the existing token is reused');
  assert.equal(fs.readFileSync(file, 'utf8').trim(), token);
  if (!IS_WINDOWS) assert.equal(fs.statSync(file).mode & 0o777, 0o600);

  const other = loadOrCreateToken(path.join(base, 'other.token'));
  assert.notEqual(other, token, 'tokens are random');

  for (const junk of ['', 'short', 'g'.repeat(64), `${token}${token}`, token.toUpperCase()]) {
    fs.writeFileSync(file, junk);
    const replaced = loadOrCreateToken(file);
    assert.match(replaced, /^[0-9a-f]{64}$/);
    assert.notEqual(replaced, junk);
    assert.equal(fs.readFileSync(file, 'utf8').trim(), replaced);
  }
  assert.throws(() => loadOrCreateToken(path.join(base, 'no-such-dir', 'auth.token')), 'the state directory must exist first');
});
