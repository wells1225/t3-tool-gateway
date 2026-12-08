# T3 Tool Gateway: rules for agents

T3 Tool Gateway is a standalone TypeScript (Node >=24, zero runtime dependencies) on-demand backend tool selector, lazy external MCP proxy, cross-platform OS tool pack runner (Windows, macOS, Linux), fail-closed policy and approval engine, and loopback Web UI integrated with T3 Code.

## Commands

All test runs cap worker concurrency at 2 (`scripts/run-tests.mjs` enforces `--test-concurrency=2`).

- Install devDependencies (typecheck only): `npm install --no-audit --no-fund`
- Typecheck: `npx tsc --noEmit`
- Run one unit test file: `node scripts/run-tests.mjs test/<file>.test.ts`
- Full check (merge step or main thread only): `node scripts/run-tests.mjs`
- Run 5-tool stdio MCP server: `node src/cli.ts mcp` (pass `--standalone` to skip the daemon bridge)
- Run loopback Web UI and approval daemon: `node src/cli.ts app --port 47920` (pass `--ensure` to reuse any live daemon for the state dir)
- CLI commands (`--flag value` only; unknown flags and `--flag=value` exit 2): `search`, `describe`, `call`, `status`, `policy`, `pack`, `presets`, `mcp-add`, `mcp-sync`, `mcp-remove`, `service`, `stop`, `help`.

## Rules enforced by tests (do not weaken)

- **Native Node TypeScript, zero runtime deps:** `dependencies` in `package.json` stays empty; `erasableSyntaxOnly`, `verbatimModuleSyntax`, `allowImportingTsExtensions`, `exactOptionalPropertyTypes`, and explicit `.ts` relative imports apply everywhere. Never use `enum`, namespaces, or parameter properties.
- **Exactly 5 static MCP tools (`test/contracts.test.ts`, `test/gateway-mcp.test.ts`):** `tools/list` returns only `tool_search`, `tool_describe`, `tool_call`, `tool_request`, and `tool_status` under the static token budget so prompt caching stays intact across every T3 Code provider.
- **Fail-closed policy and approval switch (`src/security/policy-engine.ts`, `src/security/approval-gate.ts`, `test/security-core.test.ts`):** corrupt policy files fail closed (`POLICY_CORRUPT`), approval timeouts, disconnects, and crashes deny, and turning the approval switch off (`auto-allow-guarded`) never bypasses built-in hard guards (private apps including `t3 tool gateway`, sensitive paths, and gateway loopback dashboard URLs), explicit `deny` rules, `riskPrompts: 'deny'` tiers, explicit `ask` rules, disabled packs, or outbound secret redaction. Tightening approval mode revokes active leases immediately.
- **No secret leaks and no raw sensitive logs (`src/security/secret-redactor.ts`, `src/runtime/audit-log.ts`):** secrets are redacted before outputs or spilled artifacts leave the gateway; `desktop.type` and `clipboard.write` never log text; `GET` endpoints never expose `auth.token`.
- **Loopback-only HTTP with zero CORS (`src/security/request-guard.ts`, `src/app/api.ts`, `test/app-server.test.ts`):** binds strictly to `127.0.0.1`, refuses `OPTIONS` (405), forbids `Access-Control-*` headers, requires constant-time Bearer auth OR `X-Gateway-CSRF` + exact `Origin` + `Sec-Fetch-Site: same-origin` on writes, restricts custom `stdio` MCP registration to Bearer auth (curated presets and HTTP MCPs work in the UI), enforces CSP nonces, and uses zero `innerHTML` in the dashboard.
- **Symlink-safe private IO (`src/security/safe-fs.ts`):** config, tokens, runtime state, and spilled artifacts reject symlinked ancestors/targets and write atomically with `0600`.
- **Injection-safe OS adapters (`src/adapters/`, `test/adapters.test.ts`):** never use shell interpolation (`exec`/`shell: true`); pass dynamic text via `env` or `stdin`, filter private apps at the OS boundary, check foreground windows before input, and reject UNC paths, URLs, scripts, and non-`.exe` Windows paths in `window.launch_app`.
- **Lazy external MCP proxy (`src/runtime/process-supervisor.ts`, `test/catalog-and-proxy.test.ts`):** downstream MCP servers use scrubbed environments, sync schemas on throwaway connections, boot only on first call, never double-retry calls that reached the server, and reap idle processes after `idleTtlMs`.

## Decisions and gotchas

- **Sensitive security core:** `src/security/policy-engine.ts`, `src/security/approval-gate.ts`, `src/security/secret-redactor.ts`, `src/security/request-guard.ts`, and `src/security/safe-fs.ts` are security-critical verdict, approval, redaction, and boundary modules; keep them small, pure where possible, and covered by adversarial tests.
- **Live daemon bridge:** `node src/cli.ts mcp` and mutating CLI commands route through `<stateDir>/run/daemon.json` with `<stateDir>/auth.token` when the loopback UI daemon is running, and fail closed if a reachable daemon rejects or drops mid-call.
- **Symlinked temp dirs (macOS `/var`):** `safe-fs.ts` rejects symlinked ancestors; tests must pass `realpathSync(mkdtempSync(...))` for `--state-dir`.
- **Unattended Windows screenshots:** when the Windows desktop is locked or asleep, `CopyFromScreen` returns `The handle is invalid`; `screen.screenshot` returns an explicit locked-desktop error and the live capture test skips cleanly.

## Owner-only actions

- Running `node scripts/install-t3.mjs` against real home directories to edit `~/.claude.json`, Antigravity `mcp_config.json`, or Codex config (testing with `--home <tmp>` or `--dry-run` is safe).
- Creating or pushing a GitHub repository, or installing external system tools (`ffmpeg`, `cua-driver`, `terminator`, `peekaboo`).
