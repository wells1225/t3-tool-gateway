# T3 Tool Gateway

Cross-platform on-demand backend tool selector, lazy external MCP proxy, OS tool packs, and fail-closed approval gateway built for T3 Code.

Instead of registering dozens of MCP servers and skills into every agent prompt upfront, T3 Tool Gateway exposes **5 static MCP tools** (`tool_search`, `tool_describe`, `tool_call`, `tool_request`, `tool_status`) under ~800 tokens. Agents search for capabilities when needed, inspect schemas on demand, and run built-in OS tools or lazily booted external MCP servers behind one policy engine and loopback dashboard.

## What is included

- **5-tool MCP selector (`src/mcp/`):** BM25 + tag search across built-in and external tools, full schema fetch on demand, output spillover to `~/.t3-tool-gateway/artifacts/`, and automatic bridging to the live loopback daemon when running.
- **7 built-in cross-OS tool packs (`src/adapters/`):**
  - `screen` (`displays`, `screenshot`, `record_start`, `record_stop`, `record_status`)
  - `window` (`list`, `focus`, `move_resize`, `launch_app`)
  - `ocr` (`extract`, `capture_and_read` using built-in Windows 11 WinRT OCR, macOS Apple Vision/Tesseract, or Linux Tesseract)
  - `clipboard` (`read` with concealed-item refusal and secret redaction, `write` via stdin)
  - `notify` (`send`)
  - `media` (`keyframes`, `clip` via `ffmpeg`)
  - `desktop` (`capabilities`, bounded single-window `snapshot_tree`, `click`, `type`, `hotkey`, `scroll`)
- **Lazy external MCP proxy (`src/catalog/`, `src/runtime/`):** Register any stdio or Streamable HTTP MCP server (`repo-warden`, `t3-agent-hub`, `cua-driver`, `playwright`, `chrome-devtools`, `terminator`, `peekaboo`, `cap`, or custom servers). Tool schemas are cached on disk for zero-boot searching; child processes launch only on first call and exit automatically when idle.
- **Fail-closed security core and approval toggle (`src/security/`):** Risk-tiered prompting (`risk-tiered` default) with a one-click header toggle to switch approval prompting off (`auto-allow-guarded`) or to `strict-prompt`, while hard guards (private password-manager apps, sensitive paths like `.env` and SSH keys, explicit deny rules, disabled packs, and outbound secret redaction) stay active in every mode.
- **Offline loopback dashboard (`src/app/`):** Runs on `http://127.0.0.1:47920` inside T3 Code's Preview panel with live SSE approvals (showing the requesting T3 Code project, thread title, and branch), host badge, approval toggle switch, emergency stop, catalog browser, external MCP manager, policy dry-run tester, and metadata-only audit log.
- **Cross-platform loopback auto-start (`src/service/`):** `service install|uninstall|status` configures a loopback-only background login service on macOS (`launchd`), Linux (`systemd --user`), and Windows (per-user Scheduled Task with hidden launcher).

## Quick start

```bash
# 1. Install TypeScript devDependencies (runtime has zero dependencies; requires Node >=24)
npm install --no-audit --no-fund

# 2. Verify typecheck and tests (2-worker cap built in)
node scripts/run-tests.mjs

# 3. Start the loopback Web UI and approval daemon (or click "T3 Tool Gateway UI" in T3 Code)
node src/cli.ts app --port 47920

# 4. Preview T3 provider registration without changing any config
node scripts/install-t3.mjs --dry-run

# 5. Register the MCP server and skill across your T3 Code providers (owner action)
node scripts/install-t3.mjs
```

## CLI examples

```bash
node src/cli.ts search "screen record"
node src/cli.ts describe screen.record_start
node src/cli.ts status
node src/cli.ts policy --approval-mode auto-allow-guarded
node src/cli.ts policy --approval-mode risk-tiered
node src/cli.ts policy --toggle
node src/cli.ts app --port 47920 --ensure
node src/cli.ts service status --dry-run
node src/cli.ts service install --port 47920
node src/cli.ts presets
node src/cli.ts mcp-add --preset repo-warden --sync
node src/cli.ts stop
```

## Optional system tools

- **Screen recording & video keyframes (`screen.record_*`, `media.*`):** install `ffmpeg` (Windows: `winget install Gyan.FFmpeg`, macOS: `brew install ffmpeg`, Linux: `sudo apt install ffmpeg`).
- **Background desktop control without stealing your cursor:** install `cua-driver` (all OSes), `terminator-mcp-agent` (Windows), or `@steipete/peekaboo` (macOS 15+) and register them as lazy external MCP packs in the External MCPs tab.

## License

[MIT](LICENSE)
