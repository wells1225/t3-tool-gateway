---
name: t3-tool-gateway
description: Use the T3 Tool Gateway MCP server to find and run on-demand backend tools (screen recording, screenshots, OCR, window management, clipboard, notifications, media clips, desktop input, and lazily started external MCP servers) through one approval-gated door. Use when a task needs an OS or desktop capability that your own tools lack.
---

# T3 Tool Gateway

The `t3-tool-gateway` MCP server exposes 5 static tools instead of hundreds. Every backend tool
is found by search and runs through the gateway's policy engine and approval switch.

| Tool | Use it to |
|------|-----------|
| `tool_search` | Find tool IDs by keywords (`query`, optional `category`, `riskMax`, `limit`). |
| `tool_describe` | Get one tool's exact input schema, risk tier, and approval hint. |
| `tool_call` | Run one tool: `toolId`, `args`, and a short `reason` shown on the approval card. |
| `tool_request` | Ask for a timed lease on a whole pack (`packId`, `reason`, `durationMinutes`). |
| `tool_status` | See approval mode, daemon state, active leases, external servers, OS capabilities. |

## Workflow

1. `tool_search` with plain words: `{"query": "record the screen"}`.
2. `tool_describe` the hit you will use. Never guess argument names.
3. `tool_call` with args that match the schema and a one-line `reason`.
4. Large output comes back as a preview plus `artifactPath`. Read only the lines you need.

## Approvals

- Risk tiers, lowest first: `read-only`, `screen-read`, `write`, `screen-record`, `input-control`, `destructive`.
- **risk-tiered** (default) runs read-only and screen-read tools and asks for the rest.
  **strict-prompt** asks for everything above read-only. **auto-allow-guarded** runs every
  call that passes the hard guards.
- The owner flips the switch in the gateway UI or with
  `node <repo>/src/cli.ts policy --approval-mode <mode>`. Do not flip it yourself.
- Approval cards appear only while the gateway UI daemon runs (`node <repo>/src/cli.ts app`).
  Without it, any call that needs approval is denied. Report the denial; do not retry in a loop.
- Before several calls in one gated pack (`desktop`, `window`, `screen`), make one
  `tool_request` so the owner approves a lease once instead of every call.
- Hard guards hold in every mode: password managers and other private apps are never
  targeted, and paths like `.env`, `~/.ssh`, and key files are refused. A `HARD_GUARD` denial is final.

## Rules

- Prefer the narrowest structured tool: `window.list` over a screenshot, `ocr.extract` over
  reading pixels, a window's own API or an external MCP server over clicking coordinates.
  Use `desktop.click`, `desktop.type`, and other pixel input only when nothing structured exists.
- Take a fresh `desktop.snapshot_tree` or screenshot right before any input. Coordinates go stale.
- Stop any screen recording you start (`screen.record_stop`) and hand back its file path.
- Never put secrets in `args`. Output is redacted, but arguments reach the tool and the approval card.
- External MCP servers start lazily on first `tool_call` and stop when idle. Their tools appear
  in `tool_search` as `<packId>.<tool>` once the owner has registered and synced them.
