/**
 * The offline dashboard page. Everything is inline under one CSP nonce: no CDN,
 * no external fonts, no inline event handlers or style attributes. Only the
 * per-boot CSRF token is embedded; the API token never reaches the page.
 */
import { DASHBOARD_SCRIPT } from './ui-script.ts';
import { DASHBOARD_CSS } from './ui-style.ts';

export interface DashboardRenderOptions {
  readonly csrfToken: string;
  readonly nonce: string;
  readonly version: string;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const RISK_TIERS = ['read-only', 'screen-read', 'write', 'screen-record', 'input-control', 'destructive'];
const CATEGORIES = ['screen', 'desktop', 'window', 'ocr', 'clipboard', 'media', 'notify', 'terminal', 'browser', 'external-mcp'];

function options(values: readonly string[], allLabel?: string, selected?: string): string {
  const all = allLabel === undefined ? '' : `<option value="">${escapeHtml(allLabel)}</option>`;
  return (
    all +
    values
      .map((v) => `<option value="${escapeHtml(v)}"${v === selected ? ' selected' : ''}>${escapeHtml(v)}</option>`)
      .join('')
  );
}

export function renderDashboardHtml(opts: DashboardRenderOptions): string {
  const nonce = escapeHtml(opts.nonce);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="gateway-csrf" content="${escapeHtml(opts.csrfToken)}">
<title>T3 Tool Gateway</title>
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<style nonce="${nonce}">${DASHBOARD_CSS}</style>
</head>
<body>
<header class="topbar">
  <div class="brand">
    <span class="dot" id="sse-dot" title="Live updates: connecting"></span>
    <h1>T3 Tool Gateway</h1>
    <span class="badge">v${escapeHtml(opts.version)}</span>
    <span class="badge host-badge" id="host-chip" hidden></span>
  </div>
  <div class="switch-block">
    <button type="button" class="switch" id="approval-switch" role="switch" aria-checked="true">
      <span class="track"><span class="knob"></span></span>
      <span class="switch-label">
        <strong id="switch-title">Approvals ON</strong>
        <span id="switch-caption">Loading policy…</span>
      </span>
    </button>
    <button type="button" class="pill-btn" id="strict-pill" aria-pressed="false" title="Ask for every non-read-only tool call">Strict</button>
    <button type="button" class="estop" id="estop">■ Emergency Stop</button>
  </div>
</header>

<nav class="tabs" role="tablist">
  <button type="button" class="tab" role="tab" data-tab="approvals" aria-selected="true">Approvals &amp; Leases <span class="count zero" id="pending-count">0</span></button>
  <button type="button" class="tab" role="tab" data-tab="tools" aria-selected="false">Tool Catalog</button>
  <button type="button" class="tab" role="tab" data-tab="servers" aria-selected="false">External MCPs</button>
  <button type="button" class="tab" role="tab" data-tab="policy" aria-selected="false">Policy &amp; Guards</button>
  <button type="button" class="tab" role="tab" data-tab="audit" aria-selected="false">Audit &amp; Health</button>
</nav>

<main>
  <section class="panel active" id="panel-approvals">
    <h2>Waiting for you</h2>
    <div id="pending-list" class="grid"></div>
    <h2>Active pack leases</h2>
    <div id="lease-list" class="list"></div>
    <h2>Recent decisions</h2>
    <div id="recent-list" class="list"></div>
  </section>

  <section class="panel" id="panel-tools">
    <div class="toolbar">
      <input type="search" id="tool-search" placeholder="Search tools (BM25): screenshot, ocr, click…" autocomplete="off">
      <select id="tool-category">${options(CATEGORIES, 'All categories')}</select>
      <select id="tool-risk">${options(RISK_TIERS, 'Any risk')}</select>
    </div>
    <div id="tool-results"></div>
  </section>

  <section class="panel" id="panel-servers">
    <h2>Curated presets</h2>
    <div id="preset-list" class="grid"></div>
    <h2>Registered servers</h2>
    <div id="server-table" class="table-wrap"></div>
    <details class="collapsible" id="custom-server">
      <summary>Add custom MCP server</summary>
      <form id="custom-form" autocomplete="off">
        <div class="form-grid">
          <label class="field">Pack id<input type="text" name="id" placeholder="my-server" required></label>
          <label class="field">Title<input type="text" name="title" placeholder="My MCP server" required></label>
          <label class="field">Transport<select name="kind"><option value="stdio">stdio (command)</option><option value="http">HTTP (URL)</option></select></label>
          <label class="field">Default risk<select name="defaultRisk">${options(RISK_TIERS, undefined, 'write')}</select></label>
          <label class="field">Category<select name="category">${options(CATEGORIES, undefined, 'external-mcp')}</select></label>
          <label class="field" data-transport="stdio">Command<input type="text" name="command" placeholder="node"></label>
          <label class="field" data-transport="http" hidden>URL<input type="text" name="url" placeholder="http://127.0.0.1:3000/mcp"></label>
        </div>
        <label class="field" data-transport="stdio">Arguments (one per line)<textarea name="args" placeholder="server.js&#10;--stdio"></textarea></label>
        <label class="field">Description<input type="text" name="description" placeholder="What this server does"></label>
        <div class="actions"><button type="submit" class="btn primary">Add &amp; Sync</button></div>
      </form>
    </details>
  </section>

  <section class="panel" id="panel-policy">
    <h2>Approval mode</h2>
    <div class="segmented" id="mode-select">
      <button type="button" data-mode="risk-tiered" aria-pressed="false">Risk-tiered</button>
      <button type="button" data-mode="auto-allow-guarded" aria-pressed="false">Auto-allow (guarded)</button>
      <button type="button" data-mode="strict-prompt" aria-pressed="false">Strict prompt</button>
    </div>
    <p class="muted small" id="mode-help"></p>
    <h2>Per-risk action (risk-tiered mode)</h2>
    <div id="risk-prompts" class="list"></div>
    <h2>Private apps (always refused)</h2>
    <div class="toolbar">
      <input type="text" id="private-app-input" placeholder="Add an app name, e.g. Signal">
      <button type="button" class="btn" id="private-app-add">Add</button>
    </div>
    <div id="private-apps" class="list"></div>
    <div class="actions">
      <button type="button" class="btn primary" id="policy-save" disabled>Save policy</button>
      <button type="button" class="btn" id="policy-reset" disabled>Discard changes</button>
    </div>
    <h2>Policy dry-run tester</h2>
    <div class="card">
      <div class="form-grid">
        <label class="field">Tool id<input type="text" id="dry-tool" list="tool-ids" placeholder="screen.screenshot"></label>
        <label class="field">Project path (optional)<input type="text" id="dry-project" placeholder="C:\\src\\my-app"></label>
      </div>
      <label class="field">Arguments (JSON)<textarea id="dry-args">{}</textarea></label>
      <div class="actions"><button type="button" class="btn primary" id="dry-run">Run dry-run</button></div>
      <div id="dry-result"></div>
    </div>
    <datalist id="tool-ids"></datalist>
  </section>

  <section class="panel" id="panel-audit">
    <h2>Host health</h2>
    <div class="toolbar"><button type="button" class="btn" id="health-refresh">Re-check capabilities</button><span class="muted small" id="health-summary"></span></div>
    <div id="health-cards" class="grid"></div>
    <h2>Audit log (metadata only, live)</h2>
    <div id="audit-table" class="table-wrap"></div>
  </section>
</main>
<div class="toasts" id="toasts" aria-live="polite"></div>
<script nonce="${nonce}">${DASHBOARD_SCRIPT}</script>
</body>
</html>
`;
}
