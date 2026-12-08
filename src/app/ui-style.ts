/** Dashboard stylesheet. Served inline under the page's CSP nonce; no external fonts or images. */
export const DASHBOARD_CSS = String.raw`
:root {
  color-scheme: light dark;
  --bg: #f6f7f9;
  --surface: #ffffff;
  --surface-2: #f0f2f5;
  --border: #dfe3e8;
  --text: #16181d;
  --muted: #5d6573;
  --accent: #3157d5;
  --accent-soft: #e6ecfd;
  --ok: #1f8a4c;
  --ok-soft: #e3f4ea;
  --warn: #a86200;
  --warn-soft: #fdf1dc;
  --danger: #c62f2f;
  --danger-soft: #fbe5e5;
  --info: #6b4fd1;
  --info-soft: #eee9fc;
  --shadow: 0 1px 2px rgba(16, 24, 40, 0.06), 0 1px 3px rgba(16, 24, 40, 0.08);
  --radius: 10px;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f1115;
    --surface: #171a20;
    --surface-2: #1e222a;
    --border: #2a2f39;
    --text: #e7e9ee;
    --muted: #949cab;
    --accent: #7b9bff;
    --accent-soft: #1d2747;
    --ok: #4cc283;
    --ok-soft: #13301f;
    --warn: #e6a23c;
    --warn-soft: #33270f;
    --danger: #ff6b6b;
    --danger-soft: #3a1717;
    --info: #a993ff;
    --info-soft: #261f42;
    --shadow: 0 1px 2px rgba(0, 0, 0, 0.4);
  }
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  background: var(--bg);
  color: var(--text);
  font: 14px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  -webkit-font-smoothing: antialiased;
  min-height: 100dvh;
}
button, input, select, textarea { font: inherit; color: inherit; }
code, pre, .mono { font-family: var(--mono); font-size: 12.5px; }
pre {
  margin: 8px 0 0;
  padding: 10px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: auto;
  max-height: 320px;
  white-space: pre-wrap;
  word-break: break-word;
}
[hidden] { display: none !important; }

/* Header */
.topbar {
  position: sticky;
  top: 0;
  z-index: 10;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px 20px;
  padding: calc(12px + env(safe-area-inset-top)) calc(20px + env(safe-area-inset-right)) 12px calc(20px + env(safe-area-inset-left));
  background: var(--surface);
  border-bottom: 1px solid var(--border);
}
/* The header's bottom edge shows the approval mode at a glance. */
.topbar[data-mode="risk-tiered"] { border-bottom-color: var(--ok); box-shadow: inset 0 -2px 0 var(--ok); }
.topbar[data-mode="strict-prompt"] { border-bottom-color: var(--info); box-shadow: inset 0 -2px 0 var(--info); }
.topbar[data-mode="auto-allow-guarded"] { border-bottom-color: var(--warn); box-shadow: inset 0 -2px 0 var(--warn); background: var(--warn-soft); }
.brand { display: flex; align-items: center; gap: 10px; min-width: 0; }
.brand h1 { margin: 0; font-size: 16px; font-weight: 650; letter-spacing: -0.01em; white-space: nowrap; }
.badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 1px 8px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 600;
  background: var(--surface-2);
  color: var(--muted);
  border: 1px solid var(--border);
  white-space: nowrap;
}
.host-badge { font-family: var(--mono); font-weight: 500; max-width: 240px; overflow: hidden; text-overflow: ellipsis; }
.dot { width: 9px; height: 9px; border-radius: 50%; background: var(--muted); flex: none; }
.dot.live { background: var(--ok); box-shadow: 0 0 0 3px var(--ok-soft); }
.dot.down { background: var(--danger); box-shadow: 0 0 0 3px var(--danger-soft); }

.switch-block { display: flex; align-items: center; gap: 12px; margin-left: auto; flex-wrap: wrap; }
.switch {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  padding: 6px 12px 6px 6px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  cursor: pointer;
}
.switch .track {
  position: relative;
  width: 44px;
  height: 24px;
  border-radius: 999px;
  background: var(--muted);
  transition: background 0.15s;
  flex: none;
}
.switch .knob {
  position: absolute;
  top: 3px;
  left: 3px;
  width: 18px;
  height: 18px;
  border-radius: 50%;
  background: #fff;
  box-shadow: var(--shadow);
  transition: transform 0.15s;
}
.switch[aria-checked="true"] .track { background: var(--ok); }
.switch[aria-checked="true"] .knob { transform: translateX(20px); }
.switch[aria-checked="false"] .track { background: var(--warn); }
.switch-label { display: flex; flex-direction: column; text-align: left; }
.switch-label strong { font-size: 13px; }
.switch-label span { font-size: 11.5px; color: var(--muted); max-width: 280px; }
.pill-btn {
  padding: 4px 12px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--surface);
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  color: var(--muted);
}
.pill-btn[aria-pressed="true"] { background: var(--info-soft); color: var(--info); border-color: var(--info); }
.estop {
  padding: 8px 14px;
  border-radius: 8px;
  border: 1px solid var(--danger);
  background: var(--danger);
  color: #fff;
  font-weight: 700;
  letter-spacing: 0.01em;
  cursor: pointer;
  white-space: nowrap;
}
.estop:hover { filter: brightness(1.08); }
.estop:disabled { opacity: 0.6; cursor: wait; }

/* Tabs */
.tabs {
  display: flex;
  gap: 2px;
  padding: 0 14px;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
  overflow-x: auto;
  scrollbar-width: none;
}
.tab {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 10px 12px;
  border: 0;
  border-bottom: 2px solid transparent;
  background: none;
  color: var(--muted);
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
}
.tab:hover { color: var(--text); }
.tab[aria-selected="true"] { color: var(--accent); border-bottom-color: var(--accent); }
.count {
  min-width: 18px;
  padding: 0 6px;
  border-radius: 999px;
  background: var(--danger);
  color: #fff;
  font-size: 11px;
  line-height: 18px;
  text-align: center;
}
.count.zero { background: var(--surface-2); color: var(--muted); }

main {
  padding: 18px calc(20px + env(safe-area-inset-right)) calc(48px + env(safe-area-inset-bottom)) calc(20px + env(safe-area-inset-left));
  max-width: 1200px;
  margin: 0 auto;
}
section.panel { display: none; }
section.panel.active { display: block; }
h2 { font-size: 13px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin: 22px 0 10px; }
h2:first-child { margin-top: 0; }
.muted { color: var(--muted); }
.small { font-size: 12px; }
.empty {
  padding: 18px;
  text-align: center;
  color: var(--muted);
  background: var(--surface);
  border: 1px dashed var(--border);
  border-radius: var(--radius);
}

/* Cards and grids */
.grid { display: grid; gap: 12px; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 14px;
  box-shadow: var(--shadow);
  min-width: 0;
}
.card.pending { border-left: 4px solid var(--warn); }
.card-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.card-head .title { font-weight: 650; font-family: var(--mono); font-size: 13px; word-break: break-all; }
.card-head .spacer { flex: 1; }
.card p { margin: 6px 0 0; }
.kv { display: grid; grid-template-columns: max-content 1fr; gap: 2px 10px; margin-top: 8px; font-size: 12.5px; }
.kv dt { color: var(--muted); }
.kv dd { margin: 0; font-family: var(--mono); word-break: break-all; }
.actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 12px; }
.t3-context-badges { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 8px; min-width: 0; }
.t3-context-badges .badge { max-width: 100%; overflow: hidden; text-overflow: ellipsis; color: var(--text); }
.t3-context-badges .badge .muted { font-weight: 500; }
.row .t3-context-badges { margin-top: 0; }

.btn {
  padding: 6px 12px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--surface);
  font-weight: 600;
  font-size: 12.5px;
  cursor: pointer;
}
.btn:hover { background: var(--surface-2); }
.btn:disabled { opacity: 0.55; cursor: default; }
.btn.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
.btn.ok { background: var(--ok); border-color: var(--ok); color: #fff; }
.btn.danger { color: var(--danger); border-color: var(--danger); }
.btn.danger.solid { background: var(--danger); color: #fff; }

/* Pills for risk and state */
.pill { padding: 1px 8px; border-radius: 999px; font-size: 11px; font-weight: 650; white-space: nowrap; border: 1px solid transparent; }
.risk-read-only, .risk-screen-read { background: var(--ok-soft); color: var(--ok); }
.risk-write { background: var(--warn-soft); color: var(--warn); }
.risk-screen-record, .risk-input-control { background: var(--info-soft); color: var(--info); }
.risk-destructive { background: var(--danger-soft); color: var(--danger); }
.state-ready, .state-lazy-running, .status-ok, .status-approved, .verdict-allow { background: var(--ok-soft); color: var(--ok); }
.state-lazy-sleeping, .status-pending, .verdict-ask { background: var(--accent-soft); color: var(--accent); }
.state-disabled, .state-unavailable, .status-expired { background: var(--surface-2); color: var(--muted); border-color: var(--border); }
.status-denied, .status-error, .verdict-deny { background: var(--danger-soft); color: var(--danger); }
.countdown { font-family: var(--mono); font-size: 12px; color: var(--warn); font-weight: 650; }

/* Lists and tables */
.list { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; }
.row { display: flex; align-items: center; gap: 10px; padding: 9px 12px; border-top: 1px solid var(--border); flex-wrap: wrap; }
.row:first-child { border-top: 0; }
.row .grow { flex: 1; min-width: 160px; }
.row .spacer { flex: 1; }
.table-wrap { overflow-x: auto; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); }
table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
th, td { text-align: left; padding: 7px 10px; border-top: 1px solid var(--border); vertical-align: top; }
thead th { border-top: 0; color: var(--muted); font-weight: 600; background: var(--surface-2); white-space: nowrap; }
td.mono { word-break: break-all; }
tr.flash td { animation: flash 1.4s ease-out; }
@keyframes flash { from { background: var(--accent-soft); } to { background: transparent; } }

/* Forms */
.toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 14px; }
.toolbar input[type="search"] { flex: 1; min-width: 200px; }
input[type="text"], input[type="search"], select, textarea {
  padding: 7px 10px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--surface);
  min-width: 0;
}
input:focus, select:focus, textarea:focus, button:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
textarea { width: 100%; min-height: 90px; font-family: var(--mono); font-size: 12.5px; resize: vertical; }
label.field { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--muted); font-weight: 600; }
.form-grid { display: grid; gap: 10px; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); margin-top: 10px; }
details.collapsible { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 10px 14px; margin-top: 14px; }
details.collapsible > summary { cursor: pointer; font-weight: 650; }
details.schema { margin-top: 8px; }
details.schema > summary { cursor: pointer; font-size: 12px; color: var(--accent); font-weight: 600; }
.toggle { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--muted); cursor: pointer; }
.toggle input { accent-color: var(--accent); }

.segmented { display: inline-flex; border: 1px solid var(--border); border-radius: 8px; overflow: hidden; flex-wrap: wrap; }
.segmented button { border: 0; border-right: 1px solid var(--border); background: var(--surface); padding: 7px 14px; font-weight: 600; cursor: pointer; }
.segmented button:last-child { border-right: 0; }
.segmented button[aria-pressed="true"] { background: var(--accent); color: #fff; }

.pack-head { display: flex; align-items: center; gap: 10px; margin: 18px 0 8px; flex-wrap: wrap; }
.pack-head h3 { margin: 0; font-size: 14px; font-family: var(--mono); }

/* Toasts */
.toasts { position: fixed; right: calc(16px + env(safe-area-inset-right)); bottom: calc(16px + env(safe-area-inset-bottom)); display: flex; flex-direction: column; gap: 8px; z-index: 50; max-width: min(420px, calc(100vw - 32px)); }
.toast { padding: 10px 14px; border-radius: 8px; background: var(--text); color: var(--bg); box-shadow: var(--shadow); font-size: 13px; word-break: break-word; }
.toast.error { background: var(--danger); color: #fff; }

@media (max-width: 720px) {
  .topbar { padding: calc(10px + env(safe-area-inset-top)) calc(12px + env(safe-area-inset-right)) 10px calc(12px + env(safe-area-inset-left)); }
  .switch-block { margin-left: 0; width: 100%; }
  .switch-label span { max-width: none; }
  main { padding: 14px calc(12px + env(safe-area-inset-right)) calc(40px + env(safe-area-inset-bottom)) calc(12px + env(safe-area-inset-left)); }
  .host-badge { max-width: 50vw; }
  /* Touch targets: at least 44px tall on phones. */
  .btn, .pill-btn, .estop, .switch, .tab, .segmented button, select,
  input[type="text"], input[type="search"] { min-height: 44px; }
  .toggle { min-height: 44px; }
  .grid { grid-template-columns: 1fr; }
  .segmented { display: grid; width: 100%; }
  .segmented button { border-right: 0; border-bottom: 1px solid var(--border); text-align: left; }
  .segmented button:last-child { border-bottom: 0; }
}
`;
