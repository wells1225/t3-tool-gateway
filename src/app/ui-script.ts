/**
 * Dashboard client script, served inline under the page's CSP nonce.
 * Every piece of server data reaches the DOM through `textContent` (the `h`
 * builder); nothing is parsed as HTML. Every write sends the CSRF header.
 * Authoring rule: no backticks and no dollar-brace pairs, since this lives in
 * a TypeScript template literal.
 */
export const DASHBOARD_SCRIPT = String.raw`
(function () {
  'use strict';
  var CSRF = document.querySelector('meta[name="gateway-csrf"]').getAttribute('content');
  var RISKS = ['read-only', 'screen-read', 'write', 'screen-record', 'input-control', 'destructive'];
  var POLICY_KEYS = ['version', 'approvalMode', 'approvalTimeoutMs', 'defaultPackLeaseMs', 'privateApps',
    'disabledPacks', 'disabledTools', 'riskPrompts', 'rules'];
  var MODE_TEXT = {
    'risk-tiered': {
      title: 'Approvals ON',
      caption: 'Asks before write, screen-record, input-control and destructive tools. Read-only and screen-read run freely.'
    },
    'auto-allow-guarded': {
      title: 'Approvals OFF',
      caption: 'Agents run tools without asking. Hard guards still hold: private apps, .env and key paths, secret redaction, explicit denies, disabled packs.'
    },
    'strict-prompt': {
      title: 'Approvals STRICT',
      caption: 'Asks before every tool call except read-only ones.'
    }
  };
  var AUDIT_CAP = 150;
  var state = {
    policy: null,
    draft: null,
    dirty: false,
    approvals: { pending: [], recent: [], leases: [] },
    allTools: [],
    toolsById: {},
    servers: [],
    presets: [],
    audit: [],
    auditLoaded: false,
    healthLoaded: false,
    testResults: {},
    tab: 'approvals'
  };

  // ---- DOM helpers ---------------------------------------------------------
  function byId(id) { return document.getElementById(id); }
  function append(el, children) {
    if (children === undefined || children === null) return;
    if (!Array.isArray(children)) children = [children];
    children.forEach(function (child) {
      if (child === null || child === undefined || child === false) return;
      el.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    });
  }
  function h(tag, props, children) {
    var el = document.createElement(tag);
    if (props) {
      Object.keys(props).forEach(function (key) {
        var value = props[key];
        if (value === undefined || value === null || value === false) return;
        if (key === 'text') el.textContent = String(value);
        else if (key === 'className') el.className = value;
        else if (key === 'on') Object.keys(value).forEach(function (ev) { el.addEventListener(ev, value[ev]); });
        else if (key === 'dataset') Object.keys(value).forEach(function (d) { el.dataset[d] = value[d]; });
        else if (key === 'checked' || key === 'disabled' || key === 'value' || key === 'open') el[key] = value;
        else el.setAttribute(key, value === true ? '' : String(value));
      });
    }
    append(el, children);
    return el;
  }
  function fill(el, children) { el.replaceChildren(); append(el, children); }
  function pill(text, cls) { return h('span', { className: 'pill ' + cls, text: text }); }
  function riskPill(risk) { return pill(risk, 'risk-' + risk); }
  function empty(text) { return h('div', { className: 'empty', text: text }); }
  function btn(label, cls, onClick, extra) {
    var props = { type: 'button', className: 'btn ' + (cls || ''), text: label, on: { click: onClick } };
    if (extra) Object.keys(extra).forEach(function (k) { props[k] = extra[k]; });
    return h('button', props);
  }
  function kv(pairs) {
    var dl = h('dl', { className: 'kv' });
    pairs.forEach(function (pair) {
      if (pair[1] === undefined || pair[1] === null || pair[1] === '') return;
      append(dl, [h('dt', { text: pair[0] }), h('dd', { text: String(pair[1]) })]);
    });
    return dl;
  }
  function time(iso) {
    if (!iso) return '';
    var d = new Date(iso);
    return isNaN(d.getTime()) ? String(iso) : d.toLocaleTimeString();
  }
  function riskIndex(risk) { return RISKS.indexOf(risk); }

  function toast(message, isError) {
    var el = h('div', { className: 'toast' + (isError ? ' error' : ''), text: message, role: 'status' });
    byId('toasts').appendChild(el);
    setTimeout(function () { el.remove(); }, isError ? 7000 : 3500);
  }
  function showError(err) { toast(err && err.message ? err.message : String(err), true); }

  // ---- API ----------------------------------------------------------------
  function api(method, path, body) {
    var init = { method: method, headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store' };
    if (method !== 'GET') {
      init.headers['X-Gateway-CSRF'] = CSRF;
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body === undefined ? {} : body);
    }
    return fetch(path, init).then(function (res) {
      return res.text().then(function (text) {
        var data = null;
        try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
        if (!res.ok) throw new Error((data && data.error) || ('Request failed (HTTP ' + res.status + ')'));
        return data;
      });
    });
  }
  function enc(id) { return encodeURIComponent(id); }

  // ---- Refresh scheduling ---------------------------------------------------
  var refreshers = {};
  var pendingRefresh = {};
  function scheduleRefresh(kind) {
    if (pendingRefresh[kind]) return;
    pendingRefresh[kind] = setTimeout(function () {
      pendingRefresh[kind] = null;
      refreshers[kind]();
    }, 150);
  }

  // ---- Header: approval switch and emergency stop ----------------------------
  function renderHeader() {
    var mode = state.policy ? state.policy.approvalMode : 'risk-tiered';
    var text = MODE_TEXT[mode] || MODE_TEXT['risk-tiered'];
    document.querySelector('.topbar').dataset.mode = MODE_TEXT[mode] ? mode : 'risk-tiered';
    var sw = byId('approval-switch');
    sw.setAttribute('aria-checked', mode === 'auto-allow-guarded' ? 'false' : 'true');
    byId('switch-title').textContent = text.title;
    byId('switch-caption').textContent = text.caption;
    byId('strict-pill').setAttribute('aria-pressed', mode === 'strict-prompt' ? 'true' : 'false');
  }
  function setMode(mode) {
    return api('POST', '/api/v1/policy/approval-mode', { approvalMode: mode })
      .then(function (policy) { applyPolicy(policy, true); toast(MODE_TEXT[mode].title); })
      .catch(showError);
  }
  byId('approval-switch').addEventListener('click', function () {
    var mode = state.policy && state.policy.approvalMode;
    setMode(mode === 'auto-allow-guarded' ? 'risk-tiered' : 'auto-allow-guarded');
  });
  byId('strict-pill').addEventListener('click', function () {
    var mode = state.policy && state.policy.approvalMode;
    setMode(mode === 'strict-prompt' ? 'risk-tiered' : 'strict-prompt');
  });
  byId('estop').addEventListener('click', function () {
    var button = byId('estop');
    button.disabled = true;
    api('POST', '/api/v1/emergency-stop', { reason: 'Emergency stop from dashboard' })
      .then(function (r) {
        toast('Emergency stop: denied ' + r.deniedApprovals + ' approvals, revoked ' + r.revokedLeases +
          ' leases, stopped ' + r.stoppedServers + ' MCP servers and ' + r.stoppedRecordings + ' recordings.');
        scheduleRefresh('approvals');
        scheduleRefresh('servers');
      })
      .catch(showError)
      .finally(function () { button.disabled = false; });
  });

  // ---- Tabs -------------------------------------------------------------------
  var tabs = Array.prototype.slice.call(document.querySelectorAll('.tab'));
  function selectTab(name) {
    state.tab = name;
    tabs.forEach(function (tab) {
      var selected = tab.dataset.tab === name;
      tab.setAttribute('aria-selected', selected ? 'true' : 'false');
      if (selected) tab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    });
    Array.prototype.forEach.call(document.querySelectorAll('section.panel'), function (panel) {
      panel.classList.toggle('active', panel.id === 'panel-' + name);
    });
    if (name === 'audit') {
      if (!state.auditLoaded) refreshers.audit();
      if (!state.healthLoaded) refreshHealth();
    }
  }
  tabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      selectTab(tab.dataset.tab);
      history.replaceState(null, '', '#' + tab.dataset.tab);
    });
  });

  // ---- Approvals & leases -------------------------------------------------------
  function decide(id, body) {
    return api('POST', '/api/v1/approvals/' + enc(id) + '/decide', body)
      .then(function () { scheduleRefresh('approvals'); })
      .catch(function (err) { showError(err); scheduleRefresh('approvals'); });
  }
  function countdown(iso) { return h('span', { className: 'countdown', dataset: { expires: iso } }); }
  function tick() {
    Array.prototype.forEach.call(document.querySelectorAll('[data-expires]'), function (el) {
      var left = Date.parse(el.dataset.expires) - Date.now();
      if (!(left > 0)) { el.textContent = 'expired'; return; }
      var s = Math.floor(left / 1000);
      var hours = Math.floor(s / 3600);
      var mins = Math.floor((s % 3600) / 60);
      var secs = s % 60;
      el.textContent = (hours > 0 ? hours + ':' + (mins < 10 ? '0' : '') : '') + mins + ':' + (secs < 10 ? '0' : '') + secs;
    });
  }
  setInterval(tick, 1000);

  function t3Badges(ctx) {
    if (!ctx || typeof ctx !== 'object') return null;
    var items = [['T3 Project', ctx.projectTitle], ['Thread', ctx.threadTitle || ctx.threadId], ['Branch', ctx.branch]]
      .filter(function (item) { return typeof item[1] === 'string' && item[1] !== ''; });
    if (items.length === 0) return null;
    return h('div', { className: 't3-context-badges' }, items.map(function (item) {
      return h('span', { className: 'badge', title: item[0] + ': ' + item[1] }, [
        h('span', { className: 'muted', text: item[0] }),
        h('span', { text: item[1] })
      ]);
    }));
  }
  function pendingCard(rec) {
    var args = rec.summaryArgs || {};
    return h('div', { className: 'card pending' }, [
      h('div', { className: 'card-head' }, [
        h('span', { className: 'title', text: rec.toolId }),
        riskPill(rec.risk),
        h('span', { className: 'spacer' }),
        countdown(rec.expiresAt)
      ]),
      h('p', { text: rec.reason }),
      t3Badges(args.t3Context),
      kv([
        ['Pack', rec.packId],
        ['Session', rec.clientSessionId],
        ['Args', (args.keys || []).join(', ') || '(none)'],
        ['App', args.targetApp],
        ['Window', args.targetWindow],
        ['Path', args.targetPath],
        ['Preview', args.preview]
      ]),
      h('div', { className: 'actions' }, [
        btn('Allow once', 'ok', function () { decide(rec.id, { action: 'approve-once' }); }),
        btn('Allow pack (15m)', 'primary', function () {
          decide(rec.id, { action: 'approve-pack-lease', leaseDurationMs: 15 * 60 * 1000 });
        }),
        btn('Deny', 'danger', function () { decide(rec.id, { action: 'deny', reason: 'Denied from dashboard' }); })
      ])
    ]);
  }
  function renderApprovals() {
    var a = state.approvals;
    var count = byId('pending-count');
    count.textContent = String(a.pending.length);
    count.classList.toggle('zero', a.pending.length === 0);
    document.title = (a.pending.length > 0 ? '(' + a.pending.length + ') ' : '') + 'T3 Tool Gateway';

    fill(byId('pending-list'), a.pending.length === 0
      ? empty('No tool calls are waiting. Agents that need approval will show up here instantly.')
      : a.pending.map(pendingCard));

    fill(byId('lease-list'), a.leases.length === 0 ? empty('No active pack leases.') : a.leases.map(function (lease) {
      return h('div', { className: 'row' }, [
        h('span', { className: 'mono', text: lease.packId }),
        h('span', { className: 'muted small', text: 'up to' }),
        riskPill(lease.maxRisk),
        h('span', { className: 'grow muted small', text: lease.reason }),
        countdown(lease.expiresAt),
        btn('Revoke', 'danger', function () {
          api('DELETE', '/api/v1/leases/' + enc(lease.id))
            .then(function () { toast('Lease revoked'); scheduleRefresh('approvals'); })
            .catch(showError);
        })
      ]);
    }));

    var recent = a.recent.filter(function (r) { return r.status !== 'pending'; });
    fill(byId('recent-list'), recent.length === 0 ? empty('No decisions yet.') : recent.map(function (r) {
      var detail = r.status === 'denied' ? r.denialReason : r.status === 'approved' ? 'scope: ' + r.scope : 'timed out';
      return h('div', { className: 'row' }, [
        pill(r.status, 'status-' + r.status),
        h('span', { className: 'mono', text: r.toolId }),
        riskPill(r.risk),
        h('span', { className: 'grow muted small', text: detail }),
        t3Badges((r.summaryArgs || {}).t3Context),
        h('span', { className: 'muted small', text: time(r.decidedAt || r.expiredAt || r.createdAt) })
      ]);
    }));
    tick();
  }
  refreshers.approvals = function () {
    return api('GET', '/api/v1/approvals').then(function (data) { state.approvals = data; renderApprovals(); }).catch(showError);
  };

  // ---- Tool catalog -------------------------------------------------------------
  var searchTimer = null;
  ['tool-search', 'tool-category', 'tool-risk'].forEach(function (id) {
    byId(id).addEventListener(id === 'tool-search' ? 'input' : 'change', function () {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(renderTools, id === 'tool-search' ? 250 : 0);
    });
  });
  function setEnabled(kind, id, enabled) {
    return api('POST', '/api/v1/' + kind + '/' + enc(id) + '/enabled', { enabled: enabled })
      .then(function () { toast(id + (enabled ? ' enabled' : ' disabled')); scheduleRefresh('tools'); })
      .catch(showError);
  }
  function showTestResult(output, r) {
    fill(output, [
      pill(r.ok ? 'ok' : 'error', r.ok ? 'status-ok' : 'status-error'),
      h('pre', { text: JSON.stringify(r.result, null, 2) })
    ]);
  }
  function toolCard(tool) {
    var full = state.toolsById[tool.id] || tool;
    var output = h('div');
    if (state.testResults[tool.id]) showTestResult(output, state.testResults[tool.id]);
    var schemaPre = h('pre');
    var schema = h('details', { className: 'schema', on: { toggle: function () {
      if (schema.open) schemaPre.textContent = JSON.stringify(full.inputSchema || {}, null, 2);
    } } }, [h('summary', { text: 'Input schema' }), schemaPre]);
    var actions = h('div', { className: 'actions' });
    if (tool.risk === 'read-only' && tool.state !== 'disabled' && tool.state !== 'unavailable') {
      append(actions, btn('Test run', '', function (ev) {
        var b = ev.currentTarget;
        b.disabled = true;
        api('POST', '/api/v1/mcp-dispatch', { tool: 'tool_call', args: { toolId: tool.id, args: {} }, clientSessionId: 'dashboard' })
          .then(function (r) {
            // Kept in state: a cold external tool starts its server, and the re-render that follows replaces this card.
            state.testResults[tool.id] = r;
            if (output.isConnected) showTestResult(output, r);
            else renderTools();
          })
          .catch(showError)
          .finally(function () { b.disabled = false; });
      }));
    }
    return h('div', { className: 'card' }, [
      h('div', { className: 'card-head' }, [
        h('span', { className: 'title', text: tool.id }),
        riskPill(tool.risk),
        pill(tool.state, 'state-' + tool.state),
        h('span', { className: 'spacer' }),
        h('label', { className: 'toggle' }, [
          h('input', { type: 'checkbox', checked: tool.state !== 'disabled', on: { change: function (ev) {
            setEnabled('tools', tool.id, ev.currentTarget.checked);
          } } }),
          'Enabled'
        ])
      ]),
      h('p', { className: 'muted', text: tool.summary }),
      typeof tool.score === 'number' ? h('p', { className: 'muted small', text: 'match score ' + tool.score.toFixed(2) }) : null,
      schema,
      actions,
      output
    ]);
  }
  function renderTools() {
    var q = byId('tool-search').value.trim();
    var category = byId('tool-category').value;
    var riskMax = byId('tool-risk').value;
    var target = byId('tool-results');
    if (q.length > 0) {
      var params = new URLSearchParams({ q: q });
      if (category) params.set('category', category);
      if (riskMax) params.set('riskMax', riskMax);
      api('GET', '/api/v1/tools?' + params.toString()).then(function (data) {
        if (byId('tool-search').value.trim() !== q) return;
        fill(target, data.tools.length === 0 ? empty('No tools match "' + q + '".') : h('div', { className: 'grid' }, data.tools.map(toolCard)));
      }).catch(showError);
      return;
    }
    var tools = state.allTools.filter(function (tool) {
      return (!category || tool.category === category) && (!riskMax || riskIndex(tool.risk) <= riskIndex(riskMax));
    });
    var packs = {};
    var order = [];
    tools.forEach(function (tool) {
      if (!packs[tool.packId]) { packs[tool.packId] = []; order.push(tool.packId); }
      packs[tool.packId].push(tool);
    });
    fill(target, order.length === 0 ? empty('No tools match these filters.') : order.map(function (packId) {
      var list = packs[packId];
      var packEnabled = list.some(function (tool) { return tool.state !== 'disabled'; });
      return h('div', null, [
        h('div', { className: 'pack-head' }, [
          h('h3', { text: packId }),
          h('span', { className: 'badge', text: list.length + (list.length === 1 ? ' tool' : ' tools') }),
          h('label', { className: 'toggle' }, [
            h('input', { type: 'checkbox', checked: packEnabled, on: { change: function (ev) {
              setEnabled('packs', packId, ev.currentTarget.checked);
            } } }),
            'Pack enabled'
          ])
        ]),
        h('div', { className: 'grid' }, list.map(toolCard))
      ]);
    }));
  }
  refreshers.tools = function () {
    return api('GET', '/api/v1/tools').then(function (data) {
      state.allTools = data.tools;
      state.toolsById = {};
      data.tools.forEach(function (tool) { state.toolsById[tool.id] = tool; });
      fill(byId('tool-ids'), data.tools.map(function (tool) { return h('option', { value: tool.id }); }));
      renderTools();
    }).catch(showError);
  };

  // ---- External MCP servers ---------------------------------------------------------
  /** Resolves true once the server is registered (a failed sync still leaves it registered). */
  function addServer(config) {
    return api('POST', '/api/v1/servers', config)
      .then(function (r) { return syncServer((r && r.server && r.server.id) || config.id || config.presetId); })
      .then(function () { return true; })
      .catch(function (err) { showError(err); return false; });
  }
  function syncServer(id) {
    toast('Syncing ' + id + '…');
    return api('POST', '/api/v1/servers/' + enc(id) + '/sync')
      .then(function (r) { toast(id + ': synced ' + r.toolCount + ' tools'); })
      .catch(showError)
      .finally(function () { scheduleRefresh('servers'); scheduleRefresh('tools'); });
  }
  function transportText(t) {
    if (!t) return '';
    return t.kind === 'http' ? t.url : [t.command].concat(t.args || []).join(' ');
  }
  function renderServers() {
    var registered = {};
    state.servers.forEach(function (s) { registered[s.id] = true; });
    fill(byId('preset-list'), state.presets.map(function (info) {
      var p = info.preset;
      return h('div', { className: 'card' }, [
        h('div', { className: 'card-head' }, [
          h('span', { className: 'title', text: p.title }),
          info.detected ? pill('detected', 'status-ok') : pill('not found', 'state-disabled'),
          info.recommendedForPlatform ? pill('recommended', 'state-lazy-sleeping') : null,
          h('span', { className: 'spacer' }),
          riskPill(p.defaultRisk)
        ]),
        h('p', { text: p.description }),
        h('p', { className: 'muted small', text: info.detectedReason }),
        info.detected ? null : h('p', { className: 'muted small', text: info.installHint }),
        h('div', { className: 'actions' }, [
          registered[p.id]
            ? btn('Registered', '', function () {}, { disabled: true })
            : btn('Add & Sync', 'primary', function () {
              addServer({ presetId: p.id });
            })
        ])
      ]);
    }));

    if (state.servers.length === 0) {
      fill(byId('server-table'), empty('No external MCP servers registered yet. Add a preset above.'));
      return;
    }
    var rows = state.servers.map(function (s) {
      return h('tr', null, [
        h('td', null, [h('div', { text: s.title }), h('div', { className: 'mono muted small', text: s.id })]),
        h('td', { className: 'mono', text: transportText(s.transport) }),
        h('td', null, pill(s.state, 'state-' + s.state)),
        h('td', { text: String((s.cachedTools || []).length) }),
        h('td', { className: 'muted', text: s.lastSyncedAt ? new Date(s.lastSyncedAt).toLocaleString() : 'never' }),
        h('td', null, h('div', { className: 'actions' }, [
          btn('Sync tools', '', function () { syncServer(s.id); }),
          btn('Stop', '', function () {
            api('POST', '/api/v1/servers/' + enc(s.id) + '/stop')
              .then(function (r) { toast(r.stopped ? s.id + ' stopped' : s.id + ' was not running'); scheduleRefresh('servers'); })
              .catch(showError);
          }),
          btn('Remove', 'danger', function () {
            if (!window.confirm('Remove ' + s.id + ' and its tools from the gateway?')) return;
            api('DELETE', '/api/v1/servers/' + enc(s.id))
              .then(function () { toast(s.id + ' removed'); scheduleRefresh('servers'); scheduleRefresh('tools'); })
              .catch(showError);
          })
        ]))
      ]);
    });
    fill(byId('server-table'), h('table', null, [
      h('thead', null, h('tr', null, ['Server', 'Transport', 'State', 'Tools', 'Last synced', ''].map(function (t) {
        return h('th', { text: t });
      }))),
      h('tbody', null, rows)
    ]));
  }
  refreshers.servers = function () {
    return api('GET', '/api/v1/servers').then(function (data) {
      state.servers = data.servers;
      state.presets = data.presets;
      renderServers();
    }).catch(showError);
  };

  var customForm = byId('custom-form');
  function field(name) { return customForm.elements.namedItem(name); }
  function syncTransportFields() {
    var kind = field('kind').value;
    Array.prototype.forEach.call(customForm.querySelectorAll('[data-transport]'), function (el) {
      el.hidden = el.dataset.transport !== kind;
    });
  }
  field('kind').addEventListener('change', syncTransportFields);
  customForm.addEventListener('submit', function (ev) {
    ev.preventDefault();
    var kind = field('kind').value;
    var transport = kind === 'http'
      ? { kind: 'http', url: field('url').value.trim() }
      : {
        kind: 'stdio',
        command: field('command').value.trim(),
        args: field('args').value.split('\n').map(function (s) { return s.trim(); }).filter(Boolean)
      };
    var title = field('title').value.trim();
    addServer({
      id: field('id').value.trim(),
      title: title,
      description: field('description').value.trim() || title,
      category: field('category').value,
      enabled: true,
      transport: transport,
      idleTtlMs: 5 * 60 * 1000,
      defaultRisk: field('defaultRisk').value,
      cachedTools: []
    }).then(function (added) {
      if (!added) return;
      customForm.reset();
      syncTransportFields();
    });
  });
  field('defaultRisk').value = 'write';
  field('category').value = 'external-mcp';

  // ---- Policy & guards ----------------------------------------------------------------
  function clonePolicy(policy) {
    var copy = {};
    POLICY_KEYS.forEach(function (key) { if (policy[key] !== undefined) copy[key] = JSON.parse(JSON.stringify(policy[key])); });
    return copy;
  }
  function markDirty(dirty) {
    state.dirty = dirty;
    byId('policy-save').disabled = !dirty;
    byId('policy-reset').disabled = !dirty;
  }
  function applyPolicy(policy, keepDraft) {
    state.policy = policy;
    if (!state.dirty || !keepDraft) {
      state.draft = clonePolicy(policy);
      markDirty(false);
    }
    renderHeader();
    renderPolicy();
  }
  function renderPolicy() {
    if (!state.policy || !state.draft) return;
    var mode = state.policy.approvalMode;
    Array.prototype.forEach.call(byId('mode-select').querySelectorAll('button'), function (b) {
      b.setAttribute('aria-pressed', b.dataset.mode === mode ? 'true' : 'false');
    });
    byId('mode-help').textContent = (MODE_TEXT[mode] || {}).caption || '';

    fill(byId('risk-prompts'), RISKS.map(function (risk) {
      var select = h('select', { on: { change: function (ev) {
        state.draft.riskPrompts[risk] = ev.currentTarget.value;
        markDirty(true);
      } } }, ['allow', 'ask', 'deny'].map(function (effect) { return h('option', { value: effect, text: effect }); }));
      select.value = state.draft.riskPrompts[risk];
      return h('div', { className: 'row' }, [riskPill(risk), h('span', { className: 'spacer' }), select]);
    }));

    var apps = state.draft.privateApps || [];
    fill(byId('private-apps'), apps.length === 0 ? empty('No private apps listed.') : apps.map(function (app, i) {
      return h('div', { className: 'row' }, [
        h('span', { className: 'grow', text: app }),
        btn('Remove', 'danger', function () {
          state.draft.privateApps.splice(i, 1);
          markDirty(true);
          renderPolicy();
        })
      ]);
    }));
  }
  Array.prototype.forEach.call(byId('mode-select').querySelectorAll('button'), function (b) {
    b.addEventListener('click', function () { setMode(b.dataset.mode); });
  });
  function addPrivateApp() {
    var input = byId('private-app-input');
    var name = input.value.trim();
    if (!name || !state.draft) return;
    var exists = state.draft.privateApps.some(function (a) { return a.toLowerCase() === name.toLowerCase(); });
    if (!exists) { state.draft.privateApps.push(name); markDirty(true); renderPolicy(); }
    input.value = '';
  }
  byId('private-app-add').addEventListener('click', addPrivateApp);
  byId('private-app-input').addEventListener('keydown', function (ev) { if (ev.key === 'Enter') addPrivateApp(); });
  byId('policy-save').addEventListener('click', function () {
    var body = clonePolicy(state.draft);
    body.approvalMode = state.policy.approvalMode;
    api('PUT', '/api/v1/policy', body)
      .then(function (policy) { state.dirty = false; applyPolicy(policy, false); toast('Policy saved'); })
      .catch(showError);
  });
  byId('policy-reset').addEventListener('click', function () { applyPolicy(state.policy, false); });

  byId('dry-run').addEventListener('click', function () {
    var args;
    try {
      args = JSON.parse(byId('dry-args').value || '{}');
    } catch (e) {
      toast('Arguments must be valid JSON', true);
      return;
    }
    var body = { toolId: byId('dry-tool').value.trim(), args: args };
    var project = byId('dry-project').value.trim();
    if (project) body.projectPath = project;
    api('POST', '/api/v1/policy/dry-run', body).then(function (r) {
      if (!r.ok) { fill(byId('dry-result'), h('p', { className: 'muted', text: r.error })); return; }
      var v = r.verdict;
      fill(byId('dry-result'), h('div', { className: 'actions' }, [
        pill(v.kind, 'verdict-' + v.kind),
        v.code ? h('span', { className: 'mono', text: v.code }) : null,
        h('span', { text: v.reason }),
        v.matchedRuleId ? h('span', { className: 'muted small', text: 'rule ' + v.matchedRuleId }) : null,
        v.viaLeaseId ? h('span', { className: 'muted small', text: 'lease ' + v.viaLeaseId }) : null
      ]));
    }).catch(showError);
  });
  refreshers.policy = function () {
    return api('GET', '/api/v1/policy').then(function (p) { applyPolicy(p, true); }).catch(showError);
  };

  // ---- Audit & health ---------------------------------------------------------------------
  function auditRow(ev, flash) {
    return h('tr', { className: flash ? 'flash' : '' }, [
      h('td', { className: 'muted', text: time(ev.timestamp) }),
      h('td', { text: ev.eventType }),
      h('td', { className: 'mono', text: ev.toolId || ev.packId || '' }),
      h('td', null, ev.risk ? riskPill(ev.risk) : null),
      h('td', null, ev.verdict ? pill(ev.verdict, 'verdict-' + ev.verdict) : null),
      h('td', null, [pill(ev.status, 'status-' + ev.status), ev.denyCode ? h('div', { className: 'mono small muted', text: ev.denyCode }) : null]),
      h('td', { className: 'muted', text: typeof ev.durationMs === 'number' ? ev.durationMs + ' ms' : '' }),
      h('td', { className: 'muted small', text: ev.note || '' })
    ]);
  }
  function renderAudit() {
    if (state.audit.length === 0) { fill(byId('audit-table'), empty('No audit events yet.')); return; }
    fill(byId('audit-table'), h('table', null, [
      h('thead', null, h('tr', null, ['Time', 'Event', 'Tool / pack', 'Risk', 'Verdict', 'Status', 'Duration', 'Note'].map(function (t) {
        return h('th', { text: t });
      }))),
      h('tbody', { id: 'audit-body' }, state.audit.map(function (ev) { return auditRow(ev, false); }))
    ]));
  }
  function addAuditEvent(ev) {
    if (!ev || !ev.id) return;
    state.audit.unshift(ev);
    if (state.audit.length > AUDIT_CAP) state.audit.length = AUDIT_CAP;
    if (!state.auditLoaded) return;
    var body = byId('audit-body');
    if (!body) { renderAudit(); return; }
    body.insertBefore(auditRow(ev, true), body.firstChild);
    while (body.children.length > AUDIT_CAP) body.removeChild(body.lastChild);
  }
  refreshers.audit = function () {
    return api('GET', '/api/v1/audit').then(function (data) {
      state.audit = data.events.slice().reverse();
      state.auditLoaded = true;
      renderAudit();
    }).catch(showError);
  };
  function t3RuntimeText(t3) {
    if (!t3 || !t3.detected) return 'T3 Code not detected';
    return (t3.running ? 'T3 Code running' : 'T3 Code installed, not running') +
      (typeof t3.serverVersion === 'string' && t3.serverVersion !== '' ? ' (v' + t3.serverVersion + ')' : '');
  }
  function refreshHealth() {
    state.healthLoaded = true;
    var button = byId('health-refresh');
    button.disabled = true;
    fill(byId('health-cards'), empty('Checking host capabilities…'));
    api('GET', '/api/v1/status').then(function (s) {
      byId('health-summary').textContent = s.platform + ' on ' + s.hostname + ' · ' + s.enabledTools + ' of ' +
        s.totalTools + ' tools enabled · state in ' + s.stateDir + ' · ' + t3RuntimeText(s.t3Runtime);
      fill(byId('health-cards'), s.capabilities.length === 0 ? empty('No capability probes for this platform.') : s.capabilities.map(function (c) {
        return h('div', { className: 'card' }, [
          h('div', { className: 'card-head' }, [
            h('span', { className: 'title', text: c.name }),
            h('span', { className: 'spacer' }),
            c.available ? pill('available', 'status-ok') : pill('missing', 'state-disabled')
          ]),
          h('p', { className: 'muted small', text: c.detail })
        ]);
      }));
    }).catch(showError).finally(function () { button.disabled = false; });
  }
  byId('health-refresh').addEventListener('click', refreshHealth);

  // ---- Live updates ---------------------------------------------------------------------------
  function setDot(live) {
    var dot = byId('sse-dot');
    dot.classList.toggle('live', live);
    dot.classList.toggle('down', !live);
    dot.title = live ? 'Live updates: connected' : 'Live updates: reconnecting…';
  }
  function refreshAll() {
    ['policy', 'approvals', 'tools', 'servers'].forEach(scheduleRefresh);
    if (state.auditLoaded) scheduleRefresh('audit');
  }
  var events = null;
  function connectEvents() {
    var es = new EventSource('/api/v1/events');
    events = es;
    es.addEventListener('open', function () { setDot(true); refreshAll(); });
    es.addEventListener('error', function () { setDot(false); });
    es.addEventListener('approval', function () { scheduleRefresh('approvals'); });
    es.addEventListener('policy', function () { scheduleRefresh('policy'); });
    es.addEventListener('server', function () { scheduleRefresh('servers'); scheduleRefresh('tools'); });
    es.addEventListener('catalog', function () { scheduleRefresh('servers'); scheduleRefresh('tools'); });
    // Audit events only add a row: refetching here would loop, because a search writes an audit event.
    es.addEventListener('audit', function (msg) {
      try { addAuditEvent(JSON.parse(msg.data).event); } catch (e) { /* ignore a malformed frame */ }
    });
  }

  function loadHostChip() {
    api('GET', '/api/v1/health').then(function (info) {
      var label = [info.hostname, info.platform].filter(function (v) { return typeof v === 'string' && v !== ''; }).join(' · ');
      var chip = byId('host-chip');
      chip.textContent = label;
      chip.title = 'Gateway host: ' + label;
      chip.hidden = label === '';
    }).catch(function () { /* the chip stays hidden */ });
  }
  // A phone or a backgrounded tab can drop the event stream; catch up when the page is shown again.
  function resume() {
    if (document.visibilityState === 'hidden') return;
    scheduleRefresh('policy');
    scheduleRefresh('approvals');
    if (events === null || events.readyState === 2) connectEvents();
  }
  document.addEventListener('visibilitychange', resume);
  window.addEventListener('pageshow', resume);
  window.addEventListener('online', resume);

  syncTransportFields();
  loadHostChip();
  renderApprovals();
  ['policy', 'approvals', 'tools', 'servers'].forEach(function (kind) { refreshers[kind](); });
  var initialTab = location.hash.slice(1);
  if (tabs.some(function (tab) { return tab.dataset.tab === initialTab; })) selectTab(initialTab);
  connectEvents();
})();
`;
