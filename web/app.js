/* ssld console. Vanilla JS, one JS clock drives every story loop. */
(() => {
  'use strict';

  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  const mono = (v) => `<span class="mono">${esc(v)}</span>`;
  const SVGNS = 'http://www.w3.org/2000/svg';

  const S = {
    view: 'overview', theme: localStorage.getItem('ssld-theme') || 'system',
    lang: localStorage.getItem('ssld-lang') || 'en',
    overview: null, catalog: null, endpoints: [], events: [], certs: [], hooks: [],
    deliveries: [], workflows: [], runs: [], monitors: [], accesses: [], cas: [],
    leaves: [], plugins: [], channels: [], settings: {}, tools: [],
    clock: 0, running: true, raf: null, sse: null, lastRefresh: 0, runwayGeom: null,
  };

  const I18N = {
    en: {
      overview: 'Overview', certificates: 'Certificates', workflows: 'Workflows', monitors: 'Monitors',
      webhooks: 'Webhooks', channels: 'Channels', events: 'Event stream', credentials: 'Credentials',
      privateca: 'Private CA', plugins: 'Plugins', api: 'API & MCP', settings: 'Settings',
      issue: 'Issue certificate', audit: 'Run audit', refresh: 'Refresh data',
    },
    zh: {
      overview: '总览', certificates: '证书', workflows: '工作流', monitors: '监控',
      webhooks: 'Webhook', channels: '通知渠道', events: '事件流', credentials: '凭据',
      privateca: '私有 CA', plugins: '插件', api: 'API 与 MCP', settings: '设置',
      issue: '签发证书', audit: '运行审计', refresh: '刷新数据',
    },
  };

  // ---- API ----------------------------------------------------------------
  async function api(path, opts = {}) {
    const init = { credentials: 'same-origin', ...opts, headers: { ...(opts.headers || {}) } };
    if (opts.body && typeof opts.body !== 'string') {
      init.body = JSON.stringify(opts.body);
      init.headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(path, init);
    const text = await res.text();
    let data;
    try { data = JSON.parse(text); } catch { data = { code: res.status, message: text }; }
    if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);
    if (data && data.code && data.code !== 0) throw new Error(data.message || 'request failed');
    return data && 'data' in data ? data.data : data;
  }
  const post = (p, body) => api(p, { method: 'POST', body: body || {} });
  const put = (p, body) => api(p, { method: 'PUT', body: body || {} });
  const del = (p) => api(p, { method: 'DELETE' });

  function toast(message, isError = false) {
    const el = $('#toast');
    el.textContent = message;
    el.className = `toast show${isError ? ' error' : ''}`;
    clearTimeout(el._t);
    el._t = setTimeout(() => { el.className = 'toast'; }, 3600);
  }
  const fmtTime = (v) => {
    if (!v) return '—';
    const d = new Date(v);
    if (isNaN(d)) return v;
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  };
  const shortTime = (v) => { const d = new Date(v); return isNaN(d) ? '—' : `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}:${String(d.getSeconds()).padStart(2, '0')}`; };
  const statePill = (state) => {
    const map = { valid: ['ok', 'Valid'], expiring: ['warn', 'Expiring'], expired: ['bad', 'Expired'],
      success: ['ok', 'Success'], fail: ['bad', 'Failed'], partial: ['warn', 'Partial'], running: ['neutral', 'Running'] };
    const [k, label] = map[state] || ['neutral', state || '—'];
    return `<span class="pill pill-${k}">${esc(label)}</span>`;
  };

  // ---- data ---------------------------------------------------------------
  async function refresh(silent = false) {
    try {
      const [ov, cap, ep, ev] = await Promise.all([
        api('/api/v1/overview'), api('/api/v1/capabilities'),
        api('/api/v1/endpoints'), api('/api/v1/events?limit=60'),
      ]);
      S.overview = ov; S.catalog = cap; S.endpoints = ep.endpoints || []; S.events = ev.list || [];
      S.lastRefresh = Date.now();
      renderOverview(); renderEventViews(); renderApiView(); renderCapabilityStrip();
      $('#navCertCount').textContent = ov.certificates?.total || '';
      $('#navHookCount').textContent = ov.webhooks?.subscriptions || '';
      $('#freshness').textContent = `Updated ${new Date().toLocaleTimeString()}`;
      if (!silent) loadViewData(S.view);
    } catch (e) {
      toast(`Cannot reach ssld: ${e.message}`, true);
      setLive(false);
    }
  }

  async function loadViewData(view) {
    try {
      switch (view) {
        case 'certificates': {
          const status = $('#certStatus').value, search = $('#certSearch').value;
          const d = await api(`/api/v1/certificates?status=${encodeURIComponent(status)}&search=${encodeURIComponent(search)}`);
          S.certs = d.list || []; renderCertificates(); break;
        }
        case 'workflows': {
          const [w, r] = await Promise.all([api('/api/v1/workflows'), api('/api/v1/workflow-runs?limit=30')]);
          S.workflows = w.list || []; S.runs = r.list || []; renderWorkflows(); break;
        }
        case 'monitors': {
          const d = await api('/api/v1/monitors'); S.monitors = d.list || []; renderMonitors(); break;
        }
        case 'webhooks': {
          const [h, d, s] = await Promise.all([api('/api/v1/webhooks'), api('/api/v1/webhook-deliveries?limit=30'), api('/api/v1/webhooks/stats')]);
          S.hooks = h.list || []; S.deliveries = d.list || []; renderWebhooks(s); break;
        }
        case 'channels': {
          const d = await api('/api/v1/channels'); S.channels = d.list || []; renderChannels(); break;
        }
        case 'events': renderEventViews(); break;
        case 'credentials': {
          const d = await api('/api/v1/accesses'); S.accesses = d.list || []; renderCredentials(); break;
        }
        case 'privateca': {
          const [c, l] = await Promise.all([api('/api/v1/ca'), api('/api/v1/leaves')]);
          S.cas = c.list || []; S.leaves = l.list || []; renderPrivateCa(); break;
        }
        case 'plugins': {
          const d = await api('/api/v1/plugins'); S.plugins = d.list || []; renderPlugins(); break;
        }
        case 'api': renderApiView(); break;
        case 'settings': {
          const s = await api('/api/v1/settings');
          S.settings = s.settings || {}; renderSettings(); break;
        }
      }
    } catch (e) { toast(`${view}: ${e.message}`, true); }
  }

  // ---- overview -----------------------------------------------------------
  function renderOverview() {
    const o = S.overview; if (!o) return;
    const c = o.certificates || {}, w = o.workflows || {}, m = o.monitors || {}, h = o.webhooks || {};
    const kpis = [c.total || 0, c.expiring || 0, c.expired || 0, w.active || 0, Math.round(h.success_rate || 0)];
    $$('#kpiStrip .kpi').forEach((el, i) => {
      const valueEl = $('.kpi-value', el);
      countTo(valueEl, kpis[i], i === 4 ? '%' : '');
      el.classList.toggle('is-alert', i === 2 && kpis[i] > 0);
      el.classList.toggle('is-warn', i === 1 && kpis[i] > 0);
    });
    const recos = o.recommendations || [];
    const top = recos[0];
    $('#finding').textContent = top && top.severity !== 'ok'
      ? `${top.text} ${recos.length > 1 ? `${recos.length - 1} more items need attention.` : ''}`
      : `All ${c.total || 0} certificates are healthy. ${w.active || 0} workflows and ${m.active || 0} monitors are watching the fleet.`;
    $('#runwayMeta').textContent = `${c.total || 0} certificates · ${o.version}`;
    drawRunway(o.upcoming_expirations || [], (c.expiry_buckets || {}));
    const health = o.health_score ?? 100;
    $('#healthRing').style.strokeDashoffset = String(389.5 * (1 - health / 100));
    $('#healthRing').style.stroke = health < 60 ? 'var(--negative)' : 'var(--chart-1)';
    countTo($('#healthNumber'), health, '');
    $('#recommendations').innerHTML = (recos.slice(0, 4).map(r =>
      `<div class="reco ${esc(r.severity)}"><i></i><span>${esc(r.text)}</span></div>`).join(''));
    drawPipeline(o);
    renderEventFeed(o.recent_events || []);
    renderExpiryTable(o.upcoming_expirations || []);
  }

  function countTo(el, target, suffix) {
    if (!el) return;
    const from = Number(el.dataset.current || 0);
    const start = performance.now(), dur = 850;
    el.dataset.current = String(target);
    const step = (now) => {
      const k = Math.min(1, (now - start) / dur);
      const eased = 1 - Math.pow(1 - k, 3);
      el.textContent = `${Math.round(from + (target - from) * eased)}${suffix}`;
      if (k < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  function svgEl(name, attrs, parent) {
    const e = document.createElementNS(SVGNS, name);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
    if (parent) parent.appendChild(e);
    return e;
  }

  function drawRunway(rows, buckets) {
    const svg = $('#runwaySvg'); svg.innerHTML = '';
    const list = rows.slice(0, 6);
    const max = 90;
    // Match the viewBox to the rendered width so the labels stay at their real
    // pixel size on narrow screens instead of being scaled into illegibility.
    const W = Math.max(280, Math.round(svg.getBoundingClientRect().width || 720));
    svg.setAttribute('viewBox', `0 0 ${W} 210`);
    const labelW = Math.round(Math.min(168, Math.max(88, W * 0.25)));
    const plotW = Math.max(80, W - labelW - 46);
    S.runwayGeom = { x: labelW, w: plotW, total: W };
    const g = svgEl('g', {}, svg);
    svgEl('line', { x1: labelW, y1: 12, x2: labelW, y2: 196, stroke: 'var(--rule)', 'stroke-width': 1 }, g);
    [0, 30, 60, 90].forEach(d => {
      const x = labelW + (d / max) * plotW;
      svgEl('line', { x1: x, y1: 12, x2: x, y2: 196, stroke: 'var(--rule)', 'stroke-width': 1 }, g);
      const t = svgEl('text', { x, y: 208, fill: 'var(--muted)', 'font-size': 12, 'text-anchor': 'middle', 'font-family': 'IBM Plex Mono, monospace' }, g);
      t.textContent = `${d}d`;
    });
    if (list.length === 0) {
      const t = svgEl('text', { x: labelW, y: 96, fill: 'var(--muted)', 'font-size': 13 }, g);
      t.textContent = 'No certificates yet. Issue one to start the runway.';
      return;
    }
    const maxChars = Math.max(8, Math.floor(labelW / 6.6));
    list.forEach((r, i) => {
      const y = 26 + i * 29;
      const days = Math.max(0, r.days_left ?? 0);
      const width = Math.max(3, Math.min(1, days / max) * plotW);
      const color = days < 0 ? 'var(--negative)' : days <= 30 ? 'var(--chart-3)' : 'var(--chart-1)';
      const label = (r.domains || [])[0] || `cert-${r.id}`;
      const t = svgEl('text', { x: 0, y: y + 12, fill: 'var(--text)', 'font-size': 12, 'font-family': 'IBM Plex Sans, sans-serif' }, g);
      t.textContent = label.length > maxChars ? `${label.slice(0, maxChars - 1)}…` : label;
      svgEl('rect', { x: labelW, y, width: plotW, height: 17, rx: 3, fill: 'var(--raised)' }, g);
      const bar = svgEl('rect', { x: labelW, y, width: 0, height: 17, rx: 3, fill: color }, g);
      bar.dataset.full = String(width);
      const v = svgEl('text', { x: W - 2, y: y + 12, fill: color, 'font-size': 12, 'text-anchor': 'end', 'font-family': 'IBM Plex Mono, monospace' }, g);
      v.textContent = `${days}d`;
    });
    $$('#runwaySvg rect[data-full]').forEach((bar, i) => {
      setTimeout(() => { bar.style.transition = 'width .9s cubic-bezier(.65,0,.35,1)'; bar.setAttribute('width', bar.dataset.full); }, 120 + i * 90);
    });
  }

  function drawPipeline(o) {
    const svg = $('#pipelineSvg'); svg.innerHTML = '';
    const labels = ['Issue', 'Deploy', 'Monitor', 'Renew'];
    const W = Math.max(280, Math.round(svg.getBoundingClientRect().width || 720));
    svg.setAttribute('viewBox', `0 0 ${W} 120`);
    const xs = [0.125, 0.375, 0.625, 0.875].map(k => Math.round(W * k));
    const r = Math.min(24, Math.max(16, W / 16));
    const gap = r + 10;
    const g = svgEl('g', {}, svg);
    for (let i = 0; i < 3; i++) {
      svgEl('path', { d: `M${xs[i] + gap} 54 H${xs[i + 1] - gap}`, stroke: 'var(--border)', 'stroke-width': 2, fill: 'none' }, g);
      const pulse = svgEl('circle', { cx: xs[i] + gap, cy: 54, r: 4, fill: 'var(--chart-1)', opacity: 0 }, g);
      pulse.classList.add('pipeline-pulse');
      pulse.dataset.from = String(xs[i] + gap);
      pulse.dataset.to = String(xs[i + 1] - gap);
      pulse.dataset.index = String(i);
    }
    xs.forEach((x, i) => {
      svgEl('circle', { cx: x, cy: 54, r, fill: 'var(--raised)', stroke: 'var(--border)', 'stroke-width': 1 }, g);
      const n = svgEl('text', { x, y: 58, 'text-anchor': 'middle', fill: 'var(--chart-1)', 'font-size': 13, 'font-family': 'IBM Plex Mono, monospace' }, g);
      n.textContent = String(i + 1);
      const t = svgEl('text', { x, y: 98, 'text-anchor': 'middle', fill: 'var(--text)', 'font-size': 12 }, g);
      t.textContent = labels[i];
    });
    const w = o.workflows || {}, h = o.webhooks || {};
    $('#pipelineFoot').textContent = `${w.runs || 0} recorded runs · ${w.active || 0} active workflows · ${h.deliveries || 0} webhook deliveries. Pulses show a certificate moving through the lifecycle.`;
  }

  function renderEventFeed(events) {
    const box = $('#eventFeed');
    if (!events.length) { box.innerHTML = '<p class="empty-line">Waiting for the first event.</p>'; return; }
    box.innerHTML = events.slice(0, 6).reverse().map(e => eventRow(e)).join('');
  }
  function eventRow(e) {
    return `<div class="event-row"><span class="event-time">${esc(shortTime(e.created_at))}</span><span class="event-name">${esc(e.event)}</span><span class="event-source">${esc(e.source || '')}</span></div>`;
  }

  function renderExpiryTable(rows) {
    const tbody = $('#expiryTable tbody');
    if (!rows.length) { tbody.innerHTML = '<tr><td colspan="5" class="table-empty">No certificates yet. Issue one to get started.</td></tr>'; return; }
    tbody.innerHTML = rows.slice(0, 5).map(r => `<tr>
      <td class="domain">${esc((r.domains || [])[0] || '—')}<span class="sub">${esc((r.domains || []).slice(1).join(', '))}</span></td>
      <td>—</td><td>${esc(fmtTime(r.end_time))}</td><td class="num">${r.days_left}</td>
      <td>${statePill(r.days_left < 0 ? 'expired' : r.days_left <= 30 ? 'expiring' : 'valid')}</td></tr>`).join('');
  }

  // ---- view renderers -----------------------------------------------------
  function renderCertificates() {
    $('#certCount').textContent = `${S.certs.length} certificates`;
    const tbody = $('#certTable tbody');
    if (!S.certs.length) { tbody.innerHTML = '<tr><td colspan="7" class="table-empty">No certificates match. Import a PEM or issue a new one.</td></tr>'; return; }
    tbody.innerHTML = S.certs.map(c => `<tr>
      <td class="domain">${esc(c.domains?.[0] || '—')}<span class="sub">${esc((c.domains || []).slice(1, 3).join(', '))}</span></td>
      <td>${esc(c.issuer || '—')}</td><td>${esc(fmtTime(c.end_time))}</td>
      <td class="num">${c.days_left}</td><td>${esc(c.source || '—')}</td><td>${statePill(c.status)}</td>
      <td class="actions"><a class="mini-button" href="/api/v1/certificates/${c.id}/export?format=zip">Export</a>
      <button class="mini-button" data-cert-inspect="${c.id}">Inspect</button>
      <button class="mini-button" data-cert-delete="${c.id}">Delete</button></td></tr>`).join('');
  }

  function renderWorkflows() {
    $('#wfCount').textContent = `${S.workflows.length} defined`;
    $('#workflowList').innerHTML = S.workflows.length ? S.workflows.map(w => `<div class="stack-item">
      <div><h3>${esc(w.name)}</h3><p>${w.node_count} nodes · ${esc(w.exec_type === 'auto' ? (w.schedule || 'scheduled') : 'manual')} · ${w.active ? 'active' : 'paused'} · last: ${esc(w.last_run_status || 'never')}</p></div>
      <div class="item-actions"><button class="mini-button" data-wf-edit="${w.id}">Edit</button><button class="mini-button" data-wf-run="${w.id}">Run</button><button class="mini-button" data-wf-toggle="${w.id}" data-active="${w.active}">${w.active ? 'Pause' : 'Enable'}</button><button class="mini-button" data-wf-delete="${w.id}">Delete</button></div></div>`).join('')
      : '<p class="empty-line">No workflows. Build a pipeline to automate issue, deploy and notify.</p>';
    $('#runList').innerHTML = S.runs.length ? S.runs.map(r => `<div class="stack-item">
      <div><h3>${esc(r.workflow_name || `Workflow ${r.workflow_id}`)} ${statePill(r.status)}</h3><p>${esc(fmtTime(r.created_at))} · ${r.succeeded} succeeded / ${r.failed} failed · ${esc(r.exec_type)}</p></div>
      <div class="item-actions"><button class="mini-button" data-run-log="${r.id}">Log</button></div></div>`).join('')
      : '<p class="empty-line">No runs recorded yet.</p>';
  }

  function renderMonitors() {
    const tbody = $('#monitorTable tbody');
    if (!S.monitors.length) { tbody.innerHTML = '<tr><td colspan="7" class="table-empty">No monitors. Add a domain to watch its live certificate.</td></tr>'; return; }
    tbody.innerHTML = S.monitors.map(m => `<tr>
      <td class="domain">${esc(m.name)}</td><td>${mono(m.target)}</td><td>${esc(m.monitor_type)}</td>
      <td class="num">${m.cycle} min</td><td>${esc(fmtTime(m.last_time))}</td>
      <td>${m.valid === -1 ? statePill('fail') : m.valid === 1 ? statePill('success') : '<span class="pill pill-neutral">Pending</span>'}</td>
      <td class="actions"><button class="mini-button" data-mon-check="${m.id}">Check</button><button class="mini-button" data-mon-delete="${m.id}">Delete</button></td></tr>`).join('');
  }

  function renderWebhooks(stats) {
    const s = stats || (S.overview?.webhooks || {});
    const cells = [['Subscriptions', s.subscriptions || 0], ['Deliveries', s.deliveries || 0],
      ['Success rate', `${s.success_rate ?? 0}%`], ['Pending retry', s.pending_retry || 0]];
    $('#hookStats').innerHTML = cells.map(([l, v]) => `<div class="stat-cell"><span class="stat-value">${esc(v)}</span><span class="stat-label">${esc(l)}</span></div>`).join('');
    $('#hookCount').textContent = `${S.hooks.length} subscriptions`;
    $('#hookList').innerHTML = S.hooks.length ? S.hooks.map(h => `<div class="stack-item">
      <div><h3>${esc(h.name)} ${h.active ? statePill('success') : '<span class="pill pill-neutral">Paused</span>'}</h3>
      <p>${esc(h.url)}<br>${esc((h.events || []).join(', ') || 'all events')} · ${h.method} · ${h.max_attempts} attempts · ${h.secret ? 'signed' : 'unsigned'}</p></div>
      <div class="item-actions"><button class="mini-button" data-hook-test="${h.id}">Test</button><button class="mini-button" data-hook-edit="${h.id}">Edit</button><button class="mini-button" data-hook-delete="${h.id}">Delete</button></div></div>`).join('')
      : '<p class="empty-line">No subscriptions. Create one to send lifecycle events anywhere.</p>';
    $('#deliveryList').innerHTML = S.deliveries.length ? S.deliveries.map(d => `<div class="stack-item">
      <div><h3>${esc(d.event)} ${d.success ? statePill('success') : statePill('fail')}</h3>
      <p>${esc(d.subscription_name)} · HTTP ${d.status_code || '—'} · ${d.attempts} attempt(s) · ${esc(fmtTime(d.created_at))}${d.error ? `<br>${esc(d.error)}` : ''}</p></div>
      <div class="item-actions">${d.success ? '' : `<button class="mini-button" data-del-replay="${d.id}">Replay</button>`}</div></div>`).join('')
      : '<p class="empty-line">No deliveries yet. Events appear here once a subscription fires.</p>';
  }

  function renderEventViews() {
    const catalog = (S.catalog?.events || []);
    $('#eventCatalog').innerHTML = catalog.map(e => `<span class="event-tag" title="${esc(e.detail)}">${esc(e.id)}</span>`).join('');
    $('#allEvents').innerHTML = S.events.length ? S.events.map(e => `<div class="stack-item">
      <div><h3>${mono(e.event)}</h3><p>${esc(e.source)} · ${esc(fmtTime(e.created_at))} · ${mono(e.id)}</p></div></div>`).join('')
      : '<p class="empty-line">No events recorded yet.</p>';
  }

  function renderCredentials() {
    const tbody = $('#accessTable tbody');
    if (!S.accesses.length) { tbody.innerHTML = '<tr><td colspan="5" class="table-empty">No credentials. Add a DNS or host provider key.</td></tr>'; return; }
    const summary = (a) => {
      // `mode`/`endpoint` are switches, not credentials worth listing.
      const control = new Set(['mode', 'endpoint', 'ignore_ssl']);
      const keys = Object.keys(a.config || {}).filter(k => !control.has(k) && !(a.config[k] === '' || a.config[k] === null));
      if (!keys.length) return 'no fields set';
      return keys.map(k => (a.config[k] === '******' ? `${k} ••••` : k)).join(', ');
    };
    tbody.innerHTML = S.accesses.map(a => `<tr>
      <td class="domain">${esc(a.name)}</td><td>${mono(a.provider)}</td><td>${esc(a.kind)}</td>
      <td><span class="sub-inline">${esc(summary(a))}</span></td>
      <td class="actions"><button class="mini-button" data-access-test="${a.id}">Test</button><button class="mini-button" data-access-edit="${a.id}">Edit</button><button class="mini-button" data-access-delete="${a.id}">Delete</button></td></tr>`).join('');
  }

  function renderCapabilityStrip() {
    if (!S.catalog) return;
    const c = S.catalog.counts || {};
    const cells = [['DNS providers', c.dns_providers], ['Deploy targets', c.deploy_targets],
      ['Certificate authorities', c.certificate_authorities], ['Event types', c.events]];
    $('#capabilityStrip').innerHTML = cells.map(([l, v]) => `<div class="stat-cell"><span class="stat-value">${v ?? '—'}</span><span class="stat-label">${l}</span></div>`).join('');
  }

  function renderPrivateCa() {
    $('#caCount').textContent = `${S.cas.length} authorities`;
    $('#leafCount').textContent = `${S.leaves.length} leaves`;
    $('#caList').innerHTML = S.cas.length ? S.cas.map(c => `<div class="stack-item"><div>
      <h3>${esc(c.name)} ${c.is_root ? '<span class="pill pill-neutral">Root</span>' : '<span class="pill pill-ok">Intermediate</span>'}</h3>
      <p>${esc(c.cn)} · ${esc(c.algorithm.toUpperCase())} · until ${esc(fmtTime(c.not_after))}</p></div>
      <div class="item-actions"><a class="mini-button" href="/api/v1/ca/${c.id}/download">Download</a><button class="mini-button" data-ca-delete="${c.id}">Delete</button></div></div>`).join('')
      : '<p class="empty-line">No authorities. Bootstrap a root, intermediate and leaf in one step.</p>';
    $('#leafList').innerHTML = S.leaves.length ? S.leaves.map(l => `<div class="stack-item"><div>
      <h3>${esc(l.cn)} ${statePill(l.status === 'expired' ? 'expired' : 'valid')}</h3>
      <p>CA ${l.ca_id} · ${l.days_left} days left · ${esc(fmtTime(l.not_after))}</p></div>
      <div class="item-actions"><a class="mini-button" href="/api/v1/leaves/${l.id}/download">Download</a><button class="mini-button" data-leaf-delete="${l.id}">Delete</button></div></div>`).join('')
      : '<p class="empty-line">No leaf certificates issued.</p>';
  }

  function renderPlugins() {
    $('#pluginCount').textContent = `${S.plugins.length} registered`;
    $('#pluginList').innerHTML = S.plugins.length ? S.plugins.map(p => `<div class="stack-item"><div>
      <h3>${esc(p.name)} ${p.enabled ? statePill('success') : '<span class="pill pill-neutral">Disabled</span>'}</h3>
      <p>${esc(p.id)} · v${esc(p.version)} · protocol ${p.protocol} · ${esc(p.status)}</p></div>
      <div class="item-actions"><button class="mini-button" data-plugin-toggle="${esc(p.id)}" data-enabled="${p.enabled}">${p.enabled ? 'Disable' : 'Enable'}</button></div></div>`).join('')
      : '<p class="empty-line">No plugins discovered. Place a plugin.json or metadata.json in the plugin directory and scan.</p>';
  }

  function renderApiView() {
    $('#endpointCount').textContent = `${S.endpoints.length} endpoints`;
    $('#endpointList').innerHTML = S.endpoints.map(e => {
      const [m, ...rest] = e.split(' ');
      return `<div class="code-line"><b>${esc(m)}</b><span>${esc(rest.join(' '))}</span></div>`;
    }).join('');
    const c = S.catalog?.counts || {};
    const tools = [
      ['fleet_overview', 'Read the whole fleet and get prioritised next actions'],
      ['issue_and_deploy', 'Issue and deploy a certificate in one call'],
      ['renew_expiring', 'Renew everything inside the renewal window'],
      ['inspect_certificate', 'Validity, chain, fingerprint and deployment history'],
      ['deploy_certificate', 'Deploy a stored certificate to many targets'],
      ['create_certificate_pipeline', 'Build a complete scheduled workflow'],
      ['run_workflow', 'Execute a workflow and summarise every node'],
      ['monitor_domain', 'Add live TLS monitoring with alert channels'],
      ['configure_webhook', 'Create signed, filtered, retrying subscriptions'],
      ['delivery_health', 'Delivery statistics and replay'],
      ['diagnose_domain', 'End-to-end diagnosis of a domain'],
      ['list_capabilities', 'Every CA, provider, target and event'],
      ['private_ca_bootstrap', 'Root, intermediate and leaf in one call'],
      ['security_audit', 'Expired, weak and unmonitored certificates'],
      ['rotate_credentials', 'Update a credential and test it'],
    ];
    S.tools = tools;
    $('#mcpToolCount').textContent = `${tools.length} coarse tools · ${c.rest_endpoints || S.endpoints.length} REST endpoints`;
    $('#mcpTools').innerHTML = tools.map(([n, d]) => `<div class="stack-item"><div><h3>${mono(n)}</h3><p>${esc(d)}</p></div></div>`).join('');
    $('#mcpSnippet').textContent = `// Connect any MCP client to the ssld streamable HTTP endpoint\n{\n  "mcpServers": {\n    "ssld": {\n      "url": "http://${location.host}/mcp",\n      "transport": "streamable-http"\n    }\n  }\n}\n\n// Or call the coarse tools directly\ncurl -X POST http://${location.host}/mcp \\\n  -H 'Content-Type: application/json' \\\n  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fleet_overview","arguments":{}}}'\n\n// Subscribe every certificate event\ncurl -X POST http://${location.host}/api/v1/webhooks \\\n  -H 'Content-Type: application/json' \\\n  -d '{"name":"ops","url":"https://ops.example/hook","events":["cert.*"],"secret":"change-me"}'`;
  }

  function renderChannels() {
    const kinds = S.catalog?.notification_channels || [];
    const enabled = S.channels.filter(c => c.enabled).length;
    const cells = [
      ['Channels', S.channels.length], ['Enabled', enabled],
      ['Paused', S.channels.length - enabled], ['Kinds available', kinds.length || 5],
    ];
    $('#channelStats').innerHTML = cells.map(([l, v]) =>
      `<div class="stat-cell"><span class="stat-value">${esc(v)}</span><span class="stat-label">${esc(l)}</span></div>`).join('');
    $('#channelCount').textContent = `${S.channels.length} configured`;
    const nav = $('#navChannelCount');
    if (nav) nav.textContent = S.channels.length ? String(S.channels.length) : '';
    $('#channelList').innerHTML = S.channels.length ? S.channels.map(c => `<div class="stack-item">
      <div><h3>${esc(c.name)} <span class="pill pill-neutral">${esc(c.kind_name || c.kind)}</span> ${c.enabled ? statePill('success') : '<span class="pill pill-neutral">Paused</span>'}</h3>
      <p class="mono-ref">${esc(c.summary || '')}</p></div>
      <div class="item-actions">
        <button class="mini-button" data-chan-test="${c.id}">Test</button>
        <button class="mini-button" data-chan-edit="${c.id}">Edit</button>
        <button class="mini-button" data-chan-toggle="${c.id}" data-enabled="${c.enabled}">${c.enabled ? 'Pause' : 'Enable'}</button>
        <button class="mini-button" data-chan-delete="${c.id}">Delete</button>
      </div></div>`).join('')
      : '<p class="empty-line">No channels yet. Add one so a workflow can report success or failure.</p>';
  }

  // Fields come from the catalog, so the form, the API and the sender always
  // agree on what a channel needs.
  const channelKind = (id) => (S.catalog?.notification_channels || []).find(k => k.id === id);
  function channelConfigFields(kindId, config) {
    const kind = channelKind(kindId);
    const cfg = config || {};
    if (!kind) return '<p class="field-note span-2">Channel definitions have not loaded yet. Reload the console.</p>';
    const template = kind.fields.some(f => f.key === 'data');
    const fields = kind.fields.map(f => {
      const value = cfg[f.key] !== undefined && cfg[f.key] !== null ? String(cfg[f.key]) : (f.default || '');
      const hint = f.hint ? `<span class="field-hint">${esc(f.hint)}</span>` : '';
      const wide = f.input === 'json' || f.input === 'textarea' || ['url', 'webhook', 'data', 'headers'].includes(f.key) ? ' span-2' : '';
      if (f.input === 'bool') {
        const on = value === '1' || value === 'true' || value === '******';
        return `<div class="form-field${wide}"><label class="check-item"><input type="checkbox" data-chan-field="${esc(f.key)}" ${on ? 'checked' : ''}>${esc(f.label)}</label>${hint}</div>`;
      }
      if (f.input === 'select') {
        const opts = (f.options || []).map(o => `<option value="${esc(o)}" ${value === o ? 'selected' : ''}>${esc(o)}</option>`).join('');
        return `<div class="form-field${wide}"><label>${esc(f.label)}</label><select data-chan-field="${esc(f.key)}">${opts}</select>${hint}</div>`;
      }
      if (f.input === 'json' || f.input === 'textarea') {
        return `<div class="form-field${wide}"><label>${esc(f.label)}</label><textarea data-chan-field="${esc(f.key)}" rows="4">${esc(value)}</textarea>${hint}</div>`;
      }
      const type = f.secret ? 'password' : f.input === 'number' ? 'number' : 'text';
      return `<div class="form-field${wide}"><label>${esc(f.label)}</label><input data-chan-field="${esc(f.key)}" type="${type}" value="${esc(value)}" autocomplete="off">${hint}</div>`;
    }).join('');
    return fields + (template
      ? '<p class="field-note span-2">The body template accepts <span class="mono-ref">__subject__ __body__ __workflow__ __status__ __cert_domains__ __timestamp__</span>.</p>'
      : '');
  }

  function collectChannelConfig() {
    const config = {};
    $$('#chanFields [data-chan-field]').forEach(el => {
      config[el.dataset.chanField] = el.type === 'checkbox' ? (el.checked ? '1' : '0') : el.value.trim();
    });
    return config;
  }

  function channelModal(existing) {
    const kinds = S.catalog?.notification_channels || [];
    if (!kinds.length) { toast('Channel definitions are still loading', true); return; }
    const current = existing ? existing.kind : kinds[0].id;
    const html = `<div class="form-grid">
      <div class="form-field"><label>Name</label>
        <input name="name" id="chanName" value="${esc(existing?.name || '')}" placeholder="Ops mail" autocomplete="off"></div>
      <div class="form-field"><label>Channel</label>
        <select name="kind" id="chanKind">${kinds.map(k => `<option value="${esc(k.id)}" ${k.id === current ? 'selected' : ''}>${esc(k.name)}</option>`).join('')}</select></div>
      <div class="span-2"><div class="form-grid" id="chanFields">${channelConfigFields(current, existing?.config)}</div></div>
    </div>`;
    openModal(existing ? 'Edit notification channel' : 'New notification channel', html, async (v) => {
      const kind = $('#chanKind').value;
      const name = v.name.trim();
      if (!name) throw new Error('Name is required');
      const config = collectChannelConfig();
      const body = { name, kind, config };
      if (existing) await put(`/api/v1/channels/${existing.id}`, body);
      else await post('/api/v1/channels', body);
      toast(`${name} ${existing ? 'updated' : 'created'}`);
    }, {
      wide: true, submitLabel: existing ? 'Save channel' : 'Create channel',
      testLabel: 'Send test',
      onTest: async () => {
        const kind = $('#chanKind').value;
        await post('/api/v1/channels/test', { name: $('#chanName').value.trim() || 'draft', kind, config: collectChannelConfig() });
        return 'Test message accepted by the channel';
      },
    });
    $('#chanKind').addEventListener('change', (e) => {
      $('#chanFields').innerHTML = channelConfigFields(e.target.value, existing && existing.kind === e.target.value ? existing.config : {});
    });
  }

  function renderSettings() {
    const keys = [
      ['theme', 'Theme', 'system, light or dark', ['system', 'light', 'dark']],
      ['language', 'Language', 'Interface language', ['en', 'zh']],
      ['renew_before_days', 'Renewal window', 'Days before expiry to trigger renewal'],
      ['default_ca', 'Default CA', 'letsencrypt, zerossl, google, buypass, sslcom'],
      ['default_algorithm', 'Key algorithm', 'RSA2048, RSA4096, EC256, EC384'],
      ['ari_enabled', 'ARI renewals', 'Use RFC 9773 renewal hints when available', ['0', '1']],
      ['webhook_enabled', 'Webhook delivery', 'Global switch for event delivery', ['0', '1']],
      ['mcp_enabled', 'MCP endpoint', 'Expose coarse tools to agents', ['0', '1']],
      ['plugin_dir', 'Plugin directory', 'Where module and deploy plugins live'],
      ['timeout', 'Session timeout', 'Seconds of idle time before logout'],
      ['secure', 'Secure entry', 'Secret path required before the console'],
      ['api_key', 'Open API key', 'Set to require signed API calls'],
    ];
    $('#settingsGrid').innerHTML = keys.map(([k, label, hint, options]) => {
      const val = S.settings[k] ?? '';
      const input = options
        ? `<select data-setting="${k}">${options.map(o => `<option value="${esc(o)}" ${String(val) === o ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select>`
        : `<input data-setting="${k}" value="${esc(val)}" autocomplete="off">`;
      return `<div class="setting-row"><label>${esc(label)}<span class="hint">${esc(hint)}</span></label>${input}</div>`;
    }).join('');
  }

  // ---- credentials --------------------------------------------------------
  // Every provider in the catalog declares its own field list, so the form is
  // generated from that list instead of asking the operator to hand-write JSON.
  const FIELD_META = {
    host: { label: 'Host', placeholder: '10.0.0.12 or srv.example.com' },
    port: { label: 'Port', placeholder: '22' },
    user: { label: 'Username', placeholder: 'root' },
    username: { label: 'Username' },
    password: { label: 'Password', secret: true },
    key: { label: 'Private key', textarea: true, span: true, hint: 'Paste the PEM contents. Leave empty to use the SSH agent of the ssld process.' },
    url: { label: 'Endpoint URL', placeholder: 'https://panel.example.com', span: true },
    api_key: { label: 'API key', secret: true },
    api_secret: { label: 'API secret', secret: true },
    api_token: { label: 'API token', secret: true },
    api_user: { label: 'API user' },
    access_key: { label: 'Access key', secret: true },
    secret_key: { label: 'Secret key', secret: true },
    access_key_id: { label: 'Access key ID' },
    access_key_secret: { label: 'Access key secret', secret: true },
    secret_access_key: { label: 'Secret access key', secret: true },
    secret_id: { label: 'Secret ID' },
    tenant_id: { label: 'Tenant ID' },
    client_id: { label: 'Client ID' },
    client_secret: { label: 'Client secret', secret: true },
    region: { label: 'Region', placeholder: 'us-east-1' },
    environment: { label: 'Environment', placeholder: 'AzureCloud' },
    base_url: { label: 'Base URL', span: true },
    account_id: { label: 'Account ID' },
    auth_id: { label: 'Auth ID' },
    auth_password: { label: 'Auth password', secret: true },
    email: { label: 'Account email' },
    method: { label: 'HTTP method', options: ['POST', 'PUT', 'GET'] },
    headers: { label: 'Headers', kv: true, span: true, hint: 'One per line, for example Authorization: Bearer abc' },
    data: { label: 'Request body', textarea: true, span: true, hint: 'Template with __domain__, __value__ and __keyAuth__' },
    ignore_ssl: { label: 'TLS verification', check: true, checkLabel: 'Skip TLS verification for this endpoint' },
    version: { label: 'API version', placeholder: 'v2' },
    server_url: { label: 'Server URL', span: true },
    credentials: { label: 'acme-dns account', textarea: true, span: true, hint: 'JSON returned when the acme-dns account was registered' },
    key_length: { label: 'Key length' },
    test_domain: { label: 'Test domain', placeholder: 'shop.example.com', hint: 'Optional. The test writes one TXT record here, reads it back and deletes it.' },
    zone: { label: 'Zone', placeholder: 'example.com', hint: 'Optional. Only needed when the zone differs from the domain suffix, or the account holds several.' },
    zone_id: { label: 'Zone ID', hint: 'Optional. Skips zone discovery entirely.' },
  };
  const humanize = (key) => key.replace(/_/g, ' ').replace(/^\w/, c => c.toUpperCase());

  function providerEntry(kind, id) {
    const list = (kind === 'dns' ? S.catalog?.dns_providers : S.catalog?.host_providers) || [];
    return list.find(p => p.id === id);
  }

  function credInput(key, value) {
    const m = FIELD_META[key] || {};
    const label = m.label || humanize(key);
    const hint = m.hint ? `<span class="field-hint">${esc(m.hint)}</span>` : '';
    const span = m.span ? ' span-2' : '';
    if (m.check) {
      const on = value === true || value === 1 || value === '1' || value === 'true';
      return `<div class="form-field span-2"><label class="check-line"><input type="checkbox" data-field="${esc(key)}" data-kind="bool" ${on ? 'checked' : ''}> ${esc(m.checkLabel || label)}</label></div>`;
    }
    let input;
    if (m.kv) {
      const text = value && typeof value === 'object'
        ? Object.entries(value).map(([k, v]) => `${k}: ${v}`).join('\n') : String(value || '');
      input = `<textarea data-field="${esc(key)}" data-kind="kv" rows="3">${esc(text)}</textarea>`;
    } else if (m.textarea) {
      input = `<textarea data-field="${esc(key)}" data-kind="text" rows="4">${esc(typeof value === 'string' ? value : '')}</textarea>`;
    } else if (m.options) {
      input = `<select data-field="${esc(key)}" data-kind="text">${m.options.map(o => `<option ${String(value) === o ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select>`;
    } else {
      input = `<input data-field="${esc(key)}" data-kind="text" type="${m.secret ? 'password' : 'text'}"
        value="${esc(value ?? '')}" placeholder="${esc(m.placeholder || '')}" autocomplete="off" spellcheck="false">`;
    }
    return `<div class="form-field${span}"><label>${esc(label)}</label>${input}${hint}</div>`;
  }

  function sshFields(config) {
    const mode = config.mode === 'password' ? 'password'
      : config.mode === 'key' ? 'key'
        : (config.password && !config.key ? 'password' : 'key');
    return `
      <div class="form-field"><label>Host</label><input data-field="host" data-kind="text" value="${esc(config.host || '')}" placeholder="10.0.0.12 or srv.example.com" autocomplete="off"></div>
      <div class="form-field"><label>Port</label><input data-field="port" data-kind="text" value="${esc(config.port || '22')}" placeholder="22" autocomplete="off"></div>
      <div class="form-field"><label>Username</label><input data-field="user" data-kind="text" value="${esc(config.user || 'root')}" placeholder="root" autocomplete="off"></div>
      <div class="form-field"><label>Authentication</label><select id="sshMode">
        <option value="key" ${mode === 'key' ? 'selected' : ''}>Private key</option>
        <option value="password" ${mode === 'password' ? 'selected' : ''}>Username and password</option>
      </select></div>
      <div class="form-field span-2" data-auth-block="key">
        <label>Private key</label>
        <textarea data-field="key" data-kind="text" data-auth="key" rows="5" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----">${esc(typeof config.key === 'string' ? config.key : '')}</textarea>
        <span class="field-hint">PEM contents. Used with IdentitiesOnly so it never falls back to the agent.</span>
      </div>
      <div class="form-field span-2" data-auth-block="password">
        <label>Password</label>
        <input data-field="password" data-kind="text" data-auth="password" type="password" value="${esc(typeof config.password === 'string' ? config.password : '')}" autocomplete="new-password">
        <span class="field-hint">Needs the sshpass binary on the host running ssld.</span>
      </div>
      <div class="form-field span-2"><span class="field-hint">Store a key, a password, or both. Both are accepted; the active method is what gets used.</span></div>`;
  }

  // Cloudflare accepts two unrelated credential shapes. Sending a token with an
  // account email makes Cloudflare treat it as a Global API key and reject it,
  // so the form asks which one is being used instead of guessing.
  // Tokens are the only method offered. Both account-owned and user-owned
  // tokens work, while a Global API key cannot be scoped to a single zone and
  // is rejected outright when it travels alongside a token.
  function cloudflareFields(config) {
    const cfg = config || {};
    const legacy = cfg.mode === 'global_key' || (!cfg.mode && cfg.email);
    return `
      <div class="form-field span-2">
        <label>API token</label>
        <input data-field="api_key" data-kind="text" type="password" value="${esc(cfg.api_key || '')}" autocomplete="off" spellcheck="false">
        <span class="field-hint">Account-owned and user-owned tokens both work. Needs Zone:Read and Zone:DNS:Edit on the zone you issue for.</span>
      </div>
      ${legacy ? '<p class="field-note span-2">This credential was saved with a Global API key. Paste an API token above to switch — saving drops the email field, since Global keys cannot be limited to one zone.</p>' : ''}`;
  }

  function credFieldsHtml(kind, provider, config) {
    const entry = providerEntry(kind, provider);
    if (!entry) return '<p class="field-note">Pick a provider to see the fields it needs.</p>';
    if (provider === 'localhost') return '<p class="field-note">Writing to the local filesystem needs no credentials.</p>';
    if (provider === 'ssh') return sshFields(config || {});
    const keys = String(entry.detail || '').split(',').map(s => s.trim()).filter(Boolean);
    if (!keys.length) return '<p class="field-note">This provider needs no credentials beyond the account it runs under.</p>';
    if (provider === 'cloudflare') return cloudflareFields(config || {}) + dnsExtras(config, provider);
    const own = keys.map(k => credInput(k, (config || {})[k])).join('');
    if (kind !== 'dns') return own;
    return own + dnsExtras(config, provider);
  }

  // Optional fields every DNS provider shares: a domain to exercise the write
  // path against, and — only where it is honoured — a zone override.
  function dnsExtras(config, provider) {
    const entry = providerEntry('dns', provider);
    const honoursZone = provider === 'cloudflare' || (entry && entry.support === 'signed');
    return `
      <p class="field-note span-2">Optional — how the credential test behaves</p>
      ${credInput('test_domain', (config || {}).test_domain)}
      ${honoursZone ? credInput('zone', (config || {}).zone) : ''}`;
  }

  function syncSshMode() {
    const mode = $('#sshMode')?.value;
    if (mode) {
      $$('#credFields [data-auth-block]').forEach(el => { el.hidden = el.dataset.authBlock !== mode; });
      return;
    }
  }

  function collectCredConfig() {
    const cfg = {};
    $$('#credFields [data-field]').forEach(el => {
      const block = el.closest('[data-auth-block]');
      if (block && block.hidden) return;               // inactive auth method
      const key = el.dataset.field;
      if (el.dataset.kind === 'bool') cfg[key] = el.checked;
      else if (el.dataset.kind === 'kv') {
        const obj = {};
        el.value.split('\n').map(l => l.trim()).filter(Boolean).forEach(line => {
          const i = line.indexOf(':');
          if (i > 0) obj[line.slice(0, i).trim()] = line.slice(i + 1).trim();
        });
        if (Object.keys(obj).length) cfg[key] = obj;
      } else {
        const v = el.value;
        if (v === '******') cfg[key] = '******';
        else if (v !== '') cfg[key] = v;
      }
    });
    const mode = $('#sshMode')?.value;
    if (mode) {
      cfg.mode = mode;
      if (mode === 'password') delete cfg.key;
      else delete cfg.password;
    }
    // Cloudflare is token-only in the UI. Normalise on save so a legacy email
    // field can never make Cloudflare read the request as a Global API key.
    if ($('#credProvider')?.value === 'cloudflare') {
      cfg.mode = 'token';
      delete cfg.email;
    }
    return cfg;
  }

  async function accessModal(existing) {
    let current = existing || null;
    const kindOf = current?.kind || 'dns';
    const html = `<div class="form-grid">
      <div class="form-field"><label>Name</label><input id="credName" value="${esc(current?.name || '')}" placeholder="Production DNS" autocomplete="off"></div>
      <div class="form-field"><label>Kind</label><select id="credKind">
        <option value="dns" ${kindOf === 'dns' ? 'selected' : ''}>DNS provider</option>
        <option value="host" ${kindOf === 'host' ? 'selected' : ''}>Host and deploy target</option>
      </select></div>
      <div class="form-field span-2"><label>Provider</label><select id="credProvider"></select>
        <span class="field-hint" id="credProviderHint"></span></div>
      <div class="form-grid span-2" id="credFields"></div>
    </div>`;

    const save = async () => {
      const name = $('#credName').value.trim();
      if (!name) throw new Error('Name is required');
      const body = { name, kind: $('#credKind').value, provider: $('#credProvider').value, config: collectCredConfig() };
      if (current) { await put(`/api/v1/accesses/${current.id}`, body); toast('Credential saved'); }
      else { current = await post('/api/v1/accesses', body); toast('Credential created'); }
      return current;
    };

    openModal(existing ? 'Edit credential' : 'Add credential', html, async () => {
      await save();
      await refresh(true); await loadViewData('credentials');
    }, {
      wide: true, submitLabel: existing ? 'Save' : 'Create',
      testLabel: 'Save and test',
      onTest: async () => {
        const a = await save();
        const r = await post(`/api/v1/accesses/${a.id}/test`);
        const detail = r.detail || {};
        if (detail.summary) return `${a.provider}: ${detail.summary}`;
        const summary = detail.reachable === false ? 'provider not reachable'
          : detail.auth ? `reachable, ${detail.auth} auth` : 'provider reachable';
        return `${a.provider}: ${summary}${detail.output ? ` (${String(detail.output).trim()})` : ''}`;
      },
    });

    // Providers whose authentication this build cannot produce are kept out of
    // the picker instead of being offered and then failing at issuance. An
    // existing credential that already uses one still shows, with its reason.
    const usable = (list) => list.filter(p => p.support !== 'unsupported'
      || (current && current.kind === $('#credKind').value && current.provider === p.id));

    const renderProviders = () => {
      const kind = $('#credKind').value;
      const list = usable((kind === 'dns' ? S.catalog?.dns_providers : S.catalog?.host_providers) || []);
      const sel = $('#credProvider');
      sel.innerHTML = list.map(p => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('');
      if (current && current.kind === kind && list.some(p => p.id === current.provider)) sel.value = current.provider;
      renderFields();
    };
    const renderFields = () => {
      const kind = $('#credKind').value, provider = $('#credProvider').value;
      const cfg = current && current.kind === kind && current.provider === provider ? current.config : {};
      $('#credFields').innerHTML = credFieldsHtml(kind, provider, cfg);
      const entry = providerEntry(kind, provider);
      const count = String((entry && entry.detail) || '').split(',').filter(Boolean).length;
      $('#credProviderHint').textContent = entry && entry.support === 'unsupported'
        ? `${entry.name} · ${entry.note || 'not supported by this build'} — use the custom webhook DNS adapter instead`
        : provider === 'ssh'
          ? 'Unlocks password and private key authentication, plus optional pre and post deploy commands.'
          : provider === 'cloudflare'
            ? 'Cloudflare · a single API token, scoped to the zones it should manage'
            : entry ? `${entry.name} · ${count} field${count === 1 ? '' : 's'}` : '';
      syncSshMode();
    };
    $('#credKind').addEventListener('change', renderProviders);
    $('#credProvider').addEventListener('change', renderFields);
    $('#credFields').addEventListener('change', (ev) => {
      if (ev.target.id === 'sshMode') syncSshMode();
    });
    renderProviders();
  }

  function wireChips(list, entry, hidden) {
    const values = [];
    const render = () => {
      list.innerHTML = values.map((v, i) => `<span class="chip">${esc(v)}<button type="button" class="chip-x" data-chip="${i}" aria-label="Remove ${esc(v)}">×</button></span>`).join('');
      hidden.value = values.join(' ');
    };
    const commit = (raw) => {
      raw.split(/[\s,]+/).map(s => s.trim()).filter(Boolean).forEach(v => {
        const clean = v.toLowerCase().replace(/^https?:\/\//, '').replace(/\/$/, '');
        if (clean && !values.includes(clean)) values.push(clean);
      });
      entry.value = '';
      render();
    };
    entry.addEventListener('keydown', (e) => {
      if (e.key === ' ' || e.key === 'Enter' || e.key === ',') { e.preventDefault(); commit(entry.value); }
      else if (e.key === 'Backspace' && !entry.value && values.length) { values.pop(); render(); }
    });
    entry.addEventListener('blur', () => { if (entry.value.trim()) commit(entry.value); });
    entry.addEventListener('input', () => { if (/[\s,]/.test(entry.value)) commit(entry.value); });
    list.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-chip]');
      if (!btn) return;
      values.splice(Number(btn.dataset.chip), 1); render();
    });
    $('#chipField')?.addEventListener('click', (e) => { if (e.target.id === 'chipField') entry.focus(); });
    render();
  }

  // ---- workflow editor -----------------------------------------------------
  const E = { open: false, wf: null, chain: [], sel: null, chains: {}, isNew: false };
  const NODE_LABEL = {
    start: 'Start', end: 'End', default: 'Placeholder', branch: 'Parallel branch', condition: 'Branch',
    execute_result_branch: 'Result branch', execute_result_condition: 'Result condition',
    apply: 'Apply certificate', deploy: 'Deploy certificate', upload: 'Use certificate',
    notify: 'Send notification', private_ca: 'Private CA leaf',
  };
  const nodeLabel = (type) => NODE_LABEL[type] || humanize(type);

  function seqId(prefix) { return `${prefix}-${Math.random().toString(36).slice(2, 8)}`; }

  function blankNode(type) {
    const config = {};
    if (type === 'apply') Object.assign(config, { domains: '', ca: '', provider_id: 0 });
    if (type === 'deploy') Object.assign(config, { provider: '', provider_id: 0, skip: 0 });
    if (type === 'notify') Object.assign(config, { subject: 'ssld certificate workflow', body: 'Certificate workflow finished.' });
    if (type === 'private_ca') Object.assign(config, { ca_id: 0, cn: '', valid_days: 365 });
    return { id: seqId('n'), type, name: nodeLabel(type), config, inputs: [], child_node: null, condition_nodes: [], validated: true };
  }

  function normalize(root) {
    const chain = [];
    let cur = root;
    while (cur) {
      const node = Object.assign({}, cur);
      node.child_node = null;
      node.branches = (cur.condition_nodes || []).map(t => normalize(t));
      delete node.condition_nodes;
      if (!node.id) node.id = seqId('n');
      if (!node.config || typeof node.config !== 'object') node.config = {};
      chain.push(node);
      cur = cur.child_node || null;
    }
    return chain;
  }

  function serialize(chain) {
    let next = null;
    for (let i = chain.length - 1; i >= 0; i--) {
      const src = chain[i];
      const node = Object.assign({}, src);
      delete node.branches;
      node.condition_nodes = (src.branches || []).map(b => serialize(b)).filter(Boolean);
      node.child_node = next;
      next = node;
    }
    return chain.length ? next : null;
  }

  function chainId(arr) {
    if (!arr.__cid) { arr.__cid = seqId('c'); E.chains[arr.__cid] = arr; }
    return arr.__cid;
  }

  function nodeSummary(node) {
    const c = node.config || {};
    switch (node.type) {
      case 'apply': return [c.cert_id ? `certificate #${c.cert_id}` : '', c.domains || 'no domains yet', c.ca, c.algorithm].filter(Boolean).join(' · ');
      case 'deploy': return [c.provider || 'no target', c.domain, c.skip ? 'idempotent' : ''].filter(Boolean).join(' · ');
      case 'notify': {
        const ids = Array.isArray(c.channels) ? c.channels : (c.provider_id ? [c.provider_id] : []);
        const names = ids.map(id => (S.channels || []).find(x => String(x.id) === String(id))?.name || `channel ${id}`);
        return [c.subject, names.length ? names.join(', ') : 'no channel yet'].filter(Boolean).join(' · ');
      }
      case 'upload': return c.cert_id ? `certificate ${c.cert_id}` : (c.domains || 'match from vault');
      case 'private_ca': return [c.cn || 'no common name', c.valid_days ? `${c.valid_days}d` : ''].filter(Boolean).join(' · ');
      case 'branch': return `${(node.branches || []).length} parallel branch(es)`;
      case 'start': return describeExecTime(execTimeOf());
      case 'end': return 'terminal node';
      default: return humanize(node.type);
    }
  }

  function renderPalette() {
    const types = ['apply', 'deploy', 'upload', 'notify', 'private_ca', 'branch'];
    $('#wfPalette').innerHTML = `
      <p class="palette-title">Add a node</p>
      ${types.map(t => `<button type="button" class="palette-item" data-add-node="${t}">
        <span class="wf-type wf-type-${t}">${esc(t.replace(/_/g, ' '))}</span>
        <span>${esc(nodeLabel(t))}</span></button>`).join('')}
      <p class="palette-note">Nodes are inserted after the selected one, otherwise just before End.</p>`;
  }

  function renderChain(chain, depth) {
    const cid = chainId(chain);
    const cards = chain.map((node, index) => {
      const selected = E.sel && E.sel.chain === chain && E.sel.index === index;
      const locked = node.type === 'start' || node.type === 'end';
      const branches = (node.branches || []).map((b, bi) => `
        <div class="wf-branch">
          <div class="wf-branch-head"><span>Branch ${bi + 1}</span>
            <button type="button" class="mini-button" data-del-branch="${bi}" data-owner="${index}">Remove</button></div>
          ${renderChain(b, depth + 1)}
        </div>`).join('');
      return `
      <div class="wf-node${selected ? ' is-selected' : ''}${locked ? ' is-locked' : ''}"
           data-chain="${cid}" data-index="${index}" draggable="${locked ? 'false' : 'true'}">
        <span class="wf-handle" aria-hidden="true">⋮⋮</span>
        <div class="wf-node-body">
          <span class="wf-type wf-type-${esc(node.type)}">${esc(node.type.replace(/_/g, ' '))}</span>
          <strong>${esc(node.name || nodeLabel(node.type))}</strong>
          <span class="wf-node-meta">${esc(nodeSummary(node))}</span>
        </div>
        <div class="wf-node-tools">
          <button type="button" data-move="-1" data-chain="${cid}" data-index="${index}" title="Move up">↑</button>
          <button type="button" data-move="1" data-chain="${cid}" data-index="${index}" title="Move down">↓</button>
          <button type="button" data-del-node="1" data-chain="${cid}" data-index="${index}" title="Delete" ${locked ? 'disabled' : ''}>×</button>
        </div>
      </div>
      ${node.type === 'branch' ? branches + `<button type="button" class="wf-add-branch" data-add-branch="${index}">+ Add parallel branch</button>` : ''}`;
    }).join('');
    return `<div class="wf-chain" data-depth="${depth}">${cards}</div>`;
  }

  function renderCanvas() {
    $('#wfCanvas').innerHTML = E.chain.length
      ? renderChain(E.chain, 0)
      : '<p class="empty-line">This workflow is empty. Add a node from the left.</p>';
  }

  function optionList(items, value) {
    return items.map(i => `<option value="${esc(i.value)}" ${String(value) === String(i.value) ? 'selected' : ''}>${esc(i.label)}</option>`).join('');
  }

  // ---- schedule -----------------------------------------------------------
  // Mirrors describe_schedule() in Rust so the inspector can preview the
  // sentence without a round trip.
  const WEEKDAY_NAMES = ['', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];
  const WEEKDAY_SHORT = ['', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const ordinal = (n) => {
    const suffix = [11, 12, 13].includes(n % 100) ? 'th' : ({ 1: 'st', 2: 'nd', 3: 'rd' }[n % 10] || 'th');
    return `${n}${suffix}`;
  };

  function execTimeOf() {
    const t = E.wf.exec_time || {};
    return {
      type: t.type || 'day', hour: Number(t.hour ?? 3), minute: Number(t.minute ?? 0),
      week: Number(t.week || 1), month: Number(t.month || 1),
      weekdays: Array.isArray(t.weekdays) ? t.weekdays.map(Number) : [],
      month_days: Array.isArray(t.month_days) ? t.month_days.map(Number) : [],
      interval_days: Number(t.interval_days || 0), anchor: t.anchor || '',
    };
  }
  function parseDayList(raw) {
    const out = [];
    String(raw || '').split(/[\s,]+/).forEach(tok => {
      const t = tok.trim().toLowerCase();
      if (!t) return;
      if (t === 'last') { if (!out.includes(0)) out.push(0); return; }
      const n = Number(t);
      if (Number.isInteger(n) && n >= 1 && n <= 31 && !out.includes(n)) out.push(n);
    });
    return out.sort((a, b) => (a === 0 ? 99 : a) - (b === 0 ? 99 : b));
  }
  const formatDayList = (days) => (days || []).map(d => (d === 0 ? 'last' : d)).join(', ');

  function describeExecTime(t) {
    const time = `${String(t.hour).padStart(2, '0')}:${String(t.minute).padStart(2, '0')} UTC`;
    let days;
    if (t.type === 'week') {
      const list = (t.weekdays && t.weekdays.length ? t.weekdays : [t.week]).slice().sort((a, b) => a - b);
      days = list.map(d => WEEKDAY_NAMES[d] || '').filter(Boolean).join(', ') || 'never';
    } else if (t.type === 'month') {
      const list = (t.month_days && t.month_days.length ? t.month_days : [t.month]).slice()
        .sort((a, b) => (a === 0 ? 99 : a) - (b === 0 ? 99 : b));
      days = list.map(d => (d === 0 ? 'last day' : ordinal(d))).join(', ') || 'never';
    } else {
      days = t.interval_days > 1 ? `every ${t.interval_days} days` : 'every day';
    }
    return `${days} at ${time}`;
  }

  function scheduleFields() {
    const t = execTimeOf();
    // The legacy single `week`/`month` value is what an empty list means on
    // the server, so show it as the current selection instead of a blank.
    const weekSel = t.weekdays.length ? t.weekdays : [t.week];
    const monthSel = t.month_days.length ? t.month_days : [t.month];
    const weekdayPicker = [1, 2, 3, 4, 5, 6, 7].map(d =>
      `<button type="button" class="day-toggle${weekSel.includes(d) ? ' is-on' : ''}" data-wf-weekday="${d}" aria-pressed="${weekSel.includes(d)}">${WEEKDAY_SHORT[d]}</button>`).join('');
    return `<div class="form-field"><label>Repeat</label><select data-wf-time="type">
        ${optionList([{ value: 'day', label: 'Every day / every N days' }, { value: 'week', label: 'On selected weekdays' }, { value: 'month', label: 'On selected days of the month' }], t.type)}</select></div>
      ${t.type === 'week' ? `<div class="form-field"><label>Weekdays</label><div class="day-picker">${weekdayPicker}</div>
        <span class="field-hint">Pick one or more days.</span></div>` : ''}
      ${t.type === 'month' ? `<div class="form-field"><label>Days of the month</label>
        <input data-wf-monthdays value="${esc(formatDayList(monthSel))}" placeholder="1, 15, last" autocomplete="off">
        <span class="field-hint">Comma separated 1-31, plus <span class="mono-ref">last</span> for the final day.</span></div>` : ''}
      ${t.type === 'day' ? `<div class="form-field"><label>Every N days</label>
        <input data-wf-interval type="number" min="0" max="365" value="${t.interval_days || 0}" placeholder="0">
        <span class="field-hint">0 or 1 runs daily. Larger values count from the anchor date.</span></div>
        <div class="form-field"><label>Anchor date</label>
        <input data-wf-time="anchor" type="date" value="${esc(t.anchor)}">
        <span class="field-hint">Empty anchors at 2024-01-01, so the phase survives restarts.</span></div>` : ''}
      <div class="form-field"><label>Hour (UTC)</label><input data-wf-time="hour" type="number" min="0" max="23" value="${t.hour}"></div>
      <div class="form-field"><label>Minute</label><input data-wf-time="minute" type="number" min="0" max="59" value="${t.minute}"></div>
      <p class="schedule-summary span-2">Runs <strong>${esc(describeExecTime(t))}</strong></p>
      <p class="field-note span-2">The scheduler ticks every 10 seconds and fires a workflow once per matching minute.</p>`;
  }

  function inspectorFields(node) {
    const c = node.config || {};
    const dns = (S.accesses || []).filter(a => a.kind === 'dns').map(a => ({ value: a.id, label: `${a.name} · ${a.provider}` }));
    const hosts = (S.accesses || []).filter(a => a.kind === 'host').map(a => ({ value: a.id, label: `${a.name} · ${a.provider}` }));
    const cas = (S.catalog?.certificate_authorities || []).map(a => ({ value: a.id, label: a.name }));
    const targets = (S.catalog?.deploy_targets || []).map(t => ({ value: t.id, label: t.name }));
    const input = (key, label, opts = {}) => {
      const value = c[key] ?? opts.value ?? '';
      const ctrl = opts.options
        ? `<select data-cfg="${key}">${optionList(opts.options, value)}</select>`
        : opts.textarea
          ? `<textarea data-cfg="${key}" rows="3">${esc(value)}</textarea>`
          : `<input data-cfg="${key}" value="${esc(value)}" autocomplete="off" placeholder="${esc(opts.placeholder || '')}">`;
      return `<div class="form-field ${opts.span ? 'span-2' : ''}"><label>${esc(label)}</label>${ctrl}${opts.hint ? `<span class="field-hint">${esc(opts.hint)}</span>` : ''}</div>`;
    };
    switch (node.type) {
      case 'start': return scheduleFields();
      case 'apply': {
        const certs = (S.certs || []).map(c => ({
          value: c.id,
          label: `#${c.id} ${c.name || (c.domains || [])[0] || ''} · ${(c.domains || []).join(', ')}`,
        }));
        const linkedId = Number(c.cert_id || 0);
        const linked = linkedId ? (S.certs || []).find(c => c.id === linkedId) : null;
        const inherit = linked
          ? `<p class="field-note span-2">Linked to <span class="mono-ref">#${linked.id} ${esc(linked.name || '')}</span>. Domains, CA, key algorithm and DNS credential come from it; anything filled below overrides.</p>`
          : '';
        return input('cert_id', 'Certificate source', { span: true,
            options: [{ value: 0, label: 'Fill in the details below' }, ...certs],
            hint: 'Link a certificate already in the vault to renew or deploy it without retyping the configuration.' })
          + inherit
          + input('domains', 'Domains', { span: true,
            hint: linked ? `Inherited: ${(linked.domains || []).join(', ')}` : 'Comma separated. Wildcards allowed.',
            placeholder: 'www.example.com,*.example.com' })
          + input('ca', 'Certificate authority', { options: [{ value: '', label: 'Use the default CA' }, ...cas] })
          + input('provider_id', 'DNS credential', { options: [{ value: 0, label: 'Select a credential' }, ...dns] })
          + input('algorithm', 'Key algorithm', { options: [{ value: '', label: 'Default' }, ...['RSA2048', 'RSA3072', 'RSA4096', 'EC256', 'EC384'].map(a => ({ value: a, label: a }))] })
          + input('email', 'Contact email', { span: true });
      }
      case 'deploy':
        return input('provider', 'Deploy target', { options: [{ value: '', label: 'Select a target' }, ...targets] })
          + input('provider_id', 'Host credential', { options: [{ value: 0, label: 'None / not required' }, ...hosts] })
          + input('domain', 'Domain override', { placeholder: 'www.example.com' })
          + input('certPath', 'Certificate path', { value: '/etc/ssl/ssld/cert.pem' })
          + input('keyPath', 'Private key path', { value: '/etc/ssl/ssld/key.pem' })
          + input('skip', 'Idempotent deploy', { options: [{ value: 0, label: 'Always deploy' }, { value: 1, label: 'Skip when the fingerprint is unchanged' }] });
      case 'upload':
        return input('cert_id', 'Certificate id', { hint: 'Leave 0 to match from the vault by domain' })
          + input('domains', 'Domains to match', { placeholder: 'www.example.com' })
          + input('end_day', 'Renewal window', { value: 30 });
      case 'notify': {
        const chosen = new Set((Array.isArray(c.channels) ? c.channels : []).map(String));
        if (c.provider_id) chosen.add(String(c.provider_id));
        const boxes = (S.channels || []).length
          ? S.channels.map(ch => `<label class="check-item"><input type="checkbox" data-wf-channel="${ch.id}" ${chosen.has(String(ch.id)) ? 'checked' : ''}>${esc(ch.name)} · ${esc(ch.kind_name || ch.kind)}${ch.enabled === false ? ' (paused)' : ''}</label>`).join('')
          : '<p class="field-note">No channels yet — create one on the Channels page.</p>';
        return `<div class="form-field span-2"><label>Channels</label><div class="channel-picker">${boxes}</div>
            <span class="field-hint">Every selected channel receives the message. A paused channel is skipped.</span></div>`
          + input('subject', 'Subject', { span: true })
          + input('body', 'Body', { textarea: true, span: true,
            hint: 'Placeholders: __workflow__ __status__ __run_id__ __cert_domains__ __cert_end_time__ __timestamp__' });
      }
      case 'private_ca':
        return input('ca_id', 'Signing CA', { options: [{ value: 0, label: 'Select an authority' }, ...(S.cas || []).map(x => ({ value: x.id, label: `${x.name}${x.is_root ? ' (root)' : ''}` }))] })
          + input('cn', 'Common name')
          + input('valid_days', 'Valid days', { value: 365 })
          + input('key_length', 'Key length', { options: [2048, 3072, 4096].map(n => ({ value: n, label: `${n} bit` })) });
      case 'branch':
        return `<p class="field-note span-2">Every branch runs in parallel with its own context and merges back into the main path.</p>`;
      default:
        return `<p class="field-note span-2">This node carries structure only.</p>`;
    }
  }

  function renderInspector() {
    const box = $('#wfInspector');
    if (!E.sel || !E.sel.chain[E.sel.index]) {
      box.innerHTML = `<p class="palette-title">Inspector</p>
        <p class="field-note">Select a node to edit it. Drag the handle to reorder, or use the arrows.</p>`;
      return;
    }
    const node = E.sel.chain[E.sel.index];
    box.innerHTML = `
      <p class="palette-title">${esc(nodeLabel(node.type))}</p>
      <div class="form-grid">
        <div class="form-field span-2"><label>Node name</label><input id="wfNodeName" value="${esc(node.name || '')}" autocomplete="off"></div>
        ${inspectorFields(node)}
      </div>
      <p class="field-note">Node id <span class="mono-ref">${esc(node.id)}</span></p>`;
    $('#wfNodeName').addEventListener('input', (e) => { node.name = e.target.value; renderCanvas(); });
    $$('#wfInspector [data-cfg]').forEach(el => {
      const commit = () => {
        const key = el.dataset.cfg;
        node.config[key] = el.type === 'number' || el.tagName === 'SELECT' && /^\d+$/.test(el.value)
          ? Number(el.value) : el.value;
        // Linking a certificate changes what the rest of the form inherits,
        // so the inspector itself has to be rebuilt.
        if (key === 'cert_id' && el.tagName === 'SELECT') renderInspector();
        else renderCanvas();
      };
      el.addEventListener('input', commit);
      el.addEventListener('change', commit);
    });
    // Schedule editing. The legacy single day is materialised on first edit so
    // the picker always reflects exactly what the scheduler will do.
    const commitTime = (patch, rerender) => {
      const t = execTimeOf();
      if (!t.weekdays.length) t.weekdays = [t.week];
      if (!t.month_days.length) t.month_days = [t.month];
      E.wf.exec_time = Object.assign(t, patch);
      // The start card carries the schedule sentence, so it has to re-render
      // too — otherwise the card keeps advertising the previous schedule.
      renderCanvas();
      if (rerender) renderInspector(); else updateScheduleSummary();
    };
    $$('#wfInspector [data-wf-time]').forEach(el => {
      const commit = () => {
        const key = el.dataset.wfTime;
        const value = key === 'type' || key === 'anchor' || el.value === '' ? el.value : Number(el.value);
        commitTime({ [key]: value }, key === 'type');
      };
      el.addEventListener('input', commit);
      el.addEventListener('change', commit);
    });
    $$('#wfInspector [data-wf-weekday]').forEach(el => {
      el.addEventListener('click', () => {
        const t = execTimeOf();
        const set = new Set(t.weekdays.length ? t.weekdays : [t.week]);
        const d = Number(el.dataset.wfWeekday);
        if (set.has(d)) set.delete(d); else set.add(d);
        commitTime({ weekdays: [...set].sort((a, b) => a - b) }, true);
      });
    });
    $('#wfInspector [data-wf-monthdays]')?.addEventListener('input', (el) => {
      commitTime({ month_days: parseDayList(el.target.value) }, false);
    });
    $('#wfInspector [data-wf-interval]')?.addEventListener('input', (el) => {
      commitTime({ interval_days: Number(el.target.value) || 0 }, false);
    });
    $$('#wfInspector [data-wf-channel]').forEach(el => {
      el.addEventListener('change', () => {
        const picked = $$('#wfInspector [data-wf-channel]').filter(x => x.checked).map(x => Number(x.dataset.wfChannel));
        node.config.channels = picked;
        // The singular field is the old representation; once a set is chosen
        // it must not keep pointing at a channel the operator deselected.
        delete node.config.provider_id;
        renderCanvas();
      });
    });
  }

  function updateScheduleSummary() {
    const el = $('#wfInspector .schedule-summary strong');
    if (el) el.textContent = describeExecTime(execTimeOf());
  }

  function renderEditor() {
    $('#wfNameInput').value = E.wf?.name || '';
    $('#wfExecType').value = E.wf?.exec_type || 'manual';
    $('#wfStatus').textContent = E.isNew ? 'unsaved' : `workflow ${E.wf.id}`;
    renderPalette();
    renderCanvas();
    renderInspector();
  }

  function defaultChain() {
    const start = blankNode('start');
    const apply = blankNode('apply');
    const end = blankNode('end');
    return [start, apply, end];
  }

  async function openEditor(wf) {
    E.chains = {};
    try {
      const [accesses, channels, cas, certs] = await Promise.all([
        api('/api/v1/accesses'), api('/api/v1/channels'), api('/api/v1/ca'), api('/api/v1/certificates'),
      ]);
      S.accesses = accesses.list || S.accesses;
      S.channels = channels.list || S.channels;
      S.cas = cas.list || S.cas;
      S.certs = certs.list || S.certs;
    } catch { /* offline: keep whatever is cached */ }
    if (wf) {
      const full = await api(`/api/v1/workflows/${wf.id}`);
      E.wf = { id: full.id, name: full.name, active: full.active, exec_type: full.exec_type, exec_time: full.exec_time, cron: full.cron };
      E.chain = normalize(full.content || serialize(defaultChain()));
      E.isNew = false;
    } else {
      E.wf = { name: 'Certificate pipeline', active: true, exec_type: 'manual', exec_time: { type: 'day', hour: 3, minute: 0 }, cron: '' };
      E.chain = defaultChain();
      E.isNew = true;
    }
    E.sel = { chain: E.chain, index: Math.min(1, E.chain.length - 1) };
    E.open = true;
    $('#editorLayer').hidden = false;
    document.body.classList.add('editor-open');
    renderEditor();
  }

  function closeEditor() {
    E.open = false;
    $('#editorLayer').hidden = true;
    document.body.classList.remove('editor-open');
  }

  async function saveWorkflow(quiet) {
    const name = $('#wfNameInput').value.trim();
    if (!name) throw new Error('Workflow name is required');
    const body = {
      name, active: E.wf.active !== false, exec_type: $('#wfExecType').value,
      exec_time: E.wf.exec_time, cron: E.wf.cron || '', content: serialize(E.chain),
    };
    if (E.isNew) { const w = await post('/api/v1/workflows', body); E.wf.id = w.id; E.isNew = false; }
    else await put(`/api/v1/workflows/${E.wf.id}`, body);
    E.wf.name = name;
    $('#wfStatus').textContent = `workflow ${E.wf.id}`;
    if (!quiet) toast('Workflow saved');
    await loadViewData('workflows');
    return E.wf.id;
  }

  function insertNode(type) {
    const node = blankNode(type);
    const chain = E.sel ? E.sel.chain : E.chain;
    const index = E.sel ? E.sel.index : Math.max(0, E.chain.length - 1);
    const at = chain[index]?.type === 'end' ? index : index + 1;
    chain.splice(at, 0, node);
    E.sel = { chain, index: at };
    renderEditor();
  }

  function wireEditor() {
    const canvas = $('#wfCanvas');
    $('#wfCloseButton').addEventListener('click', closeEditor);
    $('#wfSaveButton').addEventListener('click', async () => {
      try { await saveWorkflow(); } catch (e) { toast(e.message, true); }
    });
    $('#wfRunButton').addEventListener('click', async () => {
      const btn = $('#wfRunButton'); btn.disabled = true;
      try {
        const id = await saveWorkflow(true);
        const r = await post(`/api/v1/workflows/${id}/execute`);
        toast(`Run ${r.status}`);
        await loadViewData('workflows');
      } catch (e) { toast(e.message, true); }
      finally { btn.disabled = false; }
    });
    $('#wfPalette').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-add-node]');
      if (btn) insertNode(btn.dataset.addNode);
    });
    canvas.addEventListener('click', (e) => {
      const del = e.target.closest('[data-del-node]');
      if (del) {
        const chain = E.chains[del.dataset.chain], i = Number(del.dataset.index);
        if (!chain || chain[i].type === 'start' || chain[i].type === 'end') return;
        chain.splice(i, 1);
        E.sel = chain.length ? { chain, index: Math.min(i, chain.length - 1) } : null;
        renderEditor(); return;
      }
      const move = e.target.closest('[data-move]');
      if (move) {
        const chain = E.chains[move.dataset.chain], i = Number(move.dataset.index), j = i + Number(move.dataset.move);
        if (!chain || j < 0 || j >= chain.length) return;
        const a = chain[i], b = chain[j];
        if ([a.type, b.type].some(t => t === 'start' || t === 'end')) return;
        chain[i] = b; chain[j] = a;
        E.sel = { chain, index: j };
        renderEditor(); return;
      }
      const addBranch = e.target.closest('[data-add-branch]');
      if (addBranch) {
        const node = E.chain[Number(addBranch.dataset.addBranch)];
        node.branches = node.branches || [];
        node.branches.push([blankNode('condition'), blankNode('end')]);
        renderEditor(); return;
      }
      const delBranch = e.target.closest('[data-del-branch]');
      if (delBranch) {
        const node = E.chain[Number(delBranch.dataset.owner)];
        node.branches.splice(Number(delBranch.dataset.delBranch), 1);
        renderEditor(); return;
      }
      const card = e.target.closest('.wf-node');
      if (card && E.chains[card.dataset.chain]) {
        E.sel = { chain: E.chains[card.dataset.chain], index: Number(card.dataset.index) };
        renderEditor();
      }
    });
    canvas.addEventListener('dragstart', (e) => {
      const card = e.target.closest('.wf-node');
      if (!card || card.draggable === false) { e.preventDefault(); return; }
      e.dataTransfer.setData('text/plain', `${card.dataset.chain}:${card.dataset.index}`);
      e.dataTransfer.effectAllowed = 'move';
      card.classList.add('is-dragging');
    });
    canvas.addEventListener('dragend', () => $$('.wf-node', canvas).forEach(n => n.classList.remove('is-dragging', 'is-drop')));
    canvas.addEventListener('dragover', (e) => {
      const card = e.target.closest('.wf-node');
      if (!card) return;
      e.preventDefault();
      card.classList.add('is-drop');
    });
    canvas.addEventListener('dragleave', (e) => { e.target.closest('.wf-node')?.classList.remove('is-drop'); });
    canvas.addEventListener('drop', (e) => {
      const card = e.target.closest('.wf-node');
      if (!card) return;
      e.preventDefault();
      const [cid, from] = String(e.dataTransfer.getData('text/plain')).split(':');
      if (cid !== card.dataset.chain) return;
      const chain = E.chains[cid], i = Number(from), j = Number(card.dataset.index);
      const moving = chain && chain[i];
      if (!moving || i === j || moving.type === 'start' || moving.type === 'end') return;
      chain.splice(i, 1);
      const target = i < j ? j - 1 : j;
      chain.splice(target, 0, moving);
      E.sel = { chain, index: target };
      renderEditor();
    });
  }

  // ---- navigation ---------------------------------------------------------
  function switchView(name) {
    S.view = name;
    $$('.view').forEach(v => v.classList.toggle('is-active', v.id === `view-${name}`));
    $$('.nav-item').forEach(b => {
      const on = b.dataset.view === name;
      b.classList.toggle('is-active', on);
      if (on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
    });
    $('#topbarView').textContent = I18N[S.lang][name] || name;
    $('.sidebar').classList.remove('open');
    $('#menuButton').setAttribute('aria-expanded', 'false');
    $('.sheet').scrollTop = 0;
    location.hash = name;
    loadViewData(name);
    if (name === 'overview') requestAnimationFrame(() => { S.clock = 0; });
  }

  // ---- modal --------------------------------------------------------------
  let modalSubmit = null;
  let modalTest = null;
  function openModal(title, html, onSubmit, opts = {}) {
    $('#modalTitle').textContent = title;
    $('#modalBody').innerHTML = html;
    $('#modalError').textContent = '';
    $('#modalLayer').hidden = false;
    $('.modal').classList.toggle('is-wide', !!opts.wide);
    modalSubmit = onSubmit;
    modalTest = opts.onTest || null;
    const test = $('#modalTest');
    test.hidden = !modalTest;
    test.textContent = opts.testLabel || 'Save and test';
    $('#modalSubmit').textContent = opts.submitLabel || 'Confirm';
    setTimeout(() => { const f = $('#modalBody input:not([type=hidden]), #modalBody textarea, #modalBody select'); if (f) f.focus(); }, 60);
  }
  function closeModal() { $('#modalLayer').hidden = true; modalSubmit = null; modalTest = null; $('#modalSubmit').textContent = 'Confirm'; }
  function showModalNote(message, ok) {
    $('#modalError').textContent = message;
    $('#modalError').classList.toggle('is-ok', !!ok);
  }
  async function runModalTest() {
    if (!modalTest) return;
    const btn = $('#modalTest'); btn.disabled = true; btn.textContent = 'Testing…';
    showModalNote('', false);
    try {
      const msg = await modalTest();
      showModalNote(msg, true);
      await refresh(true);
    } catch (e) { showModalNote(e.message, false); }
    finally { btn.disabled = false; btn.textContent = 'Save and test'; }
  }
  const field = (name, label, opts = {}) => {
    const { type = 'text', value = '', hint = '', span = false, options = null } = opts;
    const input = options
      ? `<select name="${name}">${options.map(o => `<option value="${esc(o.value ?? o)}" ${String(value) === String(o.value ?? o) ? 'selected' : ''}>${esc(o.label ?? o)}</option>`).join('')}</select>`
      : type === 'textarea'
        ? `<textarea name="${name}" placeholder="${esc(hint)}">${esc(value)}</textarea>`
        : `<input name="${name}" type="${type}" value="${esc(value)}" placeholder="${esc(hint)}" autocomplete="off">`;
    return `<div class="form-field ${span ? 'span-2' : ''}"><label>${esc(label)}</label>${input}${hint && type !== 'textarea' ? `<span class="field-hint">${esc(hint)}</span>` : ''}</div>`;
  };
  const formValues = () => Object.fromEntries($$('#modalBody [name]').map(el => [el.name, el.value]));
  const form = (inner) => `<div class="form-grid">${inner}</div>`;

  async function submitModal() {
    if (!modalSubmit) return closeModal();
    const btn = $('#modalSubmit'); const label = btn.textContent;
    btn.disabled = true; btn.textContent = 'Working…';
    try {
      await modalSubmit(formValues());
      closeModal(); await refresh(true); await loadViewData(S.view);
    } catch (e) {
      showModalNote(e.message, false);
    } finally { btn.disabled = false; btn.textContent = label; }
  }

  async function issueModal() {
    let accesses = S.accesses;
    try { const d = await api('/api/v1/accesses'); accesses = d.list || []; S.accesses = accesses; } catch { /* offline: use cached list */ }
    const dns = accesses.filter(a => a.kind === 'dns');
    const hosts = accesses.filter(a => a.kind === 'host');
    const cas = (S.catalog?.certificate_authorities || []).map(p => ({ value: p.id, label: p.name }));
    const targets = (S.catalog?.deploy_targets || []).map(p => ({ value: p.id, label: p.name }));
    const html = `<div class="form-grid">
      <div class="form-field"><label>Name</label>
        <input name="name" id="certName" placeholder="checkout-prod" autocomplete="off">
        <span class="field-hint">Certificate label, also used for the deploy folder.</span></div>
      <div class="form-field"><label>Contact email</label>
        <input name="email" placeholder="ops@example.com" autocomplete="off">
        <span class="field-hint">ACME registration contact.</span></div>
      <div class="form-field span-2"><label>Domains</label>
        <div class="chip-field" id="chipField">
          <div class="chip-list" id="chipList"></div>
          <input id="chipEntry" type="text" placeholder="Add a domain and press space" autocomplete="off" spellcheck="false">
        </div>
        <input type="hidden" name="domains">
        <span class="field-hint">Separate with space or enter. Wildcards such as *.example.com are accepted.</span></div>
      <div class="form-field"><label>Certificate authority</label><select name="ca">${cas.map(c => `<option value="${esc(c.value)}">${esc(c.label)}</option>`).join('')}</select></div>
      <div class="form-field"><label>Key algorithm</label><select name="algorithm">
        ${['RSA2048', 'RSA3072', 'RSA4096', 'EC256', 'EC384'].map(a => `<option>${a}</option>`).join('')}</select></div>
      <div class="form-field span-2"><label>DNS credential</label>
        <select name="dns_access_id" ${dns.length ? '' : 'disabled'}>
          ${dns.length ? dns.map(a => `<option value="${a.id}">${esc(a.name)} · ${esc(a.provider)}</option>`).join('')
            : '<option value="0">No DNS credential yet</option>'}
        </select>
        <span class="field-hint">${dns.length
          ? 'Used to answer the DNS-01 challenge for every domain above.'
          : 'Add one on the Credentials page first — ACME cannot validate without it.'}</span></div>
      <div class="form-field"><label>Deploy target</label>
        <select name="deploy_target"><option value="">Do not deploy</option>
          ${targets.map(t => `<option value="${esc(t.value)}">${esc(t.label)}</option>`).join('')}</select></div>
      <div class="form-field"><label>Host credential</label>
        <select name="deploy_access_id"><option value="0">None</option>
          ${hosts.map(a => `<option value="${a.id}">${esc(a.name)} · ${esc(a.provider)}</option>`).join('')}</select></div>
      <div class="form-field"><label>Certificate path</label>
        <input name="cert_path" id="certPath" value="data/deployed/cert.pem" autocomplete="off"></div>
      <div class="form-field"><label>Private key path</label>
        <input name="key_path" id="keyPath" value="data/deployed/key.pem" autocomplete="off"></div>
    </div>`;

    openModal('Issue certificate', html, async (v) => {
      const domains = v.domains.split(' ').map(s => s.trim()).filter(Boolean);
      if (!domains.length) throw new Error('Add at least one domain');
      if (!v.email.trim()) throw new Error('Contact email is required');
      if (!Number(v.dns_access_id || 0)) throw new Error('Pick a DNS credential');
      const out = await post('/api/v1/certificates/apply', {
        name: v.name.trim(), domains, email: v.email.trim(), ca: v.ca, algorithm: v.algorithm,
        dns_access_id: Number(v.dns_access_id) || 0,
      });
      if (v.deploy_target) {
        await post('/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'deploy_certificate',
          arguments: { cert_id: out.cert_id, targets: [v.deploy_target], access_id: Number(v.deploy_access_id) || 0,
            cert_path: v.cert_path, key_path: v.key_path } } });
      }
      toast(`${out.name || 'Certificate'} ${out.reused ? 'reused' : 'issued'} for ${(out.domains || []).join(', ')}`);
    }, { wide: true, submitLabel: 'Issue' });

    wireChips($('#chipList'), $('#chipEntry'), $('[name="domains"]'));
    const nameInput = $('#certName'), certPath = $('#certPath'), keyPath = $('#keyPath');
    let certDirty = false, keyDirty = false;
    certPath.addEventListener('input', () => { certDirty = true; });
    keyPath.addEventListener('input', () => { keyDirty = true; });
    const slug = (s) => s.toLowerCase().trim().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'cert';
    nameInput.addEventListener('input', () => {
      const dir = `data/deployed/${slug(nameInput.value)}`;
      if (!certDirty) certPath.value = `${dir}/cert.pem`;
      if (!keyDirty) keyPath.value = `${dir}/key.pem`;
    });
  }

  function hookModal(existing) {
    const e = existing || {};
    const events = (S.catalog?.events || []).map(x => x.id);
    const selected = new Set(e.events || []);
    const checks = events.map(id => `<label class="check-item"><input type="checkbox" data-event="${esc(id)}" ${selected.has(id) || selected.size === 0 ? 'checked' : ''}>${esc(id)}</label>`).join('');
    const html = form(
      field('name', 'Name', { value: e.name || '', hint: 'A short label for this destination' }) +
      field('url', 'Destination URL', { value: e.url || '', hint: 'https://ops.example/hooks/ssld', span: true }) +
      field('secret', 'HMAC secret', { value: e.secret ? '******' : '', hint: 'Signs X-SSLD-Signature' }) +
      field('method', 'Method', { options: ['POST', 'PUT', 'GET'], value: e.method || 'POST' }) +
      field('event_mode', 'Filter mode', { options: ['include', 'exclude'], value: e.event_mode || 'include' }) +
      field('max_attempts', 'Retry attempts', { value: e.max_attempts || 5 }) +
      field('body_template', 'Body template', { type: 'textarea', value: e.body_template || '', span: true,
        hint: '{"event":"__event__","data":__payload__}' })
    ) + `<div class="form-field"><label>Events (empty selection means all)</label><div class="check-grid">${checks}</div></div>`;
    openModal(existing ? 'Edit subscription' : 'New webhook subscription', html, async (v) => {
      if (!v.url.trim()) throw new Error('Destination URL is required');
      const chosen = $$('#modalBody [data-event]:checked').map(x => x.dataset.event);
      const body = {
        name: v.name, url: v.url, secret: v.secret, method: v.method, event_mode: v.event_mode,
        max_attempts: Number(v.max_attempts) || 5, body_template: v.body_template,
        events: chosen.length === events.length ? [] : chosen, active: true,
        backoff_seconds: 60, timeout_seconds: 10,
      };
      if (existing) await put(`/api/v1/webhooks/${existing.id}`, body); else await post('/api/v1/webhooks', body);
      toast('Webhook subscription saved');
    });
  }

  function simpleModal(title, fields, endpoint, transform, method = 'POST') {
    openModal(title, form(fields.map(f => field(f[0], f[1], f[2] || {})).join('')), async (v) => {
      const body = transform ? transform(v) : v;
      if (method === 'PUT') await put(endpoint, body); else await post(endpoint, body);
      toast('Saved');
    });
  }

  // ---- live events --------------------------------------------------------
  function setLive(on) {
    $('#liveDot').classList.toggle('off', !on);
    $('#liveLabel').textContent = on ? 'Live events' : 'Polling only';
  }
  function connectSse() {
    try {
      const es = new EventSource('/api/v1/events/stream');
      S.sse = es;
      es.onopen = () => setLive(true);
      es.onerror = () => setLive(false);
      es.onmessage = () => {};
      const names = (S.catalog?.events || []).map(e => e.id);
      names.forEach(name => es.addEventListener(name, (ev) => {
        let payload; try { payload = JSON.parse(ev.data); } catch { return; }
        S.events.unshift(payload); S.events = S.events.slice(0, 60);
        const feed = $('#eventFeed');
        if (feed) {
          feed.insertAdjacentHTML('afterbegin', `<div class="event-row fresh">${eventRow(payload).replace(/^<div[^>]*>|<\/div>$/g, '')}</div>`);
          while (feed.children.length > 7) feed.lastElementChild.remove();
        }
        renderEventViews();
        if (S.view === 'overview') refresh(true);
      }));
    } catch { setLive(false); }
  }

  // ---- motion clock -------------------------------------------------------
  function initMotion() {
    const sheet = $('.sheet');
    $$('[data-motion]').forEach((el, i) => el.style.setProperty('--d', `${Math.min(i, 12) * 75}ms`));
    requestAnimationFrame(() => requestAnimationFrame(() => sheet.classList.add('in')));
    const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (reduce) return;
    let last = performance.now();
    const tick = (now) => {
      const dt = Math.min(0.05, (now - last) / 1000); last = now;
      if (S.running && S.view === 'overview') {
        S.clock += dt;
        const t = S.clock % 12;
        const scan = $('#runwayScan');
        if (scan) {
          const k = ((t % 3.4) / 3.4);
          const geom = S.runwayGeom || { x: 168, w: 520, total: 720 };
          scan.style.left = `${(geom.x / geom.total) * 100 + k * (geom.w / geom.total) * 100}%`;
          scan.style.opacity = k > 0.02 && k < 0.98 ? '.55' : '0';
        }
        $$('.pipeline-pulse').forEach((p) => {
          const idx = Number(p.dataset.index);
          const local = (t + idx * 0.35) % 3.2;
          const k = Math.min(1, local / 1.15);
          const from = Number(p.dataset.from), to = Number(p.dataset.to);
          p.setAttribute('cx', String(from + (to - from) * k));
          p.setAttribute('opacity', local < 1.4 ? String(Math.sin(Math.min(1, local / 1.4) * Math.PI) * 0.95) : '0');
        });
        const ring = $('#healthRing');
        if (ring && t > 8.2 && t < 9.4) {
          ring.style.transition = 'none';
          ring.style.strokeDashoffset = String(389.5 * (1 - (t - 8.2) / 1.2));
        } else if (ring && t >= 9.4) {
          ring.style.transition = 'stroke-dashoffset 1.4s cubic-bezier(.65,0,.35,1)';
          ring.style.strokeDashoffset = String(389.5 * (1 - (S.overview?.health_score ?? 100) / 100));
        }
      }
      S.raf = requestAnimationFrame(tick);
    };
    S.raf = requestAnimationFrame(tick);
    const io = new IntersectionObserver((entries) => {
      S.running = entries.some(e => e.isIntersecting);
    }, { threshold: 0.25 });
    io.observe($('#view-overview'));
    document.addEventListener('visibilitychange', () => { if (document.hidden) S.running = false; else S.running = true; });
  }

  // ---- events -------------------------------------------------------------
  function bind() {
    $('#nav').addEventListener('click', (e) => {
      const b = e.target.closest('[data-view]'); if (b) switchView(b.dataset.view);
    });
    document.addEventListener('click', async (e) => {
      const goto = e.target.closest('[data-goto]');
      if (goto) {
        switchView(goto.dataset.goto);
        if (goto.dataset.openIssue) setTimeout(issueModal, 300);
        return;
      }
      const attr = (name) => e.target.closest(`[data-${name}]`)?.getAttribute(`data-${name}`);
      const act = async (name, fn) => { const id = attr(name); if (!id) return false; try { await fn(id); } catch (err) { toast(err.message, true); } return true; };
      if (await act('cert-delete', async id => { await del(`/api/v1/certificates/${id}`); toast('Certificate deleted'); await loadViewData('certificates'); })) return;
      if (await act('cert-inspect', async id => {
        const d = await api(`/api/v1/certificates/${id}/inspect`);
        openModal('Certificate detail', `<pre style="font-size:12px;white-space:pre-wrap">${esc(JSON.stringify(d.parsed, null, 2))}</pre>`, () => Promise.resolve());
        $('#modalSubmit').textContent = 'Close';
      })) return;
      if (await act('wf-run', async id => { const r = await post(`/api/v1/workflows/${id}/execute`); toast(`Run ${r.status}`); await loadViewData('workflows'); })) return;
      if (await act('wf-edit', async id => { await openEditor(S.workflows.find(w => w.id === Number(id))); })) return;
      if (await act('wf-toggle', async id => { const el = e.target.closest('[data-wf-toggle]'); await post(`/api/v1/workflows/${id}/active`, { active: el.dataset.active !== 'true' }); await loadViewData('workflows'); })) return;
      if (await act('wf-delete', async id => { await del(`/api/v1/workflows/${id}`); await loadViewData('workflows'); })) return;
      if (await act('run-log', async id => { const d = await api(`/api/v1/workflow-runs/${id}/log`); openModal('Execution log', `<pre style="font-size:12px;white-space:pre-wrap">${esc((d.run.logs || []).join('\n'))}</pre>`, () => Promise.resolve()); $('#modalSubmit').textContent = 'Close'; })) return;
      if (await act('mon-check', async id => { const d = await post(`/api/v1/monitors/${id}/check`); toast(d.healthy ? 'Monitor healthy' : `Problem: ${(d.problems || []).join('; ')}`, !d.healthy); await loadViewData('monitors'); })) return;
      if (await act('mon-delete', async id => { await del(`/api/v1/monitors/${id}`); await loadViewData('monitors'); })) return;
      if (await act('hook-test', async id => { const d = await post(`/api/v1/webhooks/${id}/test`); toast(d.success ? 'Delivery succeeded' : `Delivery failed: ${d.error}`, !d.success); await loadViewData('webhooks'); })) return;
      if (await act('hook-edit', async id => { const h = S.hooks.find(x => x.id === id); hookModal(h); })) return;
      if (await act('hook-delete', async id => { await del(`/api/v1/webhooks/${id}`); await loadViewData('webhooks'); })) return;
      if (await act('del-replay', async id => { await post(`/api/v1/webhook-deliveries/${id}/redeliver`); toast('Delivery replayed'); await loadViewData('webhooks'); })) return;
      if (await act('access-test', async id => {
        const d = await post(`/api/v1/accesses/${id}/test`);
        const detail = d.detail || {};
        toast(detail.summary ? `${d.provider}: ${detail.summary}`
          : detail.reachable === false ? `${d.provider} is not reachable`
            : `${d.provider} reachable${detail.auth ? ` via ${detail.auth}` : ''}`, detail.reachable === false);
      })) return;
      if (await act('access-edit', async id => { accessModal(S.accesses.find(a => a.id === Number(id))); })) return;
      if (await act('access-delete', async id => { await del(`/api/v1/accesses/${id}`); await loadViewData('credentials'); })) return;
      if (await act('ca-delete', async id => { await del(`/api/v1/ca/${id}`); await loadViewData('privateca'); })) return;
      if (await act('leaf-delete', async id => { await del(`/api/v1/leaves/${id}`); await loadViewData('privateca'); })) return;
      if (await act('plugin-toggle', async id => {
        const el = e.target.closest('[data-plugin-toggle]');
        await post(`/api/v1/plugins/${id}/${el.dataset.enabled === 'true' ? 'disable' : 'enable'}`);
        await loadViewData('plugins');
      })) return;
      if (await act('chan-test', async id => { await post(`/api/v1/channels/${id}/test`); toast('Test message accepted by the channel'); })) return;
      if (await act('chan-edit', async id => { channelModal(S.channels.find(c => c.id === Number(id))); })) return;
      if (await act('chan-toggle', async id => {
        const c = S.channels.find(x => x.id === Number(id)); if (!c) return;
        const el = e.target.closest('[data-chan-toggle]');
        await put(`/api/v1/channels/${id}`, { name: c.name, kind: c.kind,
          config: { ...c.config, enabled: el.dataset.enabled === 'true' ? '0' : '1' } });
        await loadViewData('channels');
      })) return;
      if (await act('chan-delete', async id => { await del(`/api/v1/channels/${id}`); await loadViewData('channels'); })) return;
    });

    $('#themeToggle').addEventListener('click', () => {
      const order = ['system', 'light', 'dark'];
      S.theme = order[(order.indexOf(S.theme) + 1) % 3];
      localStorage.setItem('ssld-theme', S.theme);
      document.documentElement.dataset.theme = S.theme;
      $('#themeLabel').textContent = S.theme[0].toUpperCase() + S.theme.slice(1);
    });
    $('#langButton').addEventListener('click', () => {
      S.lang = S.lang === 'en' ? 'zh' : 'en';
      localStorage.setItem('ssld-lang', S.lang);
      $('#langButton').textContent = S.lang.toUpperCase();
      $('#topbarView').textContent = I18N[S.lang][S.view] || S.view;
      $('#issueButton').textContent = I18N[S.lang].issue;
      $('#auditButton').textContent = I18N[S.lang].audit;
      $$('.nav-item').forEach(b => { const span = $('span', b); if (span && I18N[S.lang][b.dataset.view]) span.textContent = I18N[S.lang][b.dataset.view]; });
      toast(S.lang === 'zh' ? '界面语言已切换为中文' : 'Interface language set to English');
    });
    $('#refreshButton').addEventListener('click', () => { refresh(); toast('Data refreshed'); });
    $('#menuButton').addEventListener('click', () => {
      const open = $('.sidebar').classList.toggle('open');
      $('#menuButton').setAttribute('aria-expanded', String(open));
    });
    $('#globalSearch').addEventListener('input', (e) => {
      if (S.view !== 'certificates') switchView('certificates');
      $('#certSearch').value = e.target.value;
      clearTimeout($('#globalSearch')._t);
      $('#globalSearch')._t = setTimeout(() => loadViewData('certificates'), 250);
    });
    $('#certSearch').addEventListener('input', () => { clearTimeout($('#certSearch')._t); $('#certSearch')._t = setTimeout(() => loadViewData('certificates'), 250); });
    $('#certStatus').addEventListener('change', () => loadViewData('certificates'));
    $('#issueButton').addEventListener('click', issueModal);
    $('#auditButton').addEventListener('click', async () => {
      const d = await api('/api/v1/audit');
      openModal('Security audit', `<p>${d.count} finding(s), ${d.critical} critical.</p><pre style="font-size:12px;white-space:pre-wrap">${esc(JSON.stringify(d.findings, null, 2))}</pre>`, () => Promise.resolve());
      $('#modalSubmit').textContent = 'Close';
    });
    $('#importButton').addEventListener('click', () => simpleModal('Import PEM',
      [['cert', 'Certificate PEM', { type: 'textarea', span: true }], ['key', 'Private key PEM', { type: 'textarea', span: true }], ['issuer_cert', 'Chain PEM (optional)', { type: 'textarea', span: true }]],
      '/api/v1/certificates/import', null));
    $('#addHookButton').addEventListener('click', () => hookModal(null));
    $('#addMonitorButton').addEventListener('click', () => simpleModal('Add monitor',
      [['name', 'Name'], ['target', 'Target', { hint: 'www.lumenlabs.dev or mail.lumenlabs.dev:465' }],
       ['monitor_type', 'Type', { options: ['https', 'smtp'] }], ['cycle', 'Cycle (minutes)', { value: '60' }],
       ['advance_day', 'Alert days', { value: '30' }], ['report_types', 'Channels', { hint: 'comma separated ids or kinds' }]],
      '/api/v1/monitors', v => ({ ...v, active: true, cycle: Number(v.cycle) || 60,
        advance_day: Number(v.advance_day) || 30, repeat_send_gap: 10,
        report_types: (v.report_types || '').split(',').map(s => s.trim()).filter(Boolean) })));
    $('#templateButton').addEventListener('click', () => { location.href = '/api/v1/monitors/template?type=csv'; toast('Template downloaded'); });
    $('#addAccessButton').addEventListener('click', () => accessModal(null));
    $('#newWorkflowButton').addEventListener('click', () => { openEditor(null).catch(e => toast(e.message, true)); });
    wireEditor();
    $('#buildWorkflowButton').addEventListener('click', async () => {
      // The quick builder needs live credentials and vault contents, which the
      // boot refresh does not load.
      try {
        const [a, c] = await Promise.all([api('/api/v1/accesses'), api('/api/v1/certificates')]);
        S.accesses = a.list || S.accesses; S.certs = c.list || S.certs;
      } catch { /* offline: fall back to whatever is cached */ }
      const dns = (S.accesses || []).filter(x => x.kind === 'dns').map(x => ({ value: x.id, label: `${x.name} · ${x.provider}` }));
      const hosts = (S.accesses || []).filter(x => x.kind === 'host').map(x => ({ value: x.id, label: `${x.name} · ${x.provider}` }));
      const certs = (S.certs || []).map(x => ({ value: x.id, label: `#${x.id} ${x.name || (x.domains || [])[0] || ''} · ${(x.domains || []).slice(0, 2).join(', ')}` }));
      simpleModal('Build certificate pipeline',
        [['name', 'Workflow name', { value: 'Certificate pipeline' }],
         ['cert_id', 'Renew an existing certificate', { options: [{ value: 0, label: 'None — fill in domains and credentials' }, ...certs], hint: 'Inherits domains, CA and DNS credential from the vault' }],
         ['domains', 'Domains', { span: true, hint: 'Comma separated. Not needed when a certificate is linked.' }],
         ['ca', 'CA', { options: (S.catalog?.certificate_authorities || []).map(p => ({ value: p.id, label: p.name })) }],
         ['dns_access_id', 'DNS credential', { options: [{ value: 0, label: 'None' }, ...dns] }],
         ['deploy_target', 'Deploy target', { options: (S.catalog?.deploy_targets || []).map(t => ({ value: t.id, label: t.name })) }],
         ['deploy_access_id', 'Host credential', { options: [{ value: 0, label: 'None' }, ...hosts] }],
         ['notify_channel', 'Notify channel', { options: [{ value: '', label: 'No notification' }, ...(S.catalog?.notification_channels || []).map(c => ({ value: c.id, label: c.name }))] }]],
        '/api/v1/workflows/build', v => ({ ...v, active: true, cert_id: Number(v.cert_id) || 0,
          dns_access_id: Number(v.dns_access_id) || 0, deploy_access_id: Number(v.deploy_access_id) || 0 }));
    });
    $('#newCaButton').addEventListener('click', () => simpleModal('Create CA',
      [['name', 'Name'], ['cn', 'Common name'], ['algorithm', 'Algorithm', { options: ['rsa', 'ecdsa', 'sm2'] }],
       ['valid_days', 'Valid days', { value: '3650' }], ['root_id', 'Parent root id', { value: '0' }],
       ['c', 'Country', { value: 'CN' }]],
      '/api/v1/ca', v => ({ ...v, key_length: 2048, valid_days: Number(v.valid_days) || 3650, root_id: Number(v.root_id) || 0 })));
    $('#bootstrapCaButton').addEventListener('click', async () => {
      const r = await api('/mcp', { method: 'POST', body: { jsonrpc: '2.0', id: 1, method: 'tools/call',
        params: { name: 'private_ca_bootstrap', arguments: { cn: 'ssld Root CA', leaf_cn: 'internal.lumenlabs.dev' } } } });
      toast(`Created root ${r.result?.structuredContent?.root_ca_id ?? ''} and leaf chain`);
      await loadViewData('privateca');
    });
    $('#scanPluginsButton').addEventListener('click', async () => { await post('/api/v1/plugins/scan'); await loadViewData('plugins'); toast('Plugin directory scanned'); });
    $('#emitTestButton').addEventListener('click', async () => { await post('/api/v1/events/emit', { event: 'webhook.test', payload: { message: 'Console test event' } }); toast('Test event emitted'); });
    $('#addChannelButton').addEventListener('click', () => channelModal(null));
    $('#saveSettingsButton').addEventListener('click', async () => {
      const settings = Object.fromEntries($$('[data-setting]').map(el => [el.dataset.setting, el.value]));
      try { await put('/api/v1/settings', { settings }); toast('Settings saved'); await refresh(true); }
      catch (err) { toast(err.message, true); }
    });
    $('#modalClose').addEventListener('click', closeModal);
    $('#modalCancel').addEventListener('click', closeModal);
    $('#modalBackdrop').addEventListener('click', closeModal);
    $('#modalTest').addEventListener('click', runModalTest);
    $('#modalSubmit').addEventListener('click', submitModal);
    document.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape') return;
      if (!$('#modalLayer').hidden) closeModal();
      else if (E.open) closeEditor();
    });
  }

  // ---- boot ---------------------------------------------------------------
  async function boot() {
    document.documentElement.dataset.theme = S.theme;
    $('#themeLabel').textContent = S.theme[0].toUpperCase() + S.theme.slice(1);
    $('#langButton').textContent = S.lang.toUpperCase();
    bind();
    initMotion();
    // Charts are drawn in real pixels; redraw them when the sheet changes width.
    let resizeTimer = null;
    window.addEventListener('resize', () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        if (!S.overview) return;
        const c = S.overview.certificates || {};
        drawRunway(S.overview.upcoming_expirations || [], c.expiry_buckets || {});
        drawPipeline(S.overview);
      }, 120);
    });
    const hash = location.hash.slice(1);
    await refresh();
    switchView($$('.nav-item').some(b => b.dataset.view === hash) ? hash : 'overview');
    connectSse();
    setInterval(() => refresh(true), 20000);
  }
  boot();
})();
