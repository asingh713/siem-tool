'use strict';

/**
 * main.js — Application bootstrap, polling, tab management, and event table.
 */

const POLL_INTERVAL_MS = 10_000;

// ── State ─────────────────────────────────────────────────────────────────────
let _eventsPage   = 0;
const EVENTS_PAGE_SIZE = 50;
let _eventFilters = { source: '', type: '', ip: '' };
let _totalEvents  = 0;

// ── Tab management ────────────────────────────────────────────────────────────

function getActiveTab() {
  return document.querySelector('.tab-btn.active')?.dataset.tab || 'overview';
}

function switchTab(tab) {
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.tab === tab);
  });
  document.querySelectorAll('.tab-panel').forEach(panel => {
    panel.classList.toggle('active', panel.id === `tab-${tab}`);
  });

  // Load data for the newly activated tab
  if (tab === 'events')   loadEvents();
  if (tab === 'alerts')   loadAlerts();
  if (tab === 'topips')   loadTopIPs();
  if (tab === 'overview') updateOverview();
}

// ── Status indicator ──────────────────────────────────────────────────────────

async function checkHealth() {
  const dot  = document.getElementById('status-dot');
  const text = document.getElementById('status-text');
  try {
    const data = await API.health();
    const ok   = data.status === 'ok';
    dot.className  = `status-dot ${ok ? 'online' : 'offline'}`;
    text.textContent = ok ? 'Connected' : 'DB Error';
  } catch {
    dot.className  = 'status-dot offline';
    text.textContent = 'Offline';
  }
}

// ── Stats + overview ──────────────────────────────────────────────────────────

async function updateStats() {
  try {
    const s = await API.stats();

    setText('stat-events-24h',  s.events_last_24h?.toLocaleString() ?? '—');
    setText('stat-alerts-open', s.alerts_open?.toLocaleString()     ?? '—');
    setText('stat-critical',    s.alerts_by_severity?.CRITICAL ?? 0);
    setText('stat-unique-ips',  s.unique_ips?.toLocaleString()      ?? '—');

    // Update tab badge
    const openCount = s.alerts_open || 0;
    const badge = document.getElementById('alerts-tab-badge');
    if (badge) {
      badge.textContent = openCount > 99 ? '99+' : openCount;
      badge.classList.toggle('visible', openCount > 0);
    }

    return s;
  } catch (err) {
    console.error('updateStats failed:', err);
  }
}

async function updateOverview() {
  try {
    const s = await API.stats();
    if (!s) return;

    Charts.updateTimelineChart(s.events_per_hour   || []);
    Charts.updateEventTypesChart(s.events_by_type  || {});

    // Recent alerts (open, last 5)
    const { alerts } = await API.alerts({ status: 'open', limit: 5 });
    Alerts.renderRecentAlerts(alerts);
  } catch (err) {
    console.error('updateOverview failed:', err);
  }
}

// ── Events table ──────────────────────────────────────────────────────────────

window.loadEvents = async function (filters = null, page = null) {
  if (filters !== null) { _eventFilters = filters; _eventsPage = 0; }
  if (page    !== null) { _eventsPage   = page; }

  const tbody = document.getElementById('events-table-body');
  if (!tbody) return;

  setLoading(tbody, 7);

  try {
    const opts = {
      limit:  EVENTS_PAGE_SIZE,
      offset: _eventsPage * EVENTS_PAGE_SIZE,
      ..._eventFilters,
    };

    const data = await API.events(opts);
    _totalEvents = data.total;
    renderEventsTable(data.events);
    renderEventsPagination(data.total, _eventsPage);
  } catch (err) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="7">Error: ${escHtml(err.message)}</td></tr>`;
  }
};

function renderEventsTable(events) {
  const tbody = document.getElementById('events-table-body');
  if (!tbody) return;

  if (!events || events.length === 0) {
    tbody.innerHTML = '<tr class="empty-row"><td colspan="7">No events found</td></tr>';
    return;
  }

  tbody.innerHTML = events.map(e => {
    const details = buildEventDetails(e);
    return `
      <tr>
        <td class="mono text-sm text-muted">${fmtTime(e.timestamp)}</td>
        <td><span class="pill pill-${e.event_type}">${escHtml(e.source)}</span></td>
        <td class="mono text-sm">${escHtml(e.ip_address || '—')}</td>
        <td class="text-sm">${escHtml(e.username || '—')}</td>
        <td><span class="pill pill-${e.event_type}">${escHtml(e.event_type)}</span></td>
        <td class="text-sm text-muted">${details}</td>
      </tr>
    `;
  }).join('');
}

function buildEventDetails(e) {
  if (e.event_type === 'http_request') {
    const status = e.http_status;
    const colour = status >= 500 ? '#ef4444' : status >= 400 ? '#f59e0b' : '#22c55e';
    return `<span style="color:${colour};font-family:var(--mono)">${status}</span> `
         + `${escHtml(e.http_method || '')} ${escHtml(e.http_path || '')}`;
  }
  if (e.event_type === 'ssh_failed')  return `Failed login for <strong>${escHtml(e.username || '?')}</strong>`;
  if (e.event_type === 'ssh_success') return `Login by <strong>${escHtml(e.username || '?')}</strong>`;
  if (e.event_type === 'sudo')        return `sudo: <span class="mono">${escHtml(e.http_path || '')}</span>`;
  return '';
}

function renderEventsPagination(total, page) {
  const el = document.getElementById('events-pagination');
  if (!el) return;

  const totalPages = Math.max(1, Math.ceil(total / EVENTS_PAGE_SIZE));
  const showing    = Math.min(EVENTS_PAGE_SIZE, total - page * EVENTS_PAGE_SIZE);

  el.innerHTML = `
    <span>Showing ${(page * EVENTS_PAGE_SIZE + 1).toLocaleString()}–${(page * EVENTS_PAGE_SIZE + showing).toLocaleString()} of ${total.toLocaleString()}</span>
    <div class="pagination-controls">
      <button class="btn btn-ghost btn-sm" onclick="loadEvents(null,${page - 1})" ${page === 0 ? 'disabled' : ''}>← Prev</button>
      <span style="color:var(--text-muted);font-size:0.8rem">Page ${page + 1} / ${totalPages}</span>
      <button class="btn btn-ghost btn-sm" onclick="loadEvents(null,${page + 1})" ${page >= totalPages - 1 ? 'disabled' : ''}>Next →</button>
    </div>
  `;
}

// ── Alerts tab ────────────────────────────────────────────────────────────────

window.loadAlerts = async function (filters = {}) {
  const tbody = document.getElementById('alerts-table-body');
  if (!tbody) return;

  setLoading(tbody, 9);
  try {
    const { alerts } = await API.alerts({ limit: 200, ...filters });
    Alerts.renderAlertsTable(alerts);
  } catch (err) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="9">Error: ${escHtml(err.message)}</td></tr>`;
  }
};

// ── Top IPs tab ───────────────────────────────────────────────────────────────

window.loadTopIPs = async function () {
  try {
    const s = await API.stats();
    if (!s) return;

    Charts.updateTopIPsChart(s.top_source_ips || []);
    renderTopIPsTable(s.top_source_ips || []);
  } catch (err) {
    console.error('loadTopIPs failed:', err);
  }
};

function renderTopIPsTable(topIPs) {
  const tbody = document.getElementById('topips-table-body');
  if (!tbody) return;

  if (!topIPs || topIPs.length === 0) {
    tbody.innerHTML = '<tr class="empty-row"><td colspan="3">No data</td></tr>';
    return;
  }

  tbody.innerHTML = topIPs.map(row => `
    <tr>
      <td class="mono">${escHtml(row.ip_address)}</td>
      <td style="text-align:right">${row.event_count.toLocaleString()}</td>
      <td>
        <a href="#" class="btn btn-ghost btn-sm"
           onclick="event.preventDefault(); switchTab('events');
                    document.getElementById('filter-ip').value='${escHtml(row.ip_address)}';
                    loadEvents({ip:'${escHtml(row.ip_address)}'})">
          Filter Events
        </a>
      </td>
    </tr>
  `).join('');
}

// ── Filter wiring ─────────────────────────────────────────────────────────────

function initEventFilters() {
  const applyBtn = document.getElementById('events-filter-apply');
  if (!applyBtn) return;

  applyBtn.addEventListener('click', () => {
    const filters = {
      source: document.getElementById('filter-source')?.value || '',
      type:   document.getElementById('filter-type')?.value   || '',
      ip:     document.getElementById('filter-ip')?.value?.trim() || '',
    };
    loadEvents(filters);
  });
}

// ── Polling ───────────────────────────────────────────────────────────────────

async function poll() {
  await updateStats();
  await checkHealth();

  const activeTab = getActiveTab();
  if (activeTab === 'overview') await updateOverview();
  if (activeTab === 'alerts')   await loadAlerts();
  if (activeTab === 'events')   await loadEvents();
  if (activeTab === 'topips')   await loadTopIPs();

  const el = document.getElementById('last-updated');
  if (el) el.textContent = `Updated ${new Date().toLocaleTimeString()}`;
}

// ── Bootstrap ─────────────────────────────────────────────────────────────────

async function boot() {
  // Wire tabs
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  // Wire filters
  initEventFilters();
  Alerts.initAlertFilters();

  // Initial data load
  await checkHealth();
  const s = await updateStats();

  if (s) {
    Charts.updateTimelineChart(s.events_per_hour  || []);
    Charts.updateEventTypesChart(s.events_by_type || {});
    const { alerts } = await API.alerts({ status: 'open', limit: 5 }).catch(() => ({ alerts: [] }));
    Alerts.renderRecentAlerts(alerts);
  }

  await loadEvents();

  setInterval(poll, POLL_INTERVAL_MS);
}

document.addEventListener('DOMContentLoaded', boot);

// ── Utilities ─────────────────────────────────────────────────────────────────

function setText(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val;
}

function setLoading(tbody, cols) {
  tbody.innerHTML = `<tr class="loading-row"><td colspan="${cols}"><span class="spinner"></span> Loading…</td></tr>`;
}

function fmtTime(iso) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString(undefined, {
      month: 'short', day: 'numeric',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
    });
  } catch { return iso; }
}

function escHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// Expose for onclick handlers in HTML
window.switchTab = switchTab;
