'use strict';

/**
 * alerts.js — Alert table rendering, severity badges, and acknowledge logic.
 */

// ── Helpers ──────────────────────────────────────────────────────────────────

function severityBadge(sev) {
  return `<span class="badge badge-${sev}">${sev}</span>`;
}

function statusBadge(status) {
  return `<span class="badge badge-status-${status}">${status}</span>`;
}

function fmtTime(iso) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString(undefined, {
      month:  'short', day: 'numeric',
      hour:   '2-digit', minute: '2-digit', second: '2-digit',
    });
  } catch { return iso; }
}

// ── Mini alert table (overview tab) ─────────────────────────────────────────

function renderRecentAlerts(alerts) {
  const tbody = document.getElementById('recent-alerts-body');
  if (!tbody) return;

  if (!alerts || alerts.length === 0) {
    tbody.innerHTML = '<tr class="empty-row"><td colspan="5">No recent alerts</td></tr>';
    return;
  }

  tbody.innerHTML = alerts.slice(0, 5).map(a => `
    <tr>
      <td>${severityBadge(a.severity)}</td>
      <td>${escHtml(a.title)}</td>
      <td class="mono text-muted">${escHtml(a.source_ip || '—')}</td>
      <td>${fmtTime(a.last_seen)}</td>
      <td>${statusBadge(a.status)}</td>
    </tr>
  `).join('');
}

// ── Full alert table (alerts tab) ────────────────────────────────────────────

let _alertFilters = { status: '', severity: '' };

function renderAlertsTable(alerts) {
  const tbody = document.getElementById('alerts-table-body');
  if (!tbody) return;

  if (!alerts || alerts.length === 0) {
    tbody.innerHTML = '<tr class="empty-row"><td colspan="9">No alerts found</td></tr>';
    return;
  }

  tbody.innerHTML = alerts.map(a => {
    const ackDisabled = a.status !== 'open' ? 'disabled' : '';
    return `
      <tr data-alert-id="${a.id}">
        <td>${severityBadge(a.severity)}</td>
        <td class="text-sm mono">${escHtml(a.rule_id)}</td>
        <td>
          <div style="font-weight:500">${escHtml(a.title)}</div>
          <div class="text-sm text-muted alert-description">${escHtml(a.description)}</div>
        </td>
        <td class="mono text-sm">${escHtml(a.source_ip || '—')}</td>
        <td style="text-align:center">${a.event_count.toLocaleString()}</td>
        <td class="text-sm text-muted">${fmtTime(a.first_seen)}</td>
        <td class="text-sm text-muted">${fmtTime(a.last_seen)}</td>
        <td>${statusBadge(a.status)}</td>
        <td>
          <button class="btn btn-ack btn-ack-${a.id}" ${ackDisabled}
                  onclick="Alerts.acknowledge(${a.id}, this)">
            Acknowledge
          </button>
        </td>
      </tr>
    `;
  }).join('');
}

// ── Acknowledge handler ───────────────────────────────────────────────────────

async function acknowledge(id, btn) {
  btn.disabled = true;
  btn.textContent = '…';
  try {
    await window.API.acknowledgeAlert(id, { status: 'acknowledged' });
    // Refresh the alerts table
    await window.loadAlerts();
  } catch (err) {
    btn.textContent = 'Acknowledge';
    btn.disabled    = false;
    console.error('Acknowledge failed:', err);
    alert(`Failed to acknowledge alert: ${err.message}`);
  }
}

// ── Filter wiring ────────────────────────────────────────────────────────────

function initAlertFilters() {
  const applyBtn = document.getElementById('alerts-filter-apply');
  if (applyBtn) {
    applyBtn.addEventListener('click', async () => {
      _alertFilters.status   = document.getElementById('filter-alert-status')?.value   || '';
      _alertFilters.severity = document.getElementById('filter-alert-severity')?.value || '';
      await window.loadAlerts(_alertFilters);
    });
  }
}

// ── Escape HTML ───────────────────────────────────────────────────────────────
function escHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// Expose
window.Alerts = { renderRecentAlerts, renderAlertsTable, acknowledge, initAlertFilters };
