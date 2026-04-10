'use strict';

/**
 * charts.js — Chart.js initialisation and update helpers.
 *
 * Three charts:
 *   timelineChart   — Line chart: events per hour (last 24 h)
 *   eventTypesChart — Doughnut chart: event type breakdown
 *   topIPsChart     — Horizontal bar chart: top 10 IPs
 */

// Shared Chart.js defaults for the dark theme
Chart.defaults.color            = '#94a3b8';
Chart.defaults.borderColor      = '#334155';
Chart.defaults.font.family      = "'Inter', 'Segoe UI', system-ui, sans-serif";
Chart.defaults.font.size        = 12;
Chart.defaults.plugins.legend.labels.color = '#94a3b8';

// ── Colour palettes ──────────────────────────────────────────────────────────
const EVENT_TYPE_COLOURS = {
  ssh_failed:   '#ef4444',
  ssh_success:  '#22c55e',
  http_request: '#3b82f6',
  sudo:         '#f59e0b',
};

const BAR_COLOURS = [
  '#3b82f6', '#6366f1', '#8b5cf6', '#a855f7', '#ec4899',
  '#ef4444', '#f59e0b', '#22c55e', '#14b8a6', '#06b6d4',
];

// ── timelineChart ────────────────────────────────────────────────────────────
let timelineChart = null;

function initTimelineChart() {
  const ctx = document.getElementById('timelineChart');
  if (!ctx) return;

  timelineChart = new Chart(ctx, {
    type: 'line',
    data: {
      labels:   [],
      datasets: [{
        label:           'Events',
        data:            [],
        borderColor:     '#3b82f6',
        backgroundColor: 'rgba(59,130,246,0.12)',
        borderWidth:     2,
        pointRadius:     3,
        pointHoverRadius: 5,
        tension:         0.35,
        fill:            true,
      }],
    },
    options: {
      responsive:          true,
      maintainAspectRatio: false,
      interaction:         { mode: 'index', intersect: false },
      plugins: {
        legend:  { display: false },
        tooltip: {
          backgroundColor: '#1e293b',
          titleColor:      '#f1f5f9',
          bodyColor:       '#94a3b8',
          borderColor:     '#334155',
          borderWidth:     1,
        },
      },
      scales: {
        x: {
          grid:  { color: 'rgba(51,65,85,0.5)' },
          ticks: {
            maxTicksLimit: 12,
            callback(val, idx) {
              const label = this.getLabelForValue(val);
              if (!label) return '';
              return label.slice(11, 16);   // "HH:MM" from ISO string
            },
          },
        },
        y: {
          grid:      { color: 'rgba(51,65,85,0.5)' },
          beginAtZero: true,
          ticks:     { precision: 0 },
        },
      },
    },
  });
}

function updateTimelineChart(eventsPerHour) {
  if (!timelineChart) initTimelineChart();
  if (!timelineChart) return;

  timelineChart.data.labels   = eventsPerHour.map(r => r.hour);
  timelineChart.data.datasets[0].data = eventsPerHour.map(r => r.count);
  timelineChart.update('none');
}

// ── eventTypesChart ──────────────────────────────────────────────────────────
let eventTypesChart = null;

function initEventTypesChart() {
  const ctx = document.getElementById('eventTypesChart');
  if (!ctx) return;

  eventTypesChart = new Chart(ctx, {
    type: 'doughnut',
    data: { labels: [], datasets: [{ data: [], backgroundColor: [], borderWidth: 2, borderColor: '#1e293b' }] },
    options: {
      responsive:          true,
      maintainAspectRatio: false,
      cutout:              '65%',
      plugins: {
        legend: {
          position: 'bottom',
          labels: { padding: 12, usePointStyle: true, pointStyleWidth: 8 },
        },
        tooltip: {
          backgroundColor: '#1e293b',
          titleColor:      '#f1f5f9',
          bodyColor:       '#94a3b8',
          borderColor:     '#334155',
          borderWidth:     1,
        },
      },
    },
  });
}

function updateEventTypesChart(eventsByType) {
  if (!eventTypesChart) initEventTypesChart();
  if (!eventTypesChart) return;

  const labels = Object.keys(eventsByType);
  const data   = Object.values(eventsByType);
  const colours = labels.map(l => EVENT_TYPE_COLOURS[l] || '#64748b');

  eventTypesChart.data.labels                        = labels;
  eventTypesChart.data.datasets[0].data              = data;
  eventTypesChart.data.datasets[0].backgroundColor   = colours;
  eventTypesChart.update('none');
}

// ── topIPsChart ──────────────────────────────────────────────────────────────
let topIPsChart = null;

function initTopIPsChart() {
  const ctx = document.getElementById('topIPsChart');
  if (!ctx) return;

  topIPsChart = new Chart(ctx, {
    type: 'bar',
    data: { labels: [], datasets: [{ label: 'Events', data: [], backgroundColor: BAR_COLOURS, borderWidth: 0, borderRadius: 4 }] },
    options: {
      indexAxis: 'y',
      responsive:          true,
      maintainAspectRatio: false,
      plugins: {
        legend:  { display: false },
        tooltip: {
          backgroundColor: '#1e293b',
          titleColor:      '#f1f5f9',
          bodyColor:       '#94a3b8',
          borderColor:     '#334155',
          borderWidth:     1,
        },
      },
      scales: {
        x: {
          grid:        { color: 'rgba(51,65,85,0.5)' },
          beginAtZero: true,
          ticks:       { precision: 0 },
        },
        y: {
          grid: { display: false },
          ticks: {
            font: { family: "'JetBrains Mono','Fira Code','Courier New',monospace", size: 11 },
          },
        },
      },
    },
  });
}

function updateTopIPsChart(topIPs) {
  if (!topIPsChart) initTopIPsChart();
  if (!topIPsChart) return;

  const labels = topIPs.map(r => r.ip_address);
  const data   = topIPs.map(r => r.event_count);

  topIPsChart.data.labels            = labels;
  topIPsChart.data.datasets[0].data  = data;
  topIPsChart.update('none');
}

// Expose to main.js
window.Charts = { updateTimelineChart, updateEventTypesChart, updateTopIPsChart };
