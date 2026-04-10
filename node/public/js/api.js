'use strict';

/**
 * api.js — Fetch wrappers for all SIEM API endpoints.
 *
 * All functions return parsed JSON or throw an Error with a human-readable
 * message so callers can display it.
 */

const API_BASE = '/api';

async function _get(path, params = {}) {
  const url = new URL(API_BASE + path, window.location.origin);
  Object.entries(params).forEach(([k, v]) => {
    if (v !== null && v !== undefined && v !== '') {
      url.searchParams.set(k, v);
    }
  });

  const res = await fetch(url.toString());
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `HTTP ${res.status}: ${res.statusText}`);
  }
  return res.json();
}

async function _patch(path, body = {}) {
  const res = await fetch(API_BASE + path, {
    method:  'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body:    JSON.stringify(body),
  });
  if (!res.ok) {
    const b = await res.json().catch(() => ({}));
    throw new Error(b.error || `HTTP ${res.status}: ${res.statusText}`);
  }
  return res.json();
}

// --------------------------------------------------------------------------
// Public API
// --------------------------------------------------------------------------

/** GET /api/health */
window.API = {

  health() {
    return _get('/health');
  },

  /** GET /api/stats */
  stats() {
    return _get('/stats');
  },

  /**
   * GET /api/events
   * @param {Object} opts - { limit, offset, source, ip, type, since }
   */
  events(opts = {}) {
    return _get('/events', opts);
  },

  /**
   * GET /api/alerts
   * @param {Object} opts - { status, severity, limit, since }
   */
  alerts(opts = {}) {
    return _get('/alerts', opts);
  },

  /**
   * PATCH /api/alerts/:id
   * @param {number} id
   * @param {{ status?: string, notes?: string }} body
   */
  acknowledgeAlert(id, body = {}) {
    return _patch(`/alerts/${id}`, body);
  },
};
