'use strict';

const express = require('express');
const db      = require('../db');

const router = express.Router();

/**
 * GET /api/stats
 * Aggregated statistics for the overview dashboard.
 */
router.get('/', (req, res, next) => {
  try {
    // --- Events in last 24 hours ---
    const { events_last_24h } = db
      .prepare(`SELECT COUNT(*) AS events_last_24h
                FROM log_events
                WHERE timestamp >= datetime('now', '-24 hours')`)
      .get();

    // --- Open alert count ---
    const { alerts_open } = db
      .prepare(`SELECT COUNT(*) AS alerts_open FROM alerts WHERE status = 'open'`)
      .get();

    // --- Alerts by severity (open only) ---
    const severityRows = db
      .prepare(`SELECT severity, COUNT(*) AS cnt
                FROM alerts
                WHERE status = 'open'
                GROUP BY severity`)
      .all();

    const alerts_by_severity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const row of severityRows) {
      alerts_by_severity[row.severity] = row.cnt;
    }

    // --- Top 10 source IPs by event count (last 24 h) ---
    const top_source_ips = db
      .prepare(`SELECT ip_address, COUNT(*) AS event_count
                FROM log_events
                WHERE timestamp >= datetime('now', '-24 hours')
                  AND ip_address IS NOT NULL
                GROUP BY ip_address
                ORDER BY event_count DESC
                LIMIT 10`)
      .all();

    // --- Events by type (last 24 h) ---
    const typeRows = db
      .prepare(`SELECT event_type, COUNT(*) AS cnt
                FROM log_events
                WHERE timestamp >= datetime('now', '-24 hours')
                GROUP BY event_type`)
      .all();

    const events_by_type = {};
    for (const row of typeRows) {
      events_by_type[row.event_type] = row.cnt;
    }

    // --- Events per hour for the last 24 hours ---
    const events_per_hour = db
      .prepare(`SELECT strftime('%Y-%m-%dT%H:00:00Z', timestamp) AS hour,
                       COUNT(*) AS count
                FROM log_events
                WHERE timestamp >= datetime('now', '-24 hours')
                GROUP BY hour
                ORDER BY hour ASC`)
      .all();

    // --- Unique source IPs in last 24 h ---
    const { unique_ips } = db
      .prepare(`SELECT COUNT(DISTINCT ip_address) AS unique_ips
                FROM log_events
                WHERE timestamp >= datetime('now', '-24 hours')
                  AND ip_address IS NOT NULL`)
      .get();

    res.json({
      events_last_24h,
      alerts_open,
      alerts_by_severity,
      unique_ips,
      top_source_ips,
      events_by_type,
      events_per_hour,
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
