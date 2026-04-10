'use strict';

const express = require('express');
const db      = require('../db');

const router = express.Router();

/**
 * GET /api/alerts
 * Query params: status, severity, limit (default 100), since
 */
router.get('/', (req, res, next) => {
  try {
    const limit = Math.min(parseInt(req.query.limit || '100', 10), 500);

    const conditions = [];
    const params     = [];

    if (req.query.status) {
      conditions.push('status = ?');
      params.push(req.query.status);
    }
    if (req.query.severity) {
      conditions.push('severity = ?');
      params.push(req.query.severity);
    }
    if (req.query.since) {
      conditions.push('created_at >= ?');
      params.push(req.query.since);
    }

    const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';

    const { total } = db
      .prepare(`SELECT COUNT(*) AS total FROM alerts ${where}`)
      .get(...params);

    const alerts = db
      .prepare(
        `SELECT id, created_at, rule_id, severity, title, description,
                source_ip, source_user, event_count, first_seen, last_seen,
                status, acknowledged_at, notes
         FROM alerts
         ${where}
         ORDER BY
           CASE severity
             WHEN 'CRITICAL' THEN 1
             WHEN 'HIGH'     THEN 2
             WHEN 'MEDIUM'   THEN 3
             WHEN 'LOW'      THEN 4
             ELSE 5
           END,
           created_at DESC
         LIMIT ?`
      )
      .all(...params, limit);

    res.json({ total, alerts });
  } catch (err) {
    next(err);
  }
});

/**
 * PATCH /api/alerts/:id
 * Body: { status, notes }
 * Allowed statuses: open, acknowledged, closed
 */
router.patch('/:id', (req, res, next) => {
  try {
    const id             = parseInt(req.params.id, 10);
    const { status, notes } = req.body || {};

    const VALID_STATUSES = ['open', 'acknowledged', 'closed'];
    if (status && !VALID_STATUSES.includes(status)) {
      return res.status(400).json({ error: `Invalid status. Must be one of: ${VALID_STATUSES.join(', ')}` });
    }

    const existing = db.prepare('SELECT id FROM alerts WHERE id = ?').get(id);
    if (!existing) {
      return res.status(404).json({ error: 'Alert not found' });
    }

    const fields = [];
    const params = [];

    if (status) {
      fields.push('status = ?');
      params.push(status);
      if (status === 'acknowledged') {
        fields.push('acknowledged_at = ?');
        params.push(new Date().toISOString());
      }
    }
    if (notes !== undefined) {
      fields.push('notes = ?');
      params.push(notes);
    }

    if (fields.length === 0) {
      return res.status(400).json({ error: 'No valid fields to update' });
    }

    params.push(id);
    db.prepare(`UPDATE alerts SET ${fields.join(', ')} WHERE id = ?`).run(...params);

    const updated = db
      .prepare('SELECT * FROM alerts WHERE id = ?')
      .get(id);

    res.json(updated);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
