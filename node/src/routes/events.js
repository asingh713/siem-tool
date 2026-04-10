'use strict';

const express = require('express');
const db      = require('../db');

const router = express.Router();

const MAX_LIMIT = 1000;

/**
 * GET /api/events
 * Query params: limit, offset, source, ip, type, since
 */
router.get('/', (req, res, next) => {
  try {
    const limit  = Math.min(parseInt(req.query.limit  || '100', 10), MAX_LIMIT);
    const offset = parseInt(req.query.offset || '0', 10);

    const conditions = [];
    const params     = [];

    if (req.query.source) {
      conditions.push('source = ?');
      params.push(req.query.source);
    }
    if (req.query.ip) {
      conditions.push('ip_address = ?');
      params.push(req.query.ip);
    }
    if (req.query.type) {
      conditions.push('event_type = ?');
      params.push(req.query.type);
    }
    if (req.query.since) {
      conditions.push('timestamp >= ?');
      params.push(req.query.since);
    }

    const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';

    const { total } = db
      .prepare(`SELECT COUNT(*) AS total FROM log_events ${where}`)
      .get(...params);

    const events = db
      .prepare(
        `SELECT id, timestamp, ingested_at, source, source_file, log_level,
                host, ip_address, username, event_type,
                http_method, http_path, http_status, http_bytes
         FROM log_events
         ${where}
         ORDER BY timestamp DESC
         LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset);

    res.json({ total, limit, offset, events });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
