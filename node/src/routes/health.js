'use strict';

const express = require('express');
const db      = require('../db');
const config  = require('../config');

const router = express.Router();
const START  = Date.now();

/**
 * GET /api/health
 * Returns service health, DB path, and uptime.
 */
router.get('/', (req, res) => {
  // Probe the DB with a lightweight query to verify connectivity
  let dbStatus = 'ok';
  try {
    db.prepare('SELECT 1').get();
  } catch (err) {
    dbStatus = `error: ${err.message}`;
  }

  res.json({
    status:          dbStatus === 'ok' ? 'ok' : 'degraded',
    db_status:       dbStatus,
    db_path:         config.DB_PATH,
    uptime_seconds:  Math.floor((Date.now() - START) / 1000),
    timestamp:       new Date().toISOString(),
  });
});

module.exports = router;
