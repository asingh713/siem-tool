'use strict';

const Database = require('better-sqlite3');
const path     = require('path');
const config   = require('./config');

// Resolve DB path relative to the node/ directory so it always points to
// data/siem.db in the repo root, regardless of working directory.
const dbPath = path.resolve(__dirname, '..', config.DB_PATH);

const db = new Database(dbPath, { verbose: null });

// Enable WAL mode for concurrent Python writes + Node reads
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.pragma('synchronous = NORMAL');

module.exports = db;
