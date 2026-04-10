'use strict';

module.exports = {
  PORT:        process.env.PORT        || 3000,
  DB_PATH:     process.env.SIEM_DB_PATH || '../data/siem.db',
  CORS_ORIGIN: process.env.CORS_ORIGIN  || '*',
};
