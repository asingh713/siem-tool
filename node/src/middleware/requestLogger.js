'use strict';

/**
 * Minimal request logging middleware.
 * Logs method, path, status code, and response time.
 */
module.exports = function requestLogger(req, res, next) {
  const start = Date.now();
  res.on('finish', () => {
    const ms = Date.now() - start;
    console.log(
      `[${new Date().toISOString()}] ${req.method} ${req.path} ${res.statusCode} — ${ms}ms`
    );
  });
  next();
};
