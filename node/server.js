'use strict';

const express       = require('express');
const cors          = require('cors');
const path          = require('path');
const config        = require('./src/config');
const requestLogger = require('./src/middleware/requestLogger');
const errorHandler  = require('./src/middleware/errorHandler');

// Route modules
const healthRouter  = require('./src/routes/health');
const statsRouter   = require('./src/routes/stats');
const eventsRouter  = require('./src/routes/events');
const alertsRouter  = require('./src/routes/alerts');

const app = express();

// ---------------------------------------------------------------------------
// Global middleware
// ---------------------------------------------------------------------------
app.use(cors({ origin: config.CORS_ORIGIN }));
app.use(express.json());
app.use(requestLogger);

// ---------------------------------------------------------------------------
// API routes
// ---------------------------------------------------------------------------
app.use('/api/health',  healthRouter);
app.use('/api/stats',   statsRouter);
app.use('/api/events',  eventsRouter);
app.use('/api/alerts',  alertsRouter);

// ---------------------------------------------------------------------------
// Static dashboard
// ---------------------------------------------------------------------------
app.use(express.static(path.join(__dirname, 'public')));

// Catch-all: serve index.html for any unmatched route (SPA fallback)
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ---------------------------------------------------------------------------
// Error handler (must be last)
// ---------------------------------------------------------------------------
app.use(errorHandler);

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------
app.listen(config.PORT, () => {
  console.log(`SIEM dashboard running at http://localhost:${config.PORT}`);
  console.log(`API available at   http://localhost:${config.PORT}/api`);
});

module.exports = app;
