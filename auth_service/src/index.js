'use strict';

// =============================================================================
// index.js  —  Application bootstrap.
// -----------------------------------------------------------------------------
// What this file does, in order:
//   1) Build the Express app (middleware order is important — see below)
//   2) Start listening on the configured port
//   3) Wire SIGTERM/SIGINT for graceful shutdown
//   4) Catch process-level unhandledRejection / uncaughtException
//
// Why the middleware order matters:
//   * helmet & cors run FIRST so security headers are set on every response
//     (including ones that error out later).
//   * Body parsers BEFORE cookie-parser BEFORE request-id BEFORE pino-http.
//     This way the logger has req.id, the cookie value is parsed, and the
//     JSON body is available for downstream validators.
//   * Routes come next.
//   * 404 catcher and global error handler are LAST. Express needs the
//     error handler to be the final middleware (4-arg signature).
// =============================================================================

const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const pinoHttp = require('pino-http');

const config = require('./config/env');
const logger = require('./utils/logger');
const db = require('./db/pool');
const redisClient = require('./db/redis');
const { buildRouter } = require('./routes');
const { requestId } = require('./middleware/request-id');
const { notFound, errorHandler } = require('./middleware/error-handler');

// -----------------------------------------------------------------------------
// buildApp() — pure construction. Exported separately so tests can mount
// the app in-process (supertest) without starting the listener.
// -----------------------------------------------------------------------------
function buildApp() {
  const app = express();

  // We sit behind a load balancer / API gateway in real deploys. With
  // trust proxy = 1, Express reads `X-Forwarded-For` and exposes the
  // REAL client IP as req.ip. Without this, req.ip would be the LB's
  // internal IP — useless for rate limiting / audit.
  // The "1" means "trust ONE proxy hop". Tighten in prod to your topology.
  app.set('trust proxy', 1);

  // Hide "X-Powered-By: Express" — small information disclosure, no upside
  // to leaking the framework name.
  app.disable('x-powered-by');

  // helmet sets a stack of security headers (HSTS, X-Frame-Options, etc.).
  //   - contentSecurityPolicy is disabled in dev because it interferes with
  //     local tooling. Enable in prod (set to undefined → helmet defaults).
  //   - crossOriginEmbedderPolicy off because we don't serve assets that
  //     need it; turning it on can break embedded resources.
  app.use(
    helmet({
      contentSecurityPolicy: config.nodeEnv === 'production' ? undefined : false,
      crossOriginEmbedderPolicy: false,
    }),
  );

  // CORS — in prod we LOCK this down to known origins (api.stripeclone.com).
  // For dev convenience we reflect the request origin. credentials:true is
  // required because we use the trust-device cookie.
  app.use(
    cors({
      origin: config.nodeEnv === 'production' ? false : true,
      credentials: true,
      methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
      // Expose x-request-id so the browser can read it from JS (for support).
      exposedHeaders: ['x-request-id'],
    }),
  );

  // Body parsers. 256kb cap — auth payloads are tiny; a bigger limit would
  // just expand DoS surface (memory amplification).
  app.use(express.json({ limit: '256kb' }));
  app.use(express.urlencoded({ extended: false, limit: '256kb' }));

  // cookieParser populates req.cookies so the trust-device cookie can be read.
  app.use(cookieParser());

  // Sets req.id — must run BEFORE pino-http so the logger picks it up.
  app.use(requestId);

  // Per-request structured logging. Every line carries req.id automatically.
  app.use(
    pinoHttp({
      logger,
      // Reuse the id we already set in requestId middleware. Without this
      // pino-http would mint a different one and we'd have TWO ids per request.
      genReqId: (req) => req.id,
      // Tune log levels by response status — keeps healthy traffic quiet.
      customLogLevel: (_req, res, err) => {
        if (err || res.statusCode >= 500) return 'error';
        if (res.statusCode >= 400) return 'warn';
        return 'info';
      },
      serializers: {
        // Slim req — full headers would be noisy and accidentally include
        // (already-redacted) Authorization. Stick to what's useful.
        req(req) {
          return { method: req.method, url: req.url, remoteAddress: req.remoteAddress, id: req.id };
        },
      },
    }),
  );

  // All the actual routes.
  app.use(buildRouter());

  // 404 + global error handler are LAST. Express error handlers must come
  // after all other middleware.
  app.use(notFound);
  app.use(errorHandler);

  return app;
}

// -----------------------------------------------------------------------------
// start() — open the listening socket and wire process signals.
// -----------------------------------------------------------------------------
async function start() {
  const app = buildApp();

  const server = app.listen(config.port, () => {
    logger.info(
      { port: config.port, env: config.nodeEnv },
      `auth_service listening on :${config.port}`,
    );
  });

  /**
   * Graceful shutdown:
   *   1) Stop accepting new connections (server.close).
   *   2) Wait for in-flight requests to finish.
   *   3) Close DB pool + Redis client.
   *   4) Exit cleanly.
   *
   * If anything hangs for >10s, force-exit with code 1 — better to be
   * killed by the orchestrator than to keep a half-stuck pod alive.
   */
  function shutdown(signal) {
    logger.warn({ signal }, 'Shutting down');
    server.close(async () => {
      try {
        await db.close();
      } catch (err) {
        logger.error({ err }, 'DB close failed');
      }
      try {
        await redisClient.close();
      } catch (err) {
        logger.error({ err }, 'Redis close failed');
      }
      process.exit(0);
    });
    // unref() so this timer doesn't itself keep the process alive.
    setTimeout(() => process.exit(1), 10_000).unref();
  }

  // k8s sends SIGTERM during pod termination; Ctrl-C sends SIGINT.
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));

  // Last-resort safety nets. These should be RARE — if either fires, fix
  // the underlying bug rather than relying on the handler.
  process.on('unhandledRejection', (reason) => {
    logger.error({ reason: reason && reason.stack ? reason.stack : reason }, 'unhandledRejection');
  });
  process.on('uncaughtException', (err) => {
    // After uncaughtException the process state is corrupt — best to die.
    logger.fatal({ err }, 'uncaughtException');
    process.exit(1);
  });
}

// Only auto-start when run directly (not when required by tests).
if (require.main === module) {
  start().catch((err) => {
    // Pino may not have flushed yet, so write directly to stderr.
    // eslint-disable-next-line no-console
    console.error('Fatal bootstrap error:', err);
    process.exit(1);
  });
}

module.exports = { buildApp };
