'use strict';

// =============================================================================
// logger.js  —  Structured logging with secret redaction.
// -----------------------------------------------------------------------------
// Why pino (and not console.log)?
//   * Structured JSON output → ingestion into ELK / Datadog / Loki is trivial.
//   * Very fast — minimal overhead on the hot path.
//   * Built-in redaction of sensitive paths (next section).
//
// Why structured logs in fintech?
//   * Compliance: we need to be able to ANSWER "what happened to user X on
//     date Y" with confidence. Free-form printf logs are unsearchable.
//   * Tracing: every line carries `requestId` so we can stitch one user's
//     request across the whole stack.
// =============================================================================

const pino = require('pino');
const config = require('../config/env');

// -----------------------------------------------------------------------------
// REDACT_PATHS — paths whose values must never appear in a log line.
//
// Pino walks each logged object and replaces these paths with "[REDACTED]"
// before serialization. This is a defense-in-depth measure: developers
// occasionally `logger.info({ user })` where `user` happens to contain a
// password hash, and that should never end up in our log store.
//
// Pino syntax:
//   * "req.body.password"  → exact path
//   * "*.passwordHash"     → any object with a passwordHash property
// -----------------------------------------------------------------------------
const REDACT_PATHS = [
  // Inbound request — credentials in body + auth headers
  'req.headers.authorization',
  'req.headers.cookie',
  'req.body.password',
  'req.body.newPassword',
  'req.body.currentPassword',
  'req.body.refreshToken',
  'req.body.code',
  'req.body.totpCode',
  'req.body.recoveryCode',
  // Outbound response — cookies often carry secrets (trust token, session id)
  'res.headers["set-cookie"]',
  // Internal objects: anything matching these property names, anywhere
  'password',
  'passwordHash',
  'password_hash',
  'secret',
  'secret_ciphertext',
  'wrapped_dek',
  'refreshToken',
];

// -----------------------------------------------------------------------------
// Logger instance.
//
// `base` adds these fields to EVERY log line — useful when many services
// dump into the same log store and you want to filter by service.
//
// `transport: pino-pretty` runs only in development for human-friendly output.
// In production we emit pure JSON which a log shipper (Vector, Fluent Bit)
// will pick up. NEVER use pino-pretty in prod — it's much slower.
// -----------------------------------------------------------------------------
const logger = pino({
  level: config.logLevel,
  redact: { paths: REDACT_PATHS, censor: '[REDACTED]' },
  base: { service: 'auth_service', env: config.nodeEnv },
  transport:
    config.nodeEnv === 'development'
      ? {
          target: 'pino-pretty',
          options: { singleLine: true, colorize: true, translateTime: 'SYS:HH:MM:ss.l' },
        }
      : undefined,
});

module.exports = logger;
