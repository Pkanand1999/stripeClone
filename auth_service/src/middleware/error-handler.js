'use strict';

// =============================================================================
// error-handler.js  —  Global Express error middleware + 404 catcher.
// -----------------------------------------------------------------------------
// Express's error-handling contract:
//   * Any sync throw / rejected promise in a route → must reach `next(err)`.
//   * The first middleware with FOUR args `(err, req, res, next)` is the
//     error handler.  Express uses arity to route here — don't drop a param.
//   * Must be mounted AFTER all routes and the 404 catcher.
//
// What this file gives us:
//
//   1) ONE place where errors become HTTP responses. Controllers throw
//      AppError; we map them to {status, body}.
//   2) Consistent response shape across the whole API:
//        { "error": { "code": "...", "message": "...", "context": {...} },
//          "requestId": "..." }
//   3) Loud server-side logging for unexpected errors (5xx), quieter
//      warning-level logging for expected (4xx) ones.
//   4) Retry-After header for 429 responses (rate limit).
//   5) NO leakage of internal details for 500 — generic message only.
// =============================================================================

const { AppError, CODES } = require('../utils/errors');
const logger = require('../utils/logger');

// -----------------------------------------------------------------------------
// 404 — when no route matched. Mount this just BEFORE errorHandler.
// -----------------------------------------------------------------------------
function notFound(req, res, _next) {
  res.status(404).json({
    error: {
      code: CODES.NOT_FOUND,
      message: `Route not found: ${req.method} ${req.path}`,
    },
    requestId: req.id,
  });
}

// -----------------------------------------------------------------------------
// Global error handler. The unused `_next` param is required by Express's
// four-arity signature — don't remove it.
// -----------------------------------------------------------------------------
// eslint-disable-next-line no-unused-vars
function errorHandler(err, req, res, _next) {
  // ----- KNOWN business errors -----
  if (err instanceof AppError) {
    // Standard Retry-After header for 429 — clients (browsers, fetch
    // libraries) understand it automatically.
    if (err.httpStatus === 429 && typeof err.context.retryAfterSeconds === 'number') {
      res.setHeader('Retry-After', String(err.context.retryAfterSeconds));
    }
    logger.warn(
      { code: err.code, status: err.httpStatus, requestId: req.id, context: err.context },
      err.message,
    );
    return res.status(err.httpStatus).json({
      error: { code: err.code, message: err.message, context: err.context },
      requestId: req.id,
    });
  }

  // ----- express-validator throws array-like objects from .throw() -----
  if (err && err.array && typeof err.array === 'function') {
    return res.status(400).json({
      error: {
        code: CODES.VALIDATION,
        message: 'Validation failed',
        context: { errors: err.array() },
      },
      requestId: req.id,
    });
  }

  // ----- UNEXPECTED errors (programming bugs, DB outages, etc.) -----
  // Log the FULL stack on the server (helps debug). NEVER ship the stack to
  // the client — that leaks internal paths, library versions, etc.
  logger.error({ err, stack: err && err.stack, requestId: req.id }, 'Unhandled error');
  return res.status(500).json({
    error: { code: CODES.INTERNAL, message: 'Internal server error' },
    requestId: req.id,
  });
}

module.exports = { notFound, errorHandler };
