'use strict';

// =============================================================================
// request-id.js  —  Correlation id for every HTTP request.
// -----------------------------------------------------------------------------
// Why bother?
//   When something goes wrong, you want to follow ONE request across every
//   log line, every audit event, and every downstream service. Without a
//   correlation id you're guessing from timestamps. With one, the support
//   ticket says "request 7d83-..." and you grep your way to the answer.
//
// Sourcing the id:
//   * If the caller (api_gateway, k8s ingress) already set X-Request-Id,
//     trust it — they may already have logged it upstream.
//   * Otherwise mint a fresh UUID v4.
//
// Side effects:
//   * `req.id` is set so pino-http and audit pick it up automatically.
//   * Response includes the same id in `X-Request-Id` so the client can
//     quote it when filing a bug.
// =============================================================================

const crypto = require('node:crypto');

function requestId(req, res, next) {
  const inbound = req.headers['x-request-id'];
  // Validate type + non-empty. Don't accept arbitrary objects from headers.
  const id = typeof inbound === 'string' && inbound.length > 0 ? inbound : crypto.randomUUID();
  req.id = id;
  res.setHeader('x-request-id', id);
  next();
}

module.exports = { requestId };
