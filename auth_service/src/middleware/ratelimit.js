'use strict';

// =============================================================================
// ratelimit.js (middleware)  —  Express adapter for the sliding-window
// rate limiter in utils/ratelimit.js.
// -----------------------------------------------------------------------------
// Compose like this in routes/index.js:
//
//   router.post('/auth/login',
//     rateLimit({ keyFn: keys.loginByIp,    max: 20, windowSeconds: 900 }),
//     rateLimit({ keyFn: keys.loginByEmail, max: 5,  windowSeconds: 900 }),
//     ...handlers
//   );
//
// Stacking lets us enforce BOTH per-IP and per-email caps independently.
// Per-IP catches credential stuffing from one box; per-email protects an
// individual account from being targeted from many IPs.
// =============================================================================

const { enforce } = require('../utils/ratelimit');
const { normalizedEmailHash } = require('../utils/crypto');

/**
 * Factory for an Express middleware that enforces ONE bucket.
 *
 * @param {object}   opts
 * @param {function} opts.keyFn          (req) => Redis key string
 * @param {number}   opts.max            allowed hits per window
 * @param {number}   opts.windowSeconds  window length
 * @param {object}   [opts.context]      extra info attached to the 429 error
 */
function rateLimit({ keyFn, max, windowSeconds, context }) {
  return function (req, _res, next) {
    Promise.resolve()
      .then(async () => {
        const key = keyFn(req);
        await enforce(key, max, windowSeconds, context || {});
        next();
      })
      .catch(next); // errors (including 429) flow to global error handler
  };
}

// -----------------------------------------------------------------------------
// Pre-baked key strategies. These follow our naming convention:
//   `rl:<purpose>:<dimension>:<value>`
//
// Hashing dimensions before putting them in the key:
//   * email → so plain emails never sit in Redis keys / monitoring tools.
//   * ip    → fine to use raw IP for the key; IPs are not PII-sensitive
//             in the same way emails are, and reading them helps debugging.
// -----------------------------------------------------------------------------
const keys = {
  // Per-email login bucket — protects ONE user from targeted brute force.
  loginByEmail: (req) => `rl:login:email:${normalizedEmailHash(req.body?.email || '')}`,

  // Per-IP login bucket — protects against credential stuffing from one box.
  loginByIp: (req) => `rl:login:ip:${req.ip}`,

  // Generic helpers — `byIp('register')` => key "rl:register:ip:1.2.3.4".
  byIp: (prefix) => (req) => `rl:${prefix}:ip:${req.ip}`,
  byUser: (prefix) => (req) => `rl:${prefix}:user:${req.auth?.userId || 'anon'}`,
};

module.exports = { rateLimit, keys };
