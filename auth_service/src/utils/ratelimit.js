'use strict';

// =============================================================================
// ratelimit.js  —  Sliding-window rate limiter backed by Redis.
// -----------------------------------------------------------------------------
// Why rate limit?
//   * Brute force on /auth/login → attacker tries millions of passwords.
//   * Credential stuffing → bot tries leaked email/pw pairs from other breaches.
//   * MFA brute force → 6-digit TOTP has only 1M combinations.
//   * Refresh-token flood → DoS the DB.
//
// What is a "sliding window"?
//   Naive ("fixed window") limit: "max 5 per minute, counted at clock minute
//   boundaries". Bug: an attacker can fire 5 requests at 11:00:59 and 5 more
//   at 11:01:00 — 10 requests in 1 second.
//   Sliding window fixes this by tracking the actual timestamp of every
//   request and counting how many fall inside `now - window` ... `now`.
//
// How we implement it:
//   For each bucket key we keep a Redis SORTED SET. Each entry is one
//   request: score = timestamp_ms, member = unique id (to avoid score
//   collisions when two requests land in the same millisecond).
//
//   On each request:
//     1) ZREMRANGEBYSCORE — delete entries older than (now - windowMs).
//     2) ZCARD — count what's left. If >= max → REJECT and tell the client
//        when the oldest entry will fall out (= Retry-After).
//     3) Otherwise ZADD now → ACCEPT.
//     4) PEXPIRE so unused buckets auto-clean.
//
//   These steps MUST run atomically — otherwise two requests can pass the
//   check simultaneously. We package them in a Lua script which Redis runs
//   atomically (single-threaded execution model).
// -----------------------------------------------------------------------------

const { redis } = require('../db/redis');
const { E } = require('./errors');

// -----------------------------------------------------------------------------
// The Lua script. Runs atomically inside Redis.
// KEYS[1] = bucket key (e.g. "rl:login:email:<sha256>")
// ARGV[1] = now (ms)
// ARGV[2] = windowMs
// ARGV[3] = max requests allowed in the window
// ARGV[4] = unique member id for this request (so ZADD doesn't dedupe)
//
// Returns: { allowed (0/1), currentCount, retryAfterMs }
//   retryAfterMs is how long until the oldest entry exits the window.
//   When allowed=1 we return retryAfterMs=0.
// -----------------------------------------------------------------------------
const LUA_SLIDING = `
local key      = KEYS[1]
local now      = tonumber(ARGV[1])
local windowMs = tonumber(ARGV[2])
local max      = tonumber(ARGV[3])
local member   = ARGV[4]

-- 1) Drop entries that are older than the window.
redis.call('ZREMRANGEBYSCORE', key, 0, now - windowMs)

-- 2) How many requests are still in the window?
local count = redis.call('ZCARD', key)

if count >= max then
  -- Bucket exhausted. Figure out when the OLDEST entry leaves the window,
  -- which is the earliest moment the client can retry.
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local retryMs
  if oldest[2] then
    retryMs = (tonumber(oldest[2]) + windowMs) - now
  else
    -- Defensive: shouldn't happen because count >= max > 0, but be safe.
    retryMs = windowMs
  end
  return {0, count, retryMs}
end

-- 3) Room left → record this request.
redis.call('ZADD', key, now, member)

-- 4) Set/refresh the TTL so the key cleans itself up after the window passes.
redis.call('PEXPIRE', key, windowMs)

return {1, count + 1, 0}
`;

// -----------------------------------------------------------------------------
// We cache the SHA of the script after loading it once. EVALSHA is much
// cheaper than sending the full script every call. If Redis restarts (or
// FLUSHes scripts) we get NOSCRIPT and reload transparently.
// -----------------------------------------------------------------------------
let scriptSha = null;
async function _loadScript() {
  if (scriptSha) return scriptSha;
  scriptSha = await redis.script('LOAD', LUA_SLIDING);
  return scriptSha;
}

/**
 * Try to consume one slot in a sliding-window bucket.
 *
 * @param {string} key         Redis key. Compose this carefully — see `keys`
 *                             helpers in middleware/ratelimit.js.
 * @param {number} max         Max allowed requests within the window.
 * @param {number} windowSec   Window size in seconds.
 * @returns {Promise<{allowed:boolean, count:number, retryAfterSeconds:number}>}
 */
async function consume(key, max, windowSec) {
  const sha = await _loadScript();
  const now = Date.now();
  const windowMs = windowSec * 1000;
  // Member uniqueness: timestamp + a small random suffix. If two requests
  // come in the same ms, the suffix keeps them as distinct ZSET members.
  const member = `${now}:${Math.random().toString(36).slice(2, 10)}`;

  let result;
  try {
    result = await redis.evalsha(sha, 1, key, now, windowMs, max, member);
  } catch (err) {
    // After a Redis restart the script cache is empty. Detect NOSCRIPT and
    // reload, then EVAL the raw script once.
    if (err && err.message && err.message.includes('NOSCRIPT')) {
      scriptSha = null;
      result = await redis.eval(LUA_SLIDING, 1, key, now, windowMs, max, member);
    } else {
      throw err;
    }
  }

  const [allowedInt, count, retryMs] = result;
  return {
    allowed: allowedInt === 1,
    count,
    // Always at least 1 — never tell the client "retry in 0 seconds".
    retryAfterSeconds: Math.max(1, Math.ceil(retryMs / 1000)),
  };
}

/**
 * Same as consume(), but throws AppError(429) when the bucket is exhausted.
 * Use this from middleware where you don't want to write the if/throw boilerplate.
 */
async function enforce(key, max, windowSec, context = {}) {
  const r = await consume(key, max, windowSec);
  if (!r.allowed) {
    throw E.rateLimited(r.retryAfterSeconds, { ...context, bucket: key });
  }
  return r;
}

/**
 * Wipe a bucket. Useful when a user successfully authenticates and we want
 * to forgive any earlier failures (so honest typos don't lock them out for
 * 15 minutes after a good login).
 */
async function reset(key) {
  await redis.del(key);
}

module.exports = { consume, enforce, reset };
