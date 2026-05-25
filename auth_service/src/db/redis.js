'use strict';

// =============================================================================
// redis.js  —  Singleton ioredis client.
// -----------------------------------------------------------------------------
// What this Redis is used for (NOT a cache!):
//   * Rate-limit buckets (sliding window via Lua script)
//   * MFA challenge "consumed" markers (single-use)
//   * MFA challenge attempt counters (5 strikes per challenge)
//   * TOTP replay markers (each code consumable only once within window)
//   * Enroll-verify attempt counter
//
// Why one shared client?
//   ioredis multiplexes commands over a single TCP connection. One client
//   is more efficient than per-request connections AND lets us use Lua
//   script caching (SCRIPT LOAD + EVALSHA) effectively.
//
// Why `lazyConnect: false`?
//   We want the connection attempt to start at module load. If Redis is
//   misconfigured we surface that immediately via the 'error' handler,
//   not on the first request.
// =============================================================================

const Redis = require('ioredis');
const config = require('../config/env');
const logger = require('../utils/logger');

const redis = new Redis({
  host:     config.redis.host,
  port:     config.redis.port,
  password: config.redis.password,
  db:       config.redis.db,

  // Connect on instantiation, not on first command.
  lazyConnect:        false,
  // Per-request retry cap — after this many failures the command rejects.
  // Prevents requests from hanging forever when Redis is down.
  maxRetriesPerRequest: 3,
  // Wait until Redis says it's ready (not just TCP-connected) before
  // sending commands. Avoids "LOADING" / "MASTERDOWN" surprises.
  enableReadyCheck:   true,
  // Reconnect backoff. Capped at 2s so we don't hammer a struggling Redis.
  retryStrategy: (times) => Math.min(times * 200, 2000),
});

// Event handlers — log connection lifecycle so ops can tell what's happening.
redis.on('connect', () => logger.info('Redis connecting'));
redis.on('ready',   () => logger.info('Redis ready'));
redis.on('error',   (err) => logger.error({ err: err.message }, 'Redis error'));
redis.on('close',   () => logger.warn('Redis connection closed'));

/** Health-check helper — used by /health/ready. */
async function ping() {
  try {
    const r = await redis.ping();
    return r === 'PONG';
  } catch {
    return false;
  }
}

/** Graceful shutdown — called from main on SIGTERM/SIGINT. */
async function close() {
  await redis.quit();
}

module.exports = { redis, ping, close };
