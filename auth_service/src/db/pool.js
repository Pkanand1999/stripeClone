'use strict';

// =============================================================================
// pool.js  —  MySQL connection pool + transaction helper.
// -----------------------------------------------------------------------------
// We use `mysql2/promise` directly (no ORM). Trade-off:
//   + Full control over SQL — easier to reason about plans, indexes, joins.
//   + No magic — what you read is what runs.
//   - More boilerplate in repos vs ORM `.find()`.
// For a security-critical service this trade-off is deliberate: we want
// the database access layer to be readable and auditable.
//
// Two things the rest of the code uses from this file:
//   * `pool`  — the shared connection pool. Repos do `pool.execute(...)`.
//   * `tx(fn)` — runs a function inside a transaction (BEGIN/COMMIT/ROLLBACK).
//                Repos accept an optional `conn` so service code can pass the
//                transactional connection in: `repo.insert(args, conn)`.
// =============================================================================

const mysql = require('mysql2/promise');
const config = require('../config/env');
const logger = require('../utils/logger');

// -----------------------------------------------------------------------------
// Pool config — every option here matters in production. Read each one!
// -----------------------------------------------------------------------------
const pool = mysql.createPool({
  host:             config.db.host,
  port:             config.db.port,
  user:             config.db.user,
  password:         config.db.password,
  database:         config.db.database,

  // Cap concurrent DB connections. Should be ≤ MySQL's max_connections
  // divided across all app instances. 20 is conservative for one node.
  connectionLimit:  config.db.connectionLimit,
  waitForConnections: true, // queue if all conns are busy (don't fail fast)
  queueLimit:       0,      // unbounded queue (with the right CB we never hit issues)

  // TCP keep-alive — keeps idle connections from being silently dropped by
  // intermediary load balancers / NAT. Saves us from "Connection lost" errors.
  enableKeepAlive:  true,
  keepAliveInitialDelay: 10_000,

  // false = return DATE columns as JS Date objects (not strings). The repo
  // layer then talks to MySQL with `new Date()` directly.
  dateStrings:      false,

  // Always use UTC. Eliminates whole categories of timezone bugs.
  timezone:         'Z',

  charset:          'utf8mb4',

  // CRITICAL: must be false. multipleStatements=true allows ";" stacking,
  // which turns a SQL injection from "data leak" into "drop the database".
  // Even though we use prepared statements everywhere, defense in depth.
  multipleStatements: false,
});

// -----------------------------------------------------------------------------
// tx(fn) — run `fn(conn)` inside a transaction.
//
// Pattern:
//   await tx(async (conn) => {
//     await fooRepo.update(args, conn);
//     await barRepo.insert(args, conn);
//   });
//
// What this guarantees:
//   * BEGIN before fn runs.
//   * COMMIT if fn returns normally.
//   * ROLLBACK if fn throws (the error is re-thrown to the caller).
//   * Connection is ALWAYS released back to the pool — even on rollback failure.
//
// Why pass `conn` into repo calls?
//   The pool's auto-checkout API gives each query its own connection. Without
//   plumbing `conn` through, two repo calls inside one tx would actually run
//   on TWO connections, and a transaction on connection A wouldn't roll back
//   work done on connection B.
// -----------------------------------------------------------------------------
async function tx(fn) {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const result = await fn(conn);
    await conn.commit();
    return result;
  } catch (err) {
    // Rollback can itself throw — log it but propagate the ORIGINAL error
    // because that's the one the caller cares about.
    try {
      await conn.rollback();
    } catch (rbErr) {
      logger.error({ err: rbErr }, 'Rollback failed');
    }
    throw err;
  } finally {
    // Return connection to the pool, ALWAYS. Forgetting this leaks pool slots.
    conn.release();
  }
}

/** Health-check helper — used by /health/ready. */
async function ping() {
  try {
    const [rows] = await pool.query('SELECT 1 AS ok');
    return rows[0]?.ok === 1;
  } catch (err) {
    logger.error({ err }, 'MySQL ping failed');
    return false;
  }
}

/** Graceful shutdown — called from main on SIGTERM/SIGINT. */
async function close() {
  await pool.end();
}

module.exports = { pool, tx, ping, close };
