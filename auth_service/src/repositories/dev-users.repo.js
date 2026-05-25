'use strict';

// =============================================================================
// dev-users.repo.js  —  TEMPORARY stub for user identity.
// -----------------------------------------------------------------------------
// In production the source of truth for user identity (email, profile, KYC)
// lives in `user_service` — auth_service calls it over gRPC.
//
// For the standalone phase we use a tiny local `dev_users_stub` table so
// the auth flows can be exercised end-to-end without a second service.
// When user_service comes online:
//   * Replace this file with a gRPC client to user_service.
//   * Drop the dev_users_stub table.
//   * Service code (auth.service, mfa.service) does NOT change — they
//     already call this repo through an abstract interface.
// =============================================================================

const { pool } = require('../db/pool');
const { normalizeEmail } = require('../utils/crypto');

// `conn` parameter: if a caller is inside a transaction, they pass their
// `conn` so this query joins that same transaction. Otherwise we use the
// pool, which auto-checks-out a connection. Every repo function follows
// this same `(args, conn?)` shape — consistency makes call sites clean.

/** Find user by email (case- + whitespace-insensitive via normalized form). */
async function findByEmail(email, conn) {
  const exec = conn || pool;
  // execute() (vs query()) uses prepared statements → safe against SQL
  // injection AND benefits from MySQL's statement cache. Always prefer
  // execute() when the SQL has parameters.
  const [rows] = await exec.execute(
    `SELECT user_id, email, email_norm, status, created_at
       FROM dev_users_stub
      WHERE email_norm = ?
      LIMIT 1`,
    [normalizeEmail(email)],
  );
  return rows[0] || null;
}

/** Lookup by primary key (UUID). */
async function findById(userId, conn) {
  const exec = conn || pool;
  const [rows] = await exec.execute(
    `SELECT user_id, email, email_norm, status, created_at
       FROM dev_users_stub
      WHERE user_id = ?
      LIMIT 1`,
    [userId],
  );
  return rows[0] || null;
}

/** Insert a fresh user row. Throws on email_norm UNIQUE conflict. */
async function insert({ userId, email }, conn) {
  const exec = conn || pool;
  await exec.execute(
    `INSERT INTO dev_users_stub (user_id, email, email_norm)
     VALUES (?, ?, ?)`,
    [userId, email, normalizeEmail(email)],
  );
}

module.exports = { findByEmail, findById, insert };
