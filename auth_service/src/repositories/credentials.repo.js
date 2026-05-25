'use strict';

// =============================================================================
// credentials.repo.js  —  auth_credentials table.
// -----------------------------------------------------------------------------
// One row per user. Holds password hash + lockout state. Sensitive table.
//
// Two non-obvious SQL patterns in this file:
//
//   1) incrementFailedAttempts does the lockout decision INSIDE a single
//      UPDATE statement using CASE expressions. Why? It is atomic.
//      The naive version (SELECT, decide in JS, UPDATE) has a race window
//      where two parallel failed logins both see attempts=9 and neither
//      crosses the threshold, even though we should have locked at 10.
//
//   2) password_history is JSON column. We pass it as a JSON-stringified
//      param and let MySQL's CAST(? AS JSON) coerce it. This avoids
//      manually building a SET expression and is easier to read.
// =============================================================================

const { pool } = require('../db/pool');

async function findByUserId(userId, conn) {
  const exec = conn || pool;
  const [rows] = await exec.execute(
    `SELECT user_id, password_hash, password_updated_at, password_history,
            is_locked, locked_until, failed_attempts, created_at, updated_at
       FROM auth_credentials
      WHERE user_id = ?
      LIMIT 1`,
    [userId],
  );
  return rows[0] || null;
}

/**
 * Create the credential row at registration. password_history starts as
 * empty JSON array; we append to it on every successful change.
 */
async function insert({ userId, passwordHash }, conn) {
  const exec = conn || pool;
  await exec.execute(
    `INSERT INTO auth_credentials
       (user_id, password_hash, password_updated_at, password_history)
     VALUES (?, ?, NOW(3), JSON_ARRAY())`,
    [userId, passwordHash],
  );
}

/**
 * Replace the password. Clears lockout state — the user just proved they
 * know the new credentials.
 */
async function updatePassword({ userId, newPasswordHash, history }, conn) {
  const exec = conn || pool;
  await exec.execute(
    `UPDATE auth_credentials
        SET password_hash       = ?,
            password_updated_at = NOW(3),
            password_history    = CAST(? AS JSON),
            failed_attempts     = 0,
            is_locked           = 0,
            locked_until        = NULL
      WHERE user_id = ?`,
    [newPasswordHash, JSON.stringify(history), userId],
  );
}

/**
 * Atomic "+1 failed attempt, lock if we crossed the threshold".
 * Returns true if the row existed (and was updated). The CASE expressions
 * make the lock decision in-database so no race.
 */
async function incrementFailedAttempts({ userId, lockAfter, lockDurationSeconds }, conn) {
  const exec = conn || pool;
  const [result] = await exec.execute(
    `UPDATE auth_credentials
        SET failed_attempts = failed_attempts + 1,
            is_locked = CASE WHEN failed_attempts + 1 >= ? THEN 1 ELSE is_locked END,
            locked_until = CASE WHEN failed_attempts + 1 >= ?
                                  THEN DATE_ADD(NOW(3), INTERVAL ? SECOND)
                                  ELSE locked_until END
      WHERE user_id = ?`,
    [lockAfter, lockAfter, lockDurationSeconds, userId],
  );
  return result.affectedRows === 1;
}

/** Clear fail counter — called after a successful login. */
async function resetFailedAttempts(userId, conn) {
  const exec = conn || pool;
  await exec.execute(
    `UPDATE auth_credentials
        SET failed_attempts = 0,
            is_locked = 0,
            locked_until = NULL
      WHERE user_id = ?`,
    [userId],
  );
}

module.exports = {
  findByUserId,
  insert,
  updatePassword,
  incrementFailedAttempts,
  resetFailedAttempts,
};
