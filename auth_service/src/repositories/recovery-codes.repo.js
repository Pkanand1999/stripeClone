'use strict';

// =============================================================================
// recovery-codes.repo.js  —  mfa_recovery_codes table.
// -----------------------------------------------------------------------------
// 10 one-time codes per user. Generated at MFA enable; shown to user ONCE.
// Stored as SHA-256 of the normalized code (uppercase, no dashes).
//
// "Single-use" semantics:
//   * consumed_at is null = available
//   * consumed_at = timestamp = used (cannot be reused)
//
// UNIQUE (user_id, code_hash) prevents duplicate codes across regenerations
// for the same user — though our regen flow already deletes-all first.
// =============================================================================

const { pool } = require('../db/pool');

/**
 * Bulk insert. We build a multi-row VALUES clause manually because mysql2's
 * `execute` (prepared statements) doesn't support arrays-as-rows. The
 * variable count of placeholders is hand-built; safe because we control
 * the input shape (objects from our service code, not from clients).
 *
 * Using `query` instead of `execute` here because the placeholder count
 * varies — prepared statement caching would not help anyway for a one-shot.
 */
async function insertMany({ userId, codeHashes }, conn) {
  if (!codeHashes.length) return;
  const exec = conn || pool;
  const values = codeHashes.map(() => '(?, ?, ?)').join(', ');
  const params = [];
  for (const { id, hash } of codeHashes) {
    params.push(id, userId, hash);
  }
  await exec.query(
    `INSERT INTO mfa_recovery_codes (id, user_id, code_hash) VALUES ${values}`,
    params,
  );
}

/**
 * Find an UNCONSUMED code by hash. Critical that we filter on consumed_at
 * IS NULL here — otherwise a previously-used code would still match.
 */
async function findUnconsumed({ userId, codeHash }, conn) {
  const exec = conn || pool;
  const [rows] = await exec.execute(
    `SELECT id, user_id, code_hash, consumed_at
       FROM mfa_recovery_codes
      WHERE user_id = ? AND code_hash = ? AND consumed_at IS NULL
      LIMIT 1`,
    [userId, codeHash],
  );
  return rows[0] || null;
}

/**
 * Atomic "consume" — race-safe even if two concurrent requests submit the
 * same code. Only one UPDATE flips consumed_at; the other gets affectedRows=0.
 * Returns true iff THIS call was the one that consumed it.
 */
async function markConsumed(id, conn) {
  const exec = conn || pool;
  const [r] = await exec.execute(
    `UPDATE mfa_recovery_codes
        SET consumed_at = NOW(3)
      WHERE id = ? AND consumed_at IS NULL`,
    [id],
  );
  return r.affectedRows === 1;
}

/**
 * "How many recovery codes do you have left?" — for the /account/mfa screen.
 * Encourages users to regenerate before they run out.
 */
async function countUnconsumed(userId, conn) {
  const exec = conn || pool;
  const [rows] = await exec.execute(
    `SELECT COUNT(*) AS cnt
       FROM mfa_recovery_codes
      WHERE user_id = ? AND consumed_at IS NULL`,
    [userId],
  );
  return Number(rows[0].cnt);
}

/**
 * Hard delete used by regenerate (replace all codes) and disable MFA
 * (no MFA → no recovery). We don't soft-delete because the codes have
 * already been replaced or made meaningless.
 */
async function deleteAllForUser(userId, conn) {
  const exec = conn || pool;
  await exec.execute(`DELETE FROM mfa_recovery_codes WHERE user_id = ?`, [userId]);
}

module.exports = {
  insertMany,
  findUnconsumed,
  markConsumed,
  countUnconsumed,
  deleteAllForUser,
};
