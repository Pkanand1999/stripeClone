'use strict';

// =============================================================================
// refresh-tokens.repo.js  —  refresh_tokens table.
// -----------------------------------------------------------------------------
// Each row represents ONE refresh token. We never store the token plaintext;
// only its SHA-256. The `family` column groups all rotations of the same
// original token so we can revoke the whole chain when reuse is detected.
//
// Column meanings:
//   jti         — random uuid, the "id" of this specific token
//   token_hash  — sha256(opaque_token); UNIQUE index for O(1) lookup
//   family      — uuid shared by every token derived from the same root
//   parent_jti  — chain pointer (null for root, set on every rotation)
//   used_at     — null = active. Set the moment we successfully rotate.
//                 Seeing this set when validating → REUSE DETECTED.
//   revoked_at  — set on session revoke OR family revoke
// =============================================================================

const { pool } = require('../db/pool');

/**
 * Insert a new refresh token. `parentJti` is null for the root of a chain
 * (first issuance) and set for every rotation.
 */
async function insert(
  { jti, userId, sessionId, family, tokenHash, parentJti, ttlSeconds },
  conn,
) {
  const exec = conn || pool;
  await exec.execute(
    `INSERT INTO refresh_tokens
       (jti, user_id, session_id, family, token_hash, parent_jti, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, DATE_ADD(NOW(3), INTERVAL ? SECOND))`,
    [jti, userId, sessionId, family, tokenHash, parentJti || null, ttlSeconds],
  );
}

/** Lookup happens via sha256(opaque_token). UNIQUE index makes this O(1). */
async function findByTokenHash(tokenHash, conn) {
  const exec = conn || pool;
  const [rows] = await exec.execute(
    `SELECT jti, user_id, session_id, family, token_hash, parent_jti,
            expires_at, used_at, revoked_at, created_at
       FROM refresh_tokens
      WHERE token_hash = ?
      LIMIT 1`,
    [tokenHash],
  );
  return rows[0] || null;
}

/**
 * Atomic "claim" — mark a token as used. Returns true if THIS call was the
 * first to claim it. If false, someone else got there first → reuse race.
 *
 * The `AND used_at IS NULL AND revoked_at IS NULL` guard is what makes
 * this atomic and race-safe. MySQL row locking ensures only one UPDATE
 * succeeds for the same row at the same time.
 */
async function markUsed(jti, conn) {
  const exec = conn || pool;
  const [result] = await exec.execute(
    `UPDATE refresh_tokens
        SET used_at = NOW(3)
      WHERE jti = ? AND used_at IS NULL AND revoked_at IS NULL`,
    [jti],
  );
  return result.affectedRows === 1;
}

/**
 * Revoke EVERY token in the family — the "nuclear option" when reuse is
 * detected. `reason` is plumbed through for audit context.
 */
async function revokeFamily({ family, reason }, conn) {
  const exec = conn || pool;
  await exec.execute(
    `UPDATE refresh_tokens
        SET revoked_at = NOW(3)
      WHERE family = ? AND revoked_at IS NULL`,
    [family],
  );
  return { reason };
}

/** Revoke all refresh tokens for a session (logout). */
async function revokeBySession(sessionId, conn) {
  const exec = conn || pool;
  await exec.execute(
    `UPDATE refresh_tokens
        SET revoked_at = NOW(3)
      WHERE session_id = ? AND revoked_at IS NULL`,
    [sessionId],
  );
}

/**
 * Maintenance job — physical delete of rows that have been expired for
 * 30+ days. Keep history around for ~30 days so audit/forensics can join
 * against it; after that, delete to keep the table small.
 *
 * Run this periodically (cron) — not on the hot path.
 */
async function purgeExpired(conn) {
  const exec = conn || pool;
  const [r] = await exec.execute(
    `DELETE FROM refresh_tokens
      WHERE expires_at < DATE_SUB(NOW(3), INTERVAL 30 DAY)`,
  );
  return r.affectedRows;
}

module.exports = {
  insert,
  findByTokenHash,
  markUsed,
  revokeFamily,
  revokeBySession,
  purgeExpired,
};
