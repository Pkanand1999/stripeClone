'use strict';

// =============================================================================
// trusted-devices.repo.js  —  trusted_devices table.
// -----------------------------------------------------------------------------
// One row per (userId, device, opt-in event). When the user clicks "trust
// this device" during MFA verify we insert a row and set a cookie.
//
// Two important things to remember about this table:
//
//   1) `trust_token_hash` is SHA-256 of the cookie value. The plaintext
//      cookie value lives only in the user's browser — we cannot
//      reconstruct it from a DB dump.
//
//   2) Lookups require BOTH the cookie hash and the fingerprint hash to
//      match. A stolen cookie on a different browser fails the FP check.
//
// Expiry: rows include an `expires_at` (30 days from trust time by default).
// Match queries filter on `expires_at > NOW()` so expired records can sit
// in the table until a maintenance job cleans them out — no leakage risk.
// =============================================================================

const { pool } = require('../db/pool');

/**
 * Insert a trust record. `trustTokenHash` is sha256(cookie value); the
 * cookie value itself is set on the response in the controller layer.
 */
async function insert(
  { id, userId, fingerprintHash, trustTokenHash, label, ipCreated, ttlSeconds },
  conn,
) {
  const exec = conn || pool;
  await exec.execute(
    `INSERT INTO trusted_devices
       (id, user_id, fingerprint_hash, trust_token_hash, label, ip_created, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, DATE_ADD(NOW(3), INTERVAL ? SECOND))`,
    [id, userId, fingerprintHash, trustTokenHash, label || null, ipCreated, ttlSeconds],
  );
}

/**
 * Match (userId + fingerprintHash + trustTokenHash). Filters:
 *   * revoked_at IS NULL   — user hasn't revoked it
 *   * expires_at > NOW(3)  — not past the 30-day window
 *
 * All three columns must line up — this is the trusted-device authorization
 * decision in one query.
 */
async function findMatching({ userId, fingerprintHash, trustTokenHash }, conn) {
  const exec = conn || pool;
  const [rows] = await exec.execute(
    `SELECT id, user_id, fingerprint_hash, trust_token_hash, label,
            ip_created, trusted_at, expires_at, last_seen_at, revoked_at
       FROM trusted_devices
      WHERE user_id = ?
        AND fingerprint_hash = ?
        AND trust_token_hash = ?
        AND revoked_at IS NULL
        AND expires_at > NOW(3)
      LIMIT 1`,
    [userId, fingerprintHash, trustTokenHash],
  );
  return rows[0] || null;
}

/** Bump last_seen_at on each MFA-skip — drives the "active devices" UI. */
async function touch(id, conn) {
  const exec = conn || pool;
  await exec.execute(`UPDATE trusted_devices SET last_seen_at = NOW(3) WHERE id = ?`, [id]);
}

/** Powers /account/devices — only show currently-valid devices to the user. */
async function listForUser(userId, conn) {
  const exec = conn || pool;
  const [rows] = await exec.execute(
    `SELECT id, fingerprint_hash, label, ip_created, trusted_at,
            expires_at, last_seen_at
       FROM trusted_devices
      WHERE user_id = ? AND revoked_at IS NULL AND expires_at > NOW(3)
      ORDER BY trusted_at DESC`,
    [userId],
  );
  return rows;
}

/**
 * Revoke ONE device. The `AND user_id = ?` guard prevents userA from
 * revoking userB's device by guessing the id.
 */
async function revoke({ id, userId }, conn) {
  const exec = conn || pool;
  const [r] = await exec.execute(
    `UPDATE trusted_devices
        SET revoked_at = NOW(3)
      WHERE id = ? AND user_id = ? AND revoked_at IS NULL`,
    [id, userId],
  );
  return r.affectedRows === 1;
}

/** "Lost my laptop" panic button — revoke all in one shot. */
async function revokeAllForUser(userId, conn) {
  const exec = conn || pool;
  await exec.execute(
    `UPDATE trusted_devices
        SET revoked_at = NOW(3)
      WHERE user_id = ? AND revoked_at IS NULL`,
    [userId],
  );
}

module.exports = {
  insert,
  findMatching,
  touch,
  listForUser,
  revoke,
  revokeAllForUser,
};
