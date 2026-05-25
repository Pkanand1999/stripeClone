'use strict';

// =============================================================================
// sessions.repo.js  —  sessions table.
// -----------------------------------------------------------------------------
// What lives in `sessions`:
//   * One row per ACTIVE login. Created at _issueSession() time.
//   * `auth_level` tracks LOW vs HIGH (step-up window).
//   * `revoked_at` is set on logout / logout-all / refresh-reuse detected.
//
// Why a session table even though we use JWTs?
//   * Without it, we can't revoke. A JWT once issued is valid until exp.
//   * The middleware checks this row on every authenticated request, so
//     setting revoked_at gives us instant server-side kick-out (subject
//     to the cost of an extra SELECT per request — cheap if indexed).
// =============================================================================

const { pool } = require('../db/pool');

/** Insert a session at issuance time (login complete or MFA verified). */
async function insert(
  { id, userId, refreshFamily, deviceId, ipCreated, uaCreated, authLevel = 'LOW' },
  conn,
) {
  const exec = conn || pool;
  await exec.execute(
    `INSERT INTO sessions
       (id, user_id, refresh_family, auth_level, device_id, ip_created, ua_created)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [id, userId, refreshFamily, authLevel, deviceId || null, ipCreated, uaCreated || ''],
  );
}

/** Used by requireAuth middleware on every request — keep this fast. */
async function findById(id, conn) {
  const exec = conn || pool;
  const [rows] = await exec.execute(
    `SELECT id, user_id, refresh_family, auth_level, auth_level_expiry,
            device_id, ip_created, ua_created, created_at, last_seen_at,
            revoked_at, revoked_reason
       FROM sessions
      WHERE id = ?
      LIMIT 1`,
    [id],
  );
  return rows[0] || null;
}

/** Bump last_seen_at on refresh — feeds the "active sessions" UI. */
async function touch(id, conn) {
  const exec = conn || pool;
  await exec.execute(`UPDATE sessions SET last_seen_at = NOW(3) WHERE id = ?`, [id]);
}

/**
 * Elevate to HIGH after step-up MFA. We persist `auth_level_expiry` so we
 * can later enforce expiry server-side (defense in depth — JWT exp alone
 * is enough today, but the column is here for future tightening).
 */
async function elevate({ id, authLevelExpiry }, conn) {
  const exec = conn || pool;
  await exec.execute(
    `UPDATE sessions
        SET auth_level = 'HIGH', auth_level_expiry = ?
      WHERE id = ?`,
    [authLevelExpiry, id],
  );
}

/** Manually downgrade — not currently called, but useful for ops tools. */
async function downgrade(id, conn) {
  const exec = conn || pool;
  await exec.execute(
    `UPDATE sessions
        SET auth_level = 'LOW', auth_level_expiry = NULL
      WHERE id = ?`,
    [id],
  );
}

/**
 * Revoke ONE session. The `AND revoked_at IS NULL` guard avoids overwriting
 * the original revoked_at timestamp if revoke() is called twice (rare race).
 */
async function revoke({ id, reason }, conn) {
  const exec = conn || pool;
  await exec.execute(
    `UPDATE sessions
        SET revoked_at = NOW(3), revoked_reason = ?
      WHERE id = ? AND revoked_at IS NULL`,
    [reason || 'LOGOUT', id],
  );
}

/**
 * Revoke ALL sessions for a user, optionally keeping `exceptSessionId` alive.
 * Used after password change so the caller's current device isn't kicked out.
 */
async function revokeAllForUser({ userId, reason, exceptSessionId = null }, conn) {
  const exec = conn || pool;
  await exec.execute(
    `UPDATE sessions
        SET revoked_at = NOW(3), revoked_reason = ?
      WHERE user_id = ? AND revoked_at IS NULL
        ${exceptSessionId ? 'AND id <> ?' : ''}`,
    exceptSessionId ? [reason, userId, exceptSessionId] : [reason, userId],
  );
}

/**
 * Used by refresh-reuse detection — when a family is compromised, every
 * session that ever used a token from that family is killed.
 */
async function revokeByRefreshFamily({ family, reason }, conn) {
  const exec = conn || pool;
  await exec.execute(
    `UPDATE sessions
        SET revoked_at = NOW(3), revoked_reason = ?
      WHERE refresh_family = ? AND revoked_at IS NULL`,
    [reason || 'REFRESH_REUSE', family],
  );
}

/** Powers GET /account/sessions in the self-service account UI. */
async function listActiveForUser(userId, conn) {
  const exec = conn || pool;
  const [rows] = await exec.execute(
    `SELECT id, device_id, ip_created, ua_created, created_at, last_seen_at, auth_level
       FROM sessions
      WHERE user_id = ? AND revoked_at IS NULL
      ORDER BY last_seen_at DESC`,
    [userId],
  );
  return rows;
}

module.exports = {
  insert,
  findById,
  touch,
  elevate,
  downgrade,
  revoke,
  revokeAllForUser,
  revokeByRefreshFamily,
  listActiveForUser,
};
