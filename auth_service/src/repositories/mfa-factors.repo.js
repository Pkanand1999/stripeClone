'use strict';

// =============================================================================
// mfa-factors.repo.js  —  mfa_factors table.
// -----------------------------------------------------------------------------
// One row per enrolled MFA factor. The same user can have multiple factors
// (TOTP + WebAuthn + SMS) but typically we restrict to one ACTIVE TOTP at
// a time for simplicity.
//
// Status lifecycle:
//   PENDING   — enrollment started, user has secret but hasn't proved scan
//   ACTIVE    — verified, now part of MFA challenges
//   DISABLED  — was active, then removed (kept for audit history)
//
// Sensitive columns:
//   secret_ciphertext / secret_iv / secret_auth_tag / wrapped_dek / kms_key_id
//   — together these are the envelope-encrypted TOTP secret. See
//     src/utils/crypto.js seal()/open() for the encryption layout.
// =============================================================================

const { pool } = require('../db/pool');

/**
 * Insert a TOTP factor (PENDING by default; activated after verify-enroll).
 * `sealed` is the full envelope output from crypto.seal().
 */
async function insertTotp(
  { id, userId, status, sealed, label, isPrimary },
  conn,
) {
  const exec = conn || pool;
  await exec.execute(
    `INSERT INTO mfa_factors
       (id, user_id, type, status,
        secret_ciphertext, secret_iv, secret_auth_tag, wrapped_dek, kms_key_id,
        label, is_primary)
     VALUES (?, ?, 'TOTP', ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      userId,
      status,
      sealed.ciphertext,
      sealed.iv,
      sealed.authTag,
      sealed.wrappedDek,
      sealed.keyId,
      label || null,
      isPrimary ? 1 : 0,
    ],
  );
}

/**
 * PENDING → ACTIVE. The status check in the WHERE clause is important —
 * we don't want to "re-activate" a DISABLED factor by mistake.
 * Returns true iff exactly one PENDING row flipped.
 */
async function activate(id, conn) {
  const exec = conn || pool;
  const [r] = await exec.execute(
    `UPDATE mfa_factors
        SET status = 'ACTIVE'
      WHERE id = ? AND status = 'PENDING'`,
    [id],
  );
  return r.affectedRows === 1;
}

/** Single-factor disable. We KEEP the row for audit trail; just flip status. */
async function disable(id, conn) {
  const exec = conn || pool;
  await exec.execute(
    `UPDATE mfa_factors
        SET status = 'DISABLED', disabled_at = NOW(3)
      WHERE id = ?`,
    [id],
  );
}

/** User-wide MFA disable — used when ops/user explicitly turn off MFA. */
async function disableAllForUser(userId, conn) {
  const exec = conn || pool;
  await exec.execute(
    `UPDATE mfa_factors
        SET status = 'DISABLED', disabled_at = NOW(3)
      WHERE user_id = ? AND status <> 'DISABLED'`,
    [userId],
  );
}

/** Touched on every successful MFA verify — drives "last used" UI display. */
async function touchLastUsed(id, conn) {
  const exec = conn || pool;
  await exec.execute(`UPDATE mfa_factors SET last_used_at = NOW(3) WHERE id = ?`, [id]);
}

async function findById(id, conn) {
  const exec = conn || pool;
  const [rows] = await exec.execute(
    `SELECT * FROM mfa_factors WHERE id = ? LIMIT 1`,
    [id],
  );
  return rows[0] || null;
}

/**
 * Used by login: "does this user have any active factors?".
 * Returns minimal columns — never include the secret ciphertext in lists.
 */
async function findActiveByUserId(userId, conn) {
  const exec = conn || pool;
  const [rows] = await exec.execute(
    `SELECT id, type, status, label, is_primary, last_used_at, created_at
       FROM mfa_factors
      WHERE user_id = ? AND status = 'ACTIVE'
      ORDER BY is_primary DESC, created_at ASC`,
    [userId],
  );
  return rows;
}

/**
 * Specific lookup that DOES include the secret material — only callers that
 * actually need to verify a code (login/step-up) should use this.
 *
 * Ordering: prefer is_primary, then oldest first. Today we only allow one
 * ACTIVE TOTP, so this still returns a single row.
 */
async function findActiveTotpByUserId(userId, conn) {
  const exec = conn || pool;
  const [rows] = await exec.execute(
    `SELECT id, secret_ciphertext, secret_iv, secret_auth_tag,
            wrapped_dek, kms_key_id
       FROM mfa_factors
      WHERE user_id = ? AND type = 'TOTP' AND status = 'ACTIVE'
      ORDER BY is_primary DESC, created_at ASC
      LIMIT 1`,
    [userId],
  );
  return rows[0] || null;
}

/**
 * Find the PENDING TOTP factor for an enrollment-verify call.
 * If the user abandoned an old enrollment and started a fresh one, the
 * service deletes stale PENDING rows before insert, so there should only
 * ever be one. Defensive LIMIT 1 + ORDER BY DESC anyway.
 */
async function findPendingTotpByUserId(userId, conn) {
  const exec = conn || pool;
  const [rows] = await exec.execute(
    `SELECT id, secret_ciphertext, secret_iv, secret_auth_tag,
            wrapped_dek, kms_key_id
       FROM mfa_factors
      WHERE user_id = ? AND type = 'TOTP' AND status = 'PENDING'
      ORDER BY created_at DESC
      LIMIT 1`,
    [userId],
  );
  return rows[0] || null;
}

/**
 * Physical delete of PENDING rows. We hard-delete (not flip to DISABLED)
 * because a PENDING row is not part of audit history — the user never
 * actually used it.
 */
async function deletePendingForUser(userId, conn) {
  const exec = conn || pool;
  await exec.execute(
    `DELETE FROM mfa_factors WHERE user_id = ? AND status = 'PENDING'`,
    [userId],
  );
}

module.exports = {
  insertTotp,
  activate,
  disable,
  disableAllForUser,
  touchLastUsed,
  findById,
  findActiveByUserId,
  findActiveTotpByUserId,
  findPendingTotpByUserId,
  deletePendingForUser,
};
