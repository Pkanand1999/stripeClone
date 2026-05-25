'use strict';

// =============================================================================
// login-attempts.repo.js  —  login_attempts table.
// -----------------------------------------------------------------------------
// Append-only log of every login try (good or bad). Drives:
//   * Threshold-based account lockout (combined with auth_credentials)
//   * Anomaly detection (lots of fails from one IP/email → fraud signal)
//   * Compliance evidence ("show me all failed logins for user X")
//
// Critical privacy note:
//   We store SHA-256(email) (emailHash), never the plaintext email. That
//   keeps a DB dump from being a list of email addresses, and stops emails
//   from accidentally showing up in query logs / slow-query logs.
// =============================================================================

const { pool } = require('../db/pool');

/**
 * Insert one attempt row. Every login path (success + fail + lockout + MFA)
 * calls this with an appropriate `outcome` enum value.
 */
async function insert(
  { emailHash, ip, outcome, reason, userId, deviceId, asn, country },
  conn,
) {
  const exec = conn || pool;
  await exec.execute(
    `INSERT INTO login_attempts
       (email_hash, ip, asn, country, outcome, reason, user_id, device_id)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      emailHash,
      ip,
      asn || null,
      country || null,
      outcome,
      reason || null,
      userId || null,
      deviceId || null,
    ],
  );
}

/**
 * "How many fails for this email in the last `sinceSeconds`?"
 *
 * Used by fraud / anomaly checks. Note this checks BOTH password fails and
 * MFA fails — failing 30 MFA codes in 5 minutes is just as suspicious as
 * failing 30 passwords.
 *
 * The indexes (email_hash, created_at) make this scan small.
 */
async function countFailsForEmail({ emailHash, sinceSeconds }, conn) {
  const exec = conn || pool;
  const [rows] = await exec.execute(
    `SELECT COUNT(*) AS cnt
       FROM login_attempts
      WHERE email_hash = ?
        AND outcome IN ('PASS_FAIL','MFA_FAIL')
        AND created_at >= DATE_SUB(NOW(3), INTERVAL ? SECOND)`,
    [emailHash, sinceSeconds],
  );
  return Number(rows[0].cnt);
}

module.exports = { insert, countFailsForEmail };
