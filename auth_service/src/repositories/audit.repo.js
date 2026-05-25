'use strict';

// =============================================================================
// audit.repo.js  —  audit_events table (the immutable trail).
// -----------------------------------------------------------------------------
// This repo is the seam between utils/audit.js (which is the call site for
// the rest of the codebase) and the storage layer. Right now we write to
// MySQL. When we ship audit_service + Kafka, we change ONLY this file —
// every emit() call in the rest of the codebase stays the same.
//
// Schema notes:
//   * `id` is a UUID we generate here (not auto-increment) so the event id
//     can be produced before the row is written, included in logs, etc.
//   * `context` is JSON — we let the caller pass any structured payload.
// =============================================================================

const { pool } = require('../db/pool');
const { uuidv4 } = require('../utils/crypto');

/**
 * Insert an audit row. CAST(? AS JSON) is the safe way to push a JSON
 * string into a JSON column from mysql2; the alternative is to use the
 * JSON_OBJECT(...) function in SQL which is far more verbose.
 */
async function insert(
  { eventType, severity, userId, actorIp, actorUa, traceId, context },
  conn,
) {
  const exec = conn || pool;
  await exec.execute(
    `INSERT INTO audit_events
       (id, event_type, severity, user_id, actor_ip, actor_ua, trace_id, context)
     VALUES (?, ?, ?, ?, ?, ?, ?, CAST(? AS JSON))`,
    [
      uuidv4(),
      eventType,
      severity || 'INFO',
      userId || null,
      actorIp || null,
      actorUa || null,
      traceId || null,
      JSON.stringify(context || {}),
    ],
  );
}

/**
 * User-visible "your security activity" feed.
 *
 * Note the LIMIT is INTERPOLATED, not a parameter, because mysql2 doesn't
 * accept LIMIT as a prepared-statement placeholder on older MySQL versions.
 * To prevent injection we clamp + cast to int FIRST. Never trust the
 * `limit` value as-is.
 */
async function listForUser({ userId, limit = 50 }, conn) {
  const exec = conn || pool;
  // Clamp into [1, 500] so a malicious caller can't ask for a million rows
  // and force a table scan.
  const lim = Math.min(Math.max(parseInt(limit, 10) || 50, 1), 500);
  const [rows] = await exec.execute(
    `SELECT id, event_type, severity, actor_ip, context, occurred_at
       FROM audit_events
      WHERE user_id = ?
      ORDER BY occurred_at DESC
      LIMIT ${lim}`,
    [userId],
  );
  return rows;
}

module.exports = { insert, listForUser };
