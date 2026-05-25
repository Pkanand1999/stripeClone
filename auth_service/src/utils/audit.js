'use strict';

// =============================================================================
// audit.js  —  Append-only security event log.
// -----------------------------------------------------------------------------
// Audit logs are NOT application logs. Application logs (pino) are for
// debugging — verbose, ephemeral, may be sampled. Audit logs are evidence:
//
//   * Compliance (PCI-DSS, SOC2, RBI) requires recording security events
//     such as login, MFA changes, password changes, privileged actions.
//   * Incident response: when a breach happens, you need to reconstruct
//     who did what and when, with cryptographic confidence.
//   * Customer support: "why was my account locked?" → audit_events answers.
//
// Production architecture (target):
//   auth_service → Kafka(auth.audit.v1) → audit_service → S3 Object Lock
//   The store must be append-only / WORM (Write Once Read Many) so an
//   attacker who compromises auth_service still cannot delete the trail.
//
// What we ship today (Phase 0):
//   Synchronous insert into the local `audit_events` MySQL table. Not
//   ideal but acceptable while we're a single service. The publish()
//   function below is the seam where we'll later swap in a Kafka producer
//   without touching service code.
//
// Failure handling:
//   publish() NEVER throws. If audit insert fails, we log loudly to the
//   application log and keep serving the request. Reasoning:
//     * If we throw, a transient DB issue would cause every login to fail.
//     * We DO want to know about audit failures → alert on the ERROR log.
//   For HIGH-severity events you might want to be stricter later.
// =============================================================================

const auditRepo = require('../repositories/audit.repo');
const logger = require('./logger');

// -----------------------------------------------------------------------------
// EVENT — the canonical catalog of audit event types.
//
// One global constant set so we can:
//   * grep the codebase for who emits a given event
//   * type-check at review time
//   * later treat these as the schema for the Kafka topic
//
// New events go here, not as random strings.
// -----------------------------------------------------------------------------
const EVENT = Object.freeze({
  // ---- account lifecycle ----
  ACCOUNT_REGISTERED:       'ACCOUNT_REGISTERED',
  ACCOUNT_LOCKED:           'ACCOUNT_LOCKED',
  ACCOUNT_UNLOCKED:         'ACCOUNT_UNLOCKED',
  PASSWORD_CHANGED:         'PASSWORD_CHANGED',

  // ---- login / logout ----
  LOGIN_SUCCESS:            'LOGIN_SUCCESS',
  LOGIN_FAIL:               'LOGIN_FAIL',
  LOGIN_THROTTLED:          'LOGIN_THROTTLED',
  LOGOUT:                   'LOGOUT',

  // ---- tokens ----
  REFRESH_ROTATED:          'REFRESH_ROTATED',
  REFRESH_REUSE_DETECTED:   'REFRESH_REUSE_DETECTED',  // high-severity!
  SESSION_REVOKED:          'SESSION_REVOKED',

  // ---- MFA ----
  MFA_ENROLL_INITIATED:     'MFA_ENROLL_INITIATED',
  MFA_ENABLED:              'MFA_ENABLED',
  MFA_DISABLED:             'MFA_DISABLED',
  MFA_VERIFY_OK:            'MFA_VERIFY_OK',
  MFA_VERIFY_FAIL:          'MFA_VERIFY_FAIL',
  MFA_RECOVERY_CODE_USED:   'MFA_RECOVERY_CODE_USED',
  MFA_RECOVERY_TRIGGERED:   'MFA_RECOVERY_TRIGGERED',

  // ---- step-up ----
  STEP_UP_GRANTED:          'STEP_UP_GRANTED',
  STEP_UP_FAIL:             'STEP_UP_FAIL',

  // ---- trusted devices ----
  DEVICE_TRUSTED:           'DEVICE_TRUSTED',
  DEVICE_REVOKED:           'DEVICE_REVOKED',
});

// SEVERITY ladder:
//   INFO  — routine, expected (login success, refresh)
//   WARN  — concerning but not necessarily malicious (login fail, MFA fail)
//   HIGH  — page someone (refresh reuse = stolen token, recovery triggered)
const SEVERITY = Object.freeze({ INFO: 'INFO', WARN: 'WARN', HIGH: 'HIGH' });

/**
 * Emit an audit event. Never throws.
 *
 * @param {object} event
 * @param {string} event.type      one of EVENT.*
 * @param {string} [event.severity] one of SEVERITY.* (default INFO)
 * @param {string} [event.userId]
 * @param {string} [event.ip]
 * @param {string} [event.ua]
 * @param {string} [event.traceId] correlation id for distributed tracing
 * @param {object} [event.context] arbitrary structured data
 */
async function publish(event) {
  try {
    await auditRepo.insert({
      eventType: event.type,
      severity: event.severity || SEVERITY.INFO,
      userId: event.userId || null,
      actorIp: event.ip || null,
      actorUa: event.ua || null,
      traceId: event.traceId || null,
      context: event.context || {},
    });
  } catch (err) {
    // Audit failure is a serious operational issue — log loudly so monitoring
    // / SIEM can alert. We still don't throw so the request can complete.
    logger.error(
      { err: err.message, event: event.type, userId: event.userId },
      'Audit publish failed',
    );
  }
}

module.exports = { EVENT, SEVERITY, publish };
