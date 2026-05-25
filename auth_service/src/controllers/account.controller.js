'use strict';

// =============================================================================
// account.controller.js  —  Self-service "account settings" endpoints.
// -----------------------------------------------------------------------------
// These power the user-facing screens where someone can:
//   * See their active sessions   (GET /account/sessions)
//   * See their MFA status        (GET /account/mfa)
//   * See trusted devices         (GET /account/devices)
//   * Revoke a trusted device     (DELETE /account/devices/:id)
//   * Read their audit log        (GET /account/audit)
//
// All endpoints in this file run AFTER requireAuth, so req.auth is populated.
// The destructive one (revokeDevice) ALSO requires requireMfaVerified at the
// route layer — see routes/index.js.
//
// Why shape responses here?
//   Database rows have snake_case columns (created_at, user_id). API consumers
//   prefer camelCase. We translate at the controller boundary so DB schema
//   changes don't leak through. This keeps the JSON contract stable.
// =============================================================================

const sessionsRepo = require('../repositories/sessions.repo');
const deviceService = require('../services/device.service');
const auditRepo = require('../repositories/audit.repo');
const recoveryRepo = require('../repositories/recovery-codes.repo');
const mfaRepo = require('../repositories/mfa-factors.repo');

/**
 * List active sessions — the "where am I logged in?" screen.
 * Marks the caller's CURRENT session so the UI can show "(this device)".
 */
async function sessions(req, res) {
  const list = await sessionsRepo.listActiveForUser(req.auth.userId);
  res.json({
    sessions: list.map((s) => ({
      id: s.id,
      current: s.id === req.auth.sessionId,
      deviceId: s.device_id,
      ipCreated: s.ip_created,
      userAgent: s.ua_created,
      authLevel: s.auth_level,
      createdAt: s.created_at,
      lastSeenAt: s.last_seen_at,
    })),
  });
}

/** List trusted devices ("remember this device" opt-ins). */
async function devices(req, res) {
  const list = await deviceService.listForUser(req.auth.userId);
  res.json({
    devices: list.map((d) => ({
      id: d.id,
      label: d.label,
      ipCreated: d.ip_created,
      trustedAt: d.trusted_at,
      expiresAt: d.expires_at,
      lastSeenAt: d.last_seen_at,
    })),
  });
}

/**
 * Revoke ONE device. The service enforces "userId must match the row's
 * user_id" — so user A can't revoke user B's device by guessing the id.
 *
 * 204 on success, 404 if the device wasn't found (or belonged to someone else,
 * which we treat the same way — don't reveal whether the id exists).
 */
async function revokeDevice(req, res) {
  const { id } = req.params;
  const ok = await deviceService.revoke({
    userId: req.auth.userId,
    deviceId: id,
    ip: req.ip,
    ua: req.headers['user-agent'] || '',
  });
  if (!ok) {
    return res.status(404).json({ error: { code: 'NOT_FOUND', message: 'Device not found' } });
  }
  res.status(204).end();
}

/**
 * MFA status overview — "is MFA on?", "how many recovery codes left?".
 * Encourages users to regenerate codes when they're running low.
 */
async function mfaStatus(req, res) {
  const factors = await mfaRepo.findActiveByUserId(req.auth.userId);
  const remainingRecovery = await recoveryRepo.countUnconsumed(req.auth.userId);
  res.json({
    enabled: factors.length > 0,
    factors: factors.map((f) => ({
      id: f.id,
      type: f.type,
      label: f.label,
      isPrimary: !!f.is_primary,
      lastUsedAt: f.last_used_at,
      createdAt: f.created_at,
    })),
    recoveryCodesRemaining: remainingRecovery,
  });
}

/**
 * Self-service audit feed — shows the user "what happened to my account"
 * (logins, MFA changes, password changes, device events).
 *
 * Server-side limit is clamped in the repo so a hostile `?limit=` value
 * cannot force a giant table scan.
 */
async function audit(req, res) {
  const events = await auditRepo.listForUser({
    userId: req.auth.userId,
    limit: req.query.limit,
  });
  res.json({ events });
}

module.exports = { sessions, devices, revokeDevice, mfaStatus, audit };
