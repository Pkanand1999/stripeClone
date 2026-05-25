'use strict';

// =============================================================================
// mfa.controller.js  —  HTTP layer for MFA endpoints.
// -----------------------------------------------------------------------------
// Endpoints owned here:
//   * POST  /mfa/totp/enroll              — issue secret + QR (step 1 of 2)
//   * POST  /mfa/totp/enroll/verify       — confirm first code (step 2 of 2)
//   * DELETE /mfa                          — disable MFA (step-up required)
//   * POST  /auth/mfa/verify              — login step 2 (challenge → tokens)
//   * POST  /auth/step-up                 — bump session to HIGH auth level
//   * POST  /mfa/recovery-codes/regenerate — issue fresh recovery codes
//
// Like auth.controller, this file is thin — all the logic is in mfa.service.
// =============================================================================

const { body, validationResult } = require('express-validator');
const mfaService = require('../services/mfa.service');
const { attachTrustCookie } = require('./auth.controller');
const { E } = require('../utils/errors');

function _checkValidation(req) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    throw E.validation('Validation failed', { errors: errors.array() });
  }
}

function _ctx(req) {
  return {
    ip: req.ip,
    ua: req.headers['user-agent'] || '',
    deviceFingerprint: req.headers['x-device-fingerprint'] || null,
  };
}

// -----------------------------------------------------------------------------
// Validators
// -----------------------------------------------------------------------------
const validators = {
  // verifyChallenge accepts either a 6-digit TOTP or an 8-char recovery code
  // (with/without dash). Generous length range covers both shapes.
  verifyChallenge: [
    body('challengeToken').isString().notEmpty(),
    body('factor').isIn(['TOTP', 'RECOVERY']),
    body('code').isString().isLength({ min: 4, max: 32 }),
    body('trustDevice').optional().isBoolean(),
  ],
  // Enroll-verify is strictly a 6-digit TOTP — never a recovery code.
  enrollVerify: [body('code').isString().isLength({ min: 6, max: 6 })],
  // Step-up accepts the same factors as verifyChallenge.
  stepUp: [
    body('factor').isIn(['TOTP', 'RECOVERY']),
    body('code').isString().isLength({ min: 4, max: 32 }),
    body('stepUpFor').optional().isString().isLength({ max: 64 }),
  ],
};

// -----------------------------------------------------------------------------
// Handlers
// -----------------------------------------------------------------------------

/**
 * Step 1 of TOTP enrollment.
 * Returns { otpauthUri, qrPngDataUrl, manualEntryKey }.
 * The QR is a data URL the frontend can drop into <img src=...>.
 * `manualEntryKey` lets users type the secret if QR scan fails.
 */
async function startEnroll(req, res) {
  const { ip, ua } = _ctx(req);
  const r = await mfaService.startTotpEnroll({ userId: req.auth.userId, ip, ua });
  res.json({
    factorId: r.factorId,
    otpauthUri: r.otpauthUri,
    qrPngDataUrl: r.qrPngDataUrl,
    manualEntryKey: r.manualEntryKey,
  });
}

/**
 * Step 2 of TOTP enrollment.
 *
 * IMPORTANT: the recoveryCodes returned here are shown to the user ONCE.
 * The frontend MUST force the user to acknowledge / download them. If they
 * lose the phone before saving these, they're locked out and only ops can
 * recover. Do NOT log these codes anywhere on the server.
 */
async function verifyEnroll(req, res) {
  _checkValidation(req);
  const { code } = req.body;
  const { ip, ua } = _ctx(req);
  const r = await mfaService.verifyTotpEnroll({ userId: req.auth.userId, code, ip, ua });
  res.json({ recoveryCodes: r.recoveryCodes });
}

/**
 * Disable MFA. Routes guard requires step-up first — so even with a hijacked
 * session cookie, an attacker cannot turn MFA off without fresh code entry.
 */
async function disable(req, res) {
  const { ip, ua } = _ctx(req);
  await mfaService.disableMfa({ userId: req.auth.userId, ip, ua });
  res.status(204).end();
}

/**
 * POST /auth/mfa/verify — login step 2.
 *
 * If `trustDevice:true`, the service mints a trust cookie. We attach it to
 * the response here in the controller so the browser stores it. Whoever calls
 * this with `trustDevice:false` (or absent) gets no cookie.
 */
async function verifyChallenge(req, res) {
  _checkValidation(req);
  const { challengeToken, factor, code, trustDevice } = req.body;
  const { ip, ua, deviceFingerprint } = _ctx(req);
  const r = await mfaService.verifyChallenge({
    challengeToken,
    factor,
    code,
    trustDevice: !!trustDevice,
    deviceFingerprint,
    ip,
    ua,
  });
  if (r.trustCookie) attachTrustCookie(res, r.trustCookie);
  res.json({
    accessToken: r.accessToken,
    refreshToken: r.refreshToken,
    expiresIn: r.expiresIn,
    refreshExpiresIn: r.refreshExpiresIn,
    sessionId: r.sessionId,
  });
}

/**
 * POST /auth/step-up — re-verify MFA on an active session.
 * Returns a NEW access token with auth_level=HIGH for sensitive ops.
 * The OLD LOW token still works for normal endpoints until it expires.
 */
async function stepUp(req, res) {
  _checkValidation(req);
  const { factor, code, stepUpFor } = req.body;
  const { ip, ua } = _ctx(req);
  const r = await mfaService.stepUp({
    userId: req.auth.userId,
    sessionId: req.auth.sessionId,
    factor,
    code,
    stepUpFor,
    ip,
    ua,
  });
  res.json(r);
}

/**
 * Regenerate the 10 recovery codes. Old codes are INVALIDATED. Like enroll-
 * verify, the new codes are shown only in this response.
 */
async function regenerateRecoveryCodes(req, res) {
  const { ip, ua } = _ctx(req);
  const r = await mfaService.regenerateRecoveryCodes({ userId: req.auth.userId, ip, ua });
  res.json({ recoveryCodes: r.recoveryCodes });
}

module.exports = {
  validators,
  startEnroll,
  verifyEnroll,
  disable,
  verifyChallenge,
  stepUp,
  regenerateRecoveryCodes,
};
