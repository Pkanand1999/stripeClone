'use strict';

// =============================================================================
// auth.controller.js  —  HTTP layer for password authentication.
// -----------------------------------------------------------------------------
// Controllers are thin: they translate HTTP → service-function call → HTTP.
// All business logic lives in services. Controllers worry about:
//   * input validation (express-validator chains)
//   * extracting request context (ip, ua, fingerprint, cookies)
//   * shaping the response body
//   * setting cookies / headers
//
// Why express-validator?
//   It's old but reliable, no schema generation needed, and the result of
//   `validationResult(req)` plugs neatly into our error middleware via the
//   `errors.array()` shape. For a larger project we'd switch to zod/joi.
// =============================================================================

const { body, validationResult } = require('express-validator');
const authService = require('../services/auth.service');
const deviceService = require('../services/device.service');
const config = require('../config/env');
const { E } = require('../utils/errors');

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

/**
 * Throw an AppError(400) if any validator on the request failed. Called at
 * the top of every controller action that has validators attached.
 *
 * Why throw instead of return-and-respond? Throwing routes the error into
 * the global error middleware, which produces the standard response shape.
 */
function _checkValidation(req) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    throw E.validation('Validation failed', { errors: errors.array() });
  }
}

/**
 * Collect "who is this and how did they get here" context. Used for
 * audit/attempt records and for trusted-device matching.
 *
 * `X-Device-Fingerprint` is set client-side (FingerprintJS or similar).
 * It's NOT a security boundary on its own — combined with a server-issued
 * trust cookie, it is. If the header is absent, trusted-device skipping
 * is impossible (which is fine — that's the safe default).
 */
function _ctx(req) {
  return {
    ip: req.ip,
    ua: req.headers['user-agent'] || '',
    deviceFingerprint: req.headers['x-device-fingerprint'] || null,
  };
}

// -----------------------------------------------------------------------------
// Validators — exported separately so routes/index.js can attach them BEFORE
// the controller function in the middleware chain.
// -----------------------------------------------------------------------------
const validators = {
  register: [
    body('email').isEmail().normalizeEmail(),
    // 12 minimum mirrors auth.service._validatePassword. Length capped at
    // 256 — argon2 has no real upper limit but very long strings are DoS bait.
    body('password').isString().isLength({ min: 12, max: 256 }),
  ],
  login: [
    body('email').isEmail().normalizeEmail(),
    // No min:12 here — old accounts may have shorter passwords. The service
    // returns the same generic "invalid credentials" so it doesn't matter.
    body('password').isString().isLength({ min: 1, max: 256 }),
  ],
  refresh: [body('refreshToken').isString().notEmpty()],
  changePassword: [
    body('currentPassword').isString().isLength({ min: 1 }),
    body('newPassword').isString().isLength({ min: 12, max: 256 }),
  ],
};

// -----------------------------------------------------------------------------
// Handlers — each one is a tiny adapter around a service call.
// -----------------------------------------------------------------------------

async function register(req, res) {
  _checkValidation(req);
  const { email, password } = req.body;
  const { ip, ua } = _ctx(req);
  const result = await authService.register({ email, password, ip, ua });
  // 201 Created — REST convention for "we made a new resource".
  res.status(201).json({ userId: result.userId });
}

/**
 * POST /auth/login — password step.
 *
 * Two possible response shapes:
 *   1) MFA NOT required → { mfaRequired:false, accessToken, refreshToken, ... }
 *   2) MFA required     → { mfaRequired:true, challengeToken, factors, ... }
 *      Client then POSTs /auth/mfa/verify with the challengeToken.
 */
async function login(req, res) {
  _checkValidation(req);
  const { email, password } = req.body;
  const { ip, ua, deviceFingerprint } = _ctx(req);
  // The trust cookie was set on this user's previous "trust this device" opt-in.
  const trustCookie = req.cookies ? req.cookies[deviceService.COOKIE_NAME] : null;

  const result = await authService.login({
    email,
    password,
    deviceFingerprint,
    trustCookie,
    ip,
    ua,
  });

  if (result.kind === 'CHALLENGE') {
    res.json({
      mfaRequired: true,
      challengeToken: result.challengeToken,
      factors: result.factors,
      expiresIn: result.expiresIn,
    });
    return;
  }

  res.json({
    mfaRequired: false,
    accessToken: result.accessToken,
    refreshToken: result.refreshToken,
    expiresIn: result.expiresIn,
    refreshExpiresIn: result.refreshExpiresIn,
    sessionId: result.sessionId,
  });
}

async function refresh(req, res) {
  _checkValidation(req);
  const { refreshToken } = req.body;
  const { ip, ua } = _ctx(req);
  const tokens = await authService.refresh({ refreshToken, ip, ua });
  res.json(tokens);
}

/**
 * Logout one device. requireAuth middleware has already populated req.auth.
 * 204 No Content because there's nothing useful to return — the client just
 * needs to know it worked.
 */
async function logout(req, res) {
  const { ip, ua } = _ctx(req);
  await authService.logout({
    sessionId: req.auth.sessionId,
    userId: req.auth.userId,
    ip,
    ua,
    reason: 'LOGOUT',
  });
  res.status(204).end();
}

/** Logout EVERYWHERE EXCEPT this device. Keeps the current session alive. */
async function logoutAll(req, res) {
  const { ip, ua } = _ctx(req);
  await authService.logoutAll({
    userId: req.auth.userId,
    exceptSessionId: req.auth.sessionId,
    ip,
    ua,
    reason: 'USER_REVOKE_ALL',
  });
  res.status(204).end();
}

/**
 * Change password. Route layer enforces step-up (HIGH auth_level) ON TOP of
 * this controller — see routes/index.js. The service ALSO re-checks the
 * current password as a second factor. Belt and braces.
 */
async function changePassword(req, res) {
  _checkValidation(req);
  const { currentPassword, newPassword } = req.body;
  const { ip, ua } = _ctx(req);
  await authService.changePassword({
    userId: req.auth.userId,
    currentPassword,
    newPassword,
    currentSessionId: req.auth.sessionId,
    ip,
    ua,
  });
  res.status(204).end();
}

/**
 * Shared cookie helper — set the trust cookie correctly.
 *
 * Cookie attributes explained:
 *   httpOnly    — JavaScript on the page cannot read this cookie. Defeats XSS.
 *   secure      — sent only over HTTPS. Local dev sets false because http://.
 *   sameSite=strict — never sent on cross-site requests. Defeats CSRF.
 *   maxAge      — expires automatically; doesn't rely on server-side cleanup.
 *   path=/      — sent to every endpoint of this service.
 *
 * mfa.controller.js calls this when verifyChallenge returns a trustCookie.
 */
function attachTrustCookie(res, trustCookie) {
  if (!trustCookie) return;
  res.cookie(trustCookie.cookieName, trustCookie.cookieValue, {
    httpOnly: true,
    secure: config.nodeEnv === 'production',
    sameSite: 'strict',
    maxAge: config.trustedDevice.ttlSeconds * 1000,
    path: '/',
  });
}

module.exports = {
  validators,
  register,
  login,
  refresh,
  logout,
  logoutAll,
  changePassword,
  attachTrustCookie,
};
