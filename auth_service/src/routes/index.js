'use strict';

// =============================================================================
// routes/index.js  —  Single source of truth for HTTP routes + middleware order.
// -----------------------------------------------------------------------------
// All routes live here so you can see at a glance:
//   * What endpoints exist
//   * What auth/rate-limit guards each one has
//   * What order middleware runs in
//
// Middleware chain rule (left → right):
//   rate-limit  →  validators  →  requireAuth  →  requireMfaVerified  →
//   requireStepUp  →  controller
//
// You can pick and choose — most routes use a subset. The order matters:
//   * rate-limit FIRST so we throttle bots before doing expensive work
//   * validators second so we reject malformed input cheaply
//   * auth chain after that — only authenticated users reach the controller
// =============================================================================

const express = require('express');
const config = require('../config/env');

const authController = require('../controllers/auth.controller');
const mfaController = require('../controllers/mfa.controller');
const accountController = require('../controllers/account.controller');
const healthController = require('../controllers/health.controller');

const { requireAuth, requireMfaVerified, requireStepUp } = require('../middleware/auth');
const { rateLimit, keys } = require('../middleware/ratelimit');

// -----------------------------------------------------------------------------
// asyncH — wraps an async controller so thrown / rejected errors flow into
// Express's error pipeline (and our global error handler).
//
// Without this, an unhandled rejection in an async route just... hangs.
// Express 4 only auto-forwards SYNC throws; async ones must call next(err).
// (Express 5 fixes this, but we're on 4 for ecosystem stability.)
// -----------------------------------------------------------------------------
const asyncH = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function buildRouter() {
  const router = express.Router();

  // ========================================================================
  // HEALTH — no auth, no rate limit. K8s probes hit these constantly.
  // ========================================================================
  router.get('/health/live', asyncH(healthController.live));
  router.get('/health/ready', asyncH(healthController.ready));

  // ========================================================================
  // AUTH — PUBLIC endpoints (no Bearer token required)
  // ========================================================================

  // POST /auth/register
  // Throttled per-IP because a single bot would otherwise spam fake accounts.
  // 10 per hour is loose enough for legitimate signup spikes (marketing event).
  router.post(
    '/auth/register',
    rateLimit({ keyFn: keys.byIp('register'), max: 10, windowSeconds: 3600 }),
    authController.validators.register,
    asyncH(authController.register),
  );

  // POST /auth/login
  // TWO stacked rate limits:
  //   1) per-IP — catches credential stuffing from one source box
  //   2) per-email — protects ONE user from being targeted from many IPs
  // Either bucket exhausting causes a 429.
  router.post(
    '/auth/login',
    rateLimit({
      keyFn: keys.loginByIp,
      max: 20,
      windowSeconds: config.ratelimit.loginWindowSeconds,
    }),
    rateLimit({
      keyFn: keys.loginByEmail,
      max: config.ratelimit.loginMax,
      windowSeconds: config.ratelimit.loginWindowSeconds,
    }),
    authController.validators.login,
    asyncH(authController.login),
  );

  // POST /auth/mfa/verify
  // Per-IP throttle. The challenge token has its own per-jti attempt counter
  // (in the service), so this is the broader "stop bots hitting the verify
  // endpoint" bucket.
  router.post(
    '/auth/mfa/verify',
    rateLimit({ keyFn: keys.byIp('mfa-verify'), max: 30, windowSeconds: 600 }),
    mfaController.validators.verifyChallenge,
    asyncH(mfaController.verifyChallenge),
  );

  // POST /auth/refresh
  // Loose-ish limit — a healthy client refreshes every ~10 min, but mobile
  // apps that go offline and back can refresh in bursts.
  router.post(
    '/auth/refresh',
    rateLimit({ keyFn: keys.byIp('refresh'), max: 120, windowSeconds: 900 }),
    authController.validators.refresh,
    asyncH(authController.refresh),
  );

  // ========================================================================
  // AUTH — AUTHENTICATED (Bearer token required)
  // ========================================================================

  // Plain logout — only need a valid access token.
  router.post('/auth/logout', requireAuth, asyncH(authController.logout));

  // Logout-all is more destructive — require MFA-verified so a hijacked
  // pre-MFA session can't nuke the user's other devices.
  router.post(
    '/auth/logout-all',
    requireAuth,
    requireMfaVerified,
    asyncH(authController.logoutAll),
  );

  // Password change. Hardest gauntlet in the app:
  //   requireAuth + MFA-verified + step-up + current-password check (service).
  router.post(
    '/auth/password',
    requireAuth,
    requireMfaVerified,
    requireStepUp('PASSWORD_CHANGE'),
    authController.validators.changePassword,
    asyncH(authController.changePassword),
  );

  // ========================================================================
  // MFA enroll / disable
  // ========================================================================

  // Enroll step 1 — just needs a logged-in user. We don't require MFA-verified
  // here because the user MAY NOT have MFA yet (that's the whole point).
  router.post('/mfa/totp/enroll', requireAuth, asyncH(mfaController.startEnroll));

  // Enroll step 2 — same guard.
  router.post(
    '/mfa/totp/enroll/verify',
    requireAuth,
    mfaController.validators.enrollVerify,
    asyncH(mfaController.verifyEnroll),
  );

  // Disable MFA — sensitive. Require step-up so a stolen session cookie
  // alone cannot turn MFA off.
  router.delete(
    '/mfa',
    requireAuth,
    requireMfaVerified,
    requireStepUp('MFA_DISABLE'),
    asyncH(mfaController.disable),
  );

  // Regenerate recovery codes — also step-up, because regenerating
  // invalidates the user's old codes.
  router.post(
    '/mfa/recovery-codes/regenerate',
    requireAuth,
    requireMfaVerified,
    requireStepUp('RECOVERY_REGEN'),
    asyncH(mfaController.regenerateRecoveryCodes),
  );

  // ========================================================================
  // STEP-UP
  // ========================================================================
  // Step-up itself is the gateway to HIGH. Caller is already authenticated
  // and MFA-verified; this re-checks MFA and bumps the session.
  // Per-user rate limit prevents brute-forcing the step-up code.
  router.post(
    '/auth/step-up',
    requireAuth,
    requireMfaVerified,
    rateLimit({
      keyFn: keys.byUser('stepup'),
      max: config.ratelimit.mfaMax,
      windowSeconds: config.ratelimit.mfaWindowSeconds,
    }),
    mfaController.validators.stepUp,
    asyncH(mfaController.stepUp),
  );

  // ========================================================================
  // ACCOUNT self-service — read-mostly UI endpoints
  // ========================================================================

  router.get('/account/sessions', requireAuth, asyncH(accountController.sessions));
  router.get('/account/mfa', requireAuth, asyncH(accountController.mfaStatus));
  router.get('/account/devices', requireAuth, asyncH(accountController.devices));

  // Revoking a device is destructive → require MFA-verified.
  // (Note: not full step-up — choosing UX balance. Bump to step-up if
  // device revocation becomes a high-impact action in your threat model.)
  router.delete(
    '/account/devices/:id',
    requireAuth,
    requireMfaVerified,
    asyncH(accountController.revokeDevice),
  );

  router.get('/account/audit', requireAuth, asyncH(accountController.audit));

  return router;
}

module.exports = { buildRouter };
