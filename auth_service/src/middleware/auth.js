'use strict';

// =============================================================================
// auth.js  —  Route guards.
// -----------------------------------------------------------------------------
// Three guards exported here, each protecting a stronger requirement than
// the last:
//
//   requireAuth         → caller has a valid access token AND the session
//                         is still live (not revoked server-side).
//   requireMfaVerified  → on top of requireAuth, the access token says the
//                         user has completed MFA.
//   requireStepUp(why)  → on top of requireMfaVerified, the token says
//                         auth_level=HIGH — recent fresh MFA verification.
//
// Stack them in route definitions like Lego pieces:
//   router.delete('/mfa', requireAuth, requireMfaVerified, requireStepUp('MFA_DISABLE'), ...)
//
// All three populate `req.auth` with normalized fields so controllers
// don't have to dig into the JWT payload themselves.
// =============================================================================

const { verifyToken, PURPOSE, AUTH_LEVEL } = require('../utils/jwt');
const { E, CODES } = require('../utils/errors');
const sessionsRepo = require('../repositories/sessions.repo');

/**
 * requireAuth — every protected route starts with this.
 *
 * Flow:
 *   1) Pull bearer token from Authorization header.
 *   2) verifyToken with purpose=ACCESS → catches signature/expiry/purpose-mismatch.
 *   3) Look up session row — if it was revoked, reject even if the JWT is
 *      still cryptographically valid. This is how we get server-side
 *      revocation despite stateless JWTs.
 *   4) Attach req.auth for downstream middleware/controllers.
 *
 * Wrapped in a Promise so async errors flow to the Express error handler.
 */
function requireAuth(req, _res, next) {
  Promise.resolve()
    .then(async () => {
      const header = req.headers.authorization || '';
      const m = /^Bearer\s+(.+)$/i.exec(header);
      if (!m) throw E.unauthorized(CODES.TOKEN_INVALID, 'Missing bearer token');
      const payload = verifyToken(m[1], PURPOSE.ACCESS);

      // Server-side revocation check.
      const session = await sessionsRepo.findById(payload.sid);
      if (!session || session.revoked_at) {
        throw E.unauthorized(CODES.TOKEN_REVOKED, 'Session revoked');
      }
      // Defense in depth — token claims the session, but verify the userId
      // actually owns that session. Catches DB tampering / JWT confusion.
      if (session.user_id !== payload.sub) {
        throw E.unauthorized(CODES.TOKEN_INVALID, 'Session/user mismatch');
      }

      req.auth = {
        userId: payload.sub,
        sessionId: payload.sid,
        mfaVerified: !!payload.mfa_verified,
        // Default to LOW if the claim is somehow missing — never default to HIGH.
        authLevel: payload.auth_level || AUTH_LEVEL.LOW,
        scope: payload.scope || [],
        jti: payload.jti,
      };
      next();
    })
    .catch(next);
}

/**
 * requireMfaVerified — mount AFTER requireAuth.
 *
 * If the user has MFA enrolled, their access token will say mfa_verified=true
 * only AFTER they completed the challenge. Use this on routes that should
 * only ever be reached post-MFA (e.g., changing password, viewing sensitive
 * data).
 */
function requireMfaVerified(req, _res, next) {
  if (!req.auth) return next(E.unauthorized(CODES.TOKEN_INVALID, 'Not authenticated'));
  if (!req.auth.mfaVerified) {
    return next(E.forbidden(CODES.MFA_REQUIRED, 'MFA verification required'));
  }
  next();
}

/**
 * requireStepUp(stepUpFor) — mount AFTER requireMfaVerified.
 *
 * Some actions are too sensitive to be authorized by a long-lived session,
 * even with MFA. Examples: change password, disable MFA, approve payout.
 * The user must have re-verified MFA in the last few minutes (their
 * auth_level was bumped to HIGH).
 *
 * On failure we tell the client which action they tried, so the UX layer
 * can prompt with the right copy ("Confirm your identity to disable MFA").
 */
function requireStepUp(stepUpFor) {
  return function (req, _res, next) {
    if (!req.auth) return next(E.unauthorized(CODES.TOKEN_INVALID, 'Not authenticated'));
    if (req.auth.authLevel !== AUTH_LEVEL.HIGH) {
      return next(
        E.forbidden(CODES.STEP_UP_REQUIRED, 'Step-up authentication required', {
          stepUpFor: stepUpFor || null,
        }),
      );
    }
    next();
  };
}

module.exports = { requireAuth, requireMfaVerified, requireStepUp };
