'use strict';

// =============================================================================
// jwt.js  —  JSON Web Token signing & verification.
// -----------------------------------------------------------------------------
// What is a JWT?
//   A JWT is a compact, signed JSON object: header.payload.signature
//   - header  : algorithm + token type
//   - payload : "claims" — small JSON like { sub: userId, exp: 1700000000 }
//   - signature : HMAC or RSA signature over header.payload, using a secret
//   We give it to the client; the client sends it back; we verify the
//   signature and trust the claims (because tampering invalidates the signature).
//
// Why we use it:
//   * Stateless — the server can verify a token without a DB lookup.
//   * Standard — every framework speaks JWT.
//
// Why we DON'T over-trust it:
//   * A JWT is bearer-only: anyone holding it can use it. Treat it like cash.
//   * It cannot be revoked without server-side state. So we keep access tokens
//     SHORT (10 min) and require a refresh-token rotation (server-side) for
//     long sessions.
//   * We additionally check `session.revoked_at` on every authenticated
//     request — that gives us server-side revocation despite "stateless" JWT.
//
// HS256 vs RS256 (algorithm choice):
//   * HS256 = symmetric (same secret signs and verifies). Simpler, used here.
//   * RS256 = asymmetric (private key signs, public key verifies). Required
//     once user_service / api_gateway / other services need to verify tokens
//     issued by auth_service — they shouldn't have access to the signing key.
//   For now (single service), HS256 is fine. Migration to RS256 = swap algo
//   + load PEM files. The rest of the code does not change.
//
// =============================================================================
// Token PURPOSES — every token has a `purpose` claim
// =============================================================================
// One of the most common JWT bugs is "token confusion": a token issued for
// one stage of auth is replayed at another stage. We protect against this
// by stamping `purpose` into every token and refusing to accept it at any
// stage that expects a different purpose.
//
//   ACCESS     — full API access. Issued only after a complete login (or
//                a successful refresh).
//   CHALLENGE  — issued immediately after password verify, BEFORE the user
//                completes MFA. Carries NO scope. Only valid input to the
//                /auth/mfa/verify endpoint. 3-minute lifetime.
//   STEP_UP    — issued after a user with an active LOW session re-verifies
//                MFA to perform a sensitive action (payout, password change).
//                5-minute lifetime; HIGH auth_level claim.
// -----------------------------------------------------------------------------

const jwt = require('jsonwebtoken');
const config = require('../config/env');
const { uuidv4 } = require('./crypto');
const { E, CODES } = require('./errors');

// Purpose enum — exported so callers verify with the right purpose.
const PURPOSE = Object.freeze({
  ACCESS: 'access',
  CHALLENGE: 'mfa_challenge',
  STEP_UP: 'step_up',
});

// auth_level claim on the access token.
//   LOW   = normal session. Most endpoints accept this.
//   HIGH  = recently re-verified MFA (step-up). Required for sensitive ops.
const AUTH_LEVEL = Object.freeze({
  LOW: 'LOW',
  HIGH: 'HIGH',
});

// -----------------------------------------------------------------------------
// Helpers — sign/verify options shared by all three token types.
// -----------------------------------------------------------------------------
// `issuer` and `audience` let downstream services scope-check tokens. Even
// if an attacker steals a signing key and forges a JWT, they have to know
// the correct iss/aud, and these are baked into our verify path.
// -----------------------------------------------------------------------------
function _signOptions(ttlSeconds) {
  return {
    algorithm: 'HS256',
    issuer: config.jwt.issuer,
    audience: config.jwt.audience,
    expiresIn: ttlSeconds,   // jsonwebtoken sets `exp` claim automatically
  };
}

function _verifyOptions() {
  return {
    // CRITICAL: pin the allowed algorithm. Without this, an attacker could
    // submit a token signed with alg=none or use a public key with HS256 to
    // bypass verification (classic JWT attack).
    algorithms: ['HS256'],
    issuer: config.jwt.issuer,
    audience: config.jwt.audience,
  };
}

// -----------------------------------------------------------------------------
// ACCESS token — the main authorization credential.
//
// Claims we set:
//   sub          : user id (standard JWT subject claim)
//   purpose      : 'access'        — token-confusion guard
//   sid          : session id      — lets us revoke server-side via session row
//   mfa_verified : bool            — false ONLY when user has no MFA enrolled
//   auth_level   : 'LOW' | 'HIGH'  — bumped to HIGH after step-up
//   scope        : array of scope strings (future RBAC; empty for now)
//   jti          : unique token id — useful for tracing / future blacklisting
//
// Lifetime: 10 minutes (config.jwt.accessTtlSeconds). Short, because we
// can't revoke a JWT mid-flight; the next refresh check will catch the revoke.
// -----------------------------------------------------------------------------
function signAccessToken({ userId, sessionId, mfaVerified, authLevel = AUTH_LEVEL.LOW, scope = [] }) {
  const jti = uuidv4();
  const token = jwt.sign(
    {
      sub: userId,
      purpose: PURPOSE.ACCESS,
      sid: sessionId,
      mfa_verified: !!mfaVerified,
      auth_level: authLevel,
      scope,
      jti,
    },
    config.jwt.secret,
    _signOptions(config.jwt.accessTtlSeconds),
  );
  return { token, jti, expiresIn: config.jwt.accessTtlSeconds };
}

// -----------------------------------------------------------------------------
// CHALLENGE token — short-lived gate between password and MFA.
//
// Why this token exists:
//   The biggest beginner mistake in auth: "password verify → issue access JWT".
//   That means the user has full API access BEFORE finishing MFA. We fix this
//   by issuing a "challenge" token that carries no scope. The only endpoint
//   that accepts it is /auth/mfa/verify.
//
// Lifetime: 3 minutes. Long enough to type a TOTP; short enough that a stolen
// challenge token expires before it can be abused.
// -----------------------------------------------------------------------------
function signChallengeToken({ userId, factors }) {
  const jti = uuidv4();
  const token = jwt.sign(
    {
      sub: userId,
      purpose: PURPOSE.CHALLENGE,
      factors,                // which factors the user can use to complete
      jti,
    },
    config.jwt.secret,
    _signOptions(config.jwt.challengeTtlSeconds),
  );
  return { token, jti, expiresIn: config.jwt.challengeTtlSeconds };
}

// -----------------------------------------------------------------------------
// STEP-UP token — for sensitive operations on an already-authenticated user.
//
// Example flow:
//   User is logged in at LOW. They click "Withdraw $10,000".
//   API responds 403 STEP_UP_REQUIRED.
//   Client prompts for TOTP → POST /auth/step-up with code.
//   Server verifies TOTP, returns this step-up token (auth_level=HIGH).
//   Client retries withdrawal with the step-up token in Authorization header.
//
// Lifetime: 5 minutes. The HIGH window is intentionally tight — if the user
// walks away from the laptop after step-up, the elevated access expires soon.
//
// step_up_for: human-readable label of which action this elevation is for.
//              We don't enforce it strictly today, but it shows up in audit
//              logs and we can tighten later.
// -----------------------------------------------------------------------------
function signStepUpToken({ userId, sessionId, stepUpFor, scope = [] }) {
  const jti = uuidv4();
  const token = jwt.sign(
    {
      sub: userId,
      purpose: PURPOSE.STEP_UP,
      sid: sessionId,
      step_up_for: stepUpFor,
      auth_level: AUTH_LEVEL.HIGH,
      scope,
      jti,
    },
    config.jwt.secret,
    _signOptions(config.jwt.stepUpTtlSeconds),
  );
  return { token, jti, expiresIn: config.jwt.stepUpTtlSeconds };
}

// -----------------------------------------------------------------------------
// verifyToken — single choke-point for all JWT verification.
//
// Always pass the expected purpose. If the caller forgets, this function still
// verifies signature + expiry, but the purpose check prevents token confusion.
//
// Translation of jsonwebtoken errors → our domain error codes:
//   - TokenExpiredError    → AUTH_TOKEN_EXPIRED
//   - JsonWebTokenError    → AUTH_TOKEN_INVALID (signature failed, malformed, etc)
//   - purpose mismatch     → AUTH_TOKEN_INVALID
// -----------------------------------------------------------------------------
function verifyToken(token, expectedPurpose) {
  if (!token || typeof token !== 'string') {
    throw E.unauthorized(CODES.TOKEN_INVALID, 'Missing or malformed token');
  }
  let payload;
  try {
    payload = jwt.verify(token, config.jwt.secret, _verifyOptions());
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      throw E.unauthorized(CODES.TOKEN_EXPIRED, 'Token expired');
    }
    // Don't expose the specific reason (signature vs malformed) to the client
    // — that just helps attackers.
    throw E.unauthorized(CODES.TOKEN_INVALID, 'Invalid token');
  }
  if (expectedPurpose && payload.purpose !== expectedPurpose) {
    throw E.unauthorized(CODES.TOKEN_INVALID, 'Token purpose mismatch', {
      expected: expectedPurpose,
      got: payload.purpose,
    });
  }
  return payload;
}

module.exports = {
  PURPOSE,
  AUTH_LEVEL,
  signAccessToken,
  signChallengeToken,
  signStepUpToken,
  verifyToken,
};
