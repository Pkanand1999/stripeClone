'use strict';

// =============================================================================
// auth.service.js  —  Password auth, sessions, refresh-token rotation.
// -----------------------------------------------------------------------------
// This file is the "brain" of password-based authentication. Controllers
// translate HTTP to function calls; this file owns the business rules.
//
// Public functions (controllers call these):
//   register({ email, password, ip, ua })
//      → create a user (dev stub) + credential row
//   login({ email, password, deviceFingerprint, trustCookie, ip, ua })
//      → password check, returns either TOKENS (no MFA) or CHALLENGE (MFA gate)
//   refresh({ refreshToken, ip, ua })
//      → rotate refresh token with reuse detection
//   logout({ sessionId, userId, ip, ua, reason })
//      → revoke ONE session
//   logoutAll({ userId, exceptSessionId, ip, ua, reason })
//      → revoke ALL sessions (e.g. after password change)
//   changePassword({ userId, currentPassword, newPassword, ... })
//      → with password-history reuse check + revoke-all-other-sessions
//
// Internal-ish:
//   _issueSession(...)  — called by mfa.service.js after a successful
//                         MFA verification, since MFA is what completes login
//                         for users who have it enrolled.
// =============================================================================

const config = require('../config/env');
const { tx } = require('../db/pool');
const { E, CODES } = require('../utils/errors');
const {
  hashPassword,
  verifyPassword,
  randomOpaqueToken,
  sha256Hex,
  normalizedEmailHash,
  uuidv4,
} = require('../utils/crypto');
const {
  signAccessToken,
  signChallengeToken,
  AUTH_LEVEL,
} = require('../utils/jwt');
const audit = require('../utils/audit');

const devUsersRepo = require('../repositories/dev-users.repo');
const credentialsRepo = require('../repositories/credentials.repo');
const sessionsRepo = require('../repositories/sessions.repo');
const refreshRepo = require('../repositories/refresh-tokens.repo');
const mfaFactorsRepo = require('../repositories/mfa-factors.repo');
const trustedDevicesRepo = require('../repositories/trusted-devices.repo');
const loginAttemptsRepo = require('../repositories/login-attempts.repo');
const deviceService = require('./device.service');

// =============================================================================
// Password policy — keep this in ONE place so we can tighten it later.
// -----------------------------------------------------------------------------
// Minimal version today: length only. Future work to add:
//   * zxcvbn strength score
//   * haveibeenpwned (k-anonymity) breach check
//   * deny-list of company-specific strings (brand, support@, etc.)
// =============================================================================
function _validatePassword(pw) {
  if (typeof pw !== 'string' || pw.length < 12) {
    throw E.validation('Password must be at least 12 characters', { field: 'password' });
  }
  if (pw.length > 256) {
    // 256 is conservative — argon2 has no real upper limit, but extremely
    // long inputs are usually a denial-of-service vector.
    throw E.validation('Password is too long', { field: 'password' });
  }
}

/**
 * Prevent reuse of the last N passwords (configurable).
 * Returns the current history array so the caller can prepend the old hash
 * onto it after the change succeeds.
 */
async function _enforcePasswordHistory(userId, newPassword) {
  const cred = await credentialsRepo.findByUserId(userId);
  if (!cred) return [];
  const history = Array.isArray(cred.password_history) ? cred.password_history : [];
  // Walk every old hash. argon2.verify() is slow — but we only run this on
  // password CHANGE, not on every login, so the cost is fine.
  for (const oldHash of history) {
    if (await verifyPassword(oldHash, newPassword)) {
      throw E.conflict(CODES.PASSWORD_REUSED, 'Password was used recently. Choose a new one.');
    }
  }
  return history;
}

// =============================================================================
// REGISTER — dev-mode only.
// -----------------------------------------------------------------------------
// In production this would be split between user_service (creates identity)
// and auth_service (creates credential). Here, with no user_service yet, we
// create both rows in one transaction using dev_users_stub.
//
// Transaction reasoning:
//   * If credential insert fails after the user row, we end up with a user
//     that has no password. The transaction rolls both back.
//   * The user-exists check ALSO lives in the transaction so two concurrent
//     registrations of the same email can't both succeed (the second one
//     either sees the row or hits the unique-index error → caller retries).
// =============================================================================
async function register({ email, password, ip, ua }) {
  _validatePassword(password);

  // Hash BEFORE opening the transaction. Argon2 is slow (~100ms); we don't
  // want to hold a DB connection for that long.
  const passwordHash = await hashPassword(password);

  const userId = uuidv4();

  await tx(async (conn) => {
    const existing = await devUsersRepo.findByEmail(email, conn);
    if (existing) {
      throw E.conflict(CODES.EMAIL_TAKEN, 'Email already registered');
    }
    await devUsersRepo.insert({ userId, email }, conn);
    await credentialsRepo.insert({ userId, passwordHash }, conn);
  });

  await audit.publish({
    type: audit.EVENT.ACCOUNT_REGISTERED,
    userId,
    ip,
    ua,
    // We never log the plaintext email in audit; only its hash.
    context: { emailHash: normalizedEmailHash(email) },
  });

  return { userId };
}

// =============================================================================
// LOGIN STEP 1 — password verification.
// -----------------------------------------------------------------------------
// This function is responsible for ONE thing: prove the bearer knows the
// password. The result is either:
//   { kind: 'TOKENS', ... }     → done. No MFA needed (or trusted device).
//   { kind: 'CHALLENGE', ... }  → need MFA. Client must call mfa.verifyChallenge.
//
// Three subtle things this function does that beginners often miss:
//
//   1) Timing safety: even if the email doesn't exist, we still run an
//      argon2.verify() against a dummy hash. Otherwise an attacker can
//      probe "does user@example.com exist?" by measuring response time.
//
//   2) Trusted device check: AFTER password OK and BEFORE forcing MFA, we
//      check whether this device cookie + fingerprint matches an existing
//      trust record. If yes, skip MFA on this device (30-day window).
//
//   3) No-MFA fallback: if the user has zero ACTIVE MFA factors, we issue
//      tokens directly. mfa_verified=true because we treat "no MFA enrolled"
//      as the user's choice (we should also nudge them to enable MFA in UI).
// =============================================================================
async function login({ email, password, deviceFingerprint, trustCookie, ip, ua }) {
  const emailHash = normalizedEmailHash(email);

  // ----- Look up user (timing-safe path: we ALWAYS run argon2 below) -----
  const user = await devUsersRepo.findByEmail(email);
  if (user && user.status !== 'ACTIVE') {
    // Account suspended by ops. Don't even try the password.
    await loginAttemptsRepo.insert({ emailHash, ip, outcome: 'PASS_FAIL', reason: 'SUSPENDED' });
    throw E.forbidden(CODES.ACCOUNT_SUSPENDED, 'Account is not active');
  }

  let cred = user ? await credentialsRepo.findByUserId(user.user_id) : null;

  // ----- Lockout check (account-level brute-force protection) -----
  if (cred && cred.is_locked && cred.locked_until && new Date(cred.locked_until) > new Date()) {
    await loginAttemptsRepo.insert({
      emailHash,
      ip,
      outcome: 'LOCKED',
      reason: 'ACCOUNT_LOCKED',
      userId: user.user_id,
    });
    // 423 Locked is the precise HTTP status. Includes lockedUntil so a
    // good UI can show "try again in X minutes" instead of generic 401.
    throw E.locked('Account is temporarily locked', { lockedUntil: cred.locked_until });
  }

  // ----- Verify password (timing-safe even on miss) -----
  // The dummy hash is a real argon2id structure. argon2.verify() against
  // it runs in roughly the same time as a real verify, so an attacker can't
  // distinguish "user not found" (fast) from "wrong password" (slow).
  const dummyHash =
    '$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
  const ok = await verifyPassword(cred ? cred.password_hash : dummyHash, password);

  if (!user || !cred || !ok) {
    // Increment fail counter — but ONLY when the user exists. We don't want
    // an attacker to lock out arbitrary accounts by failing logins on emails
    // they don't own. (Locking the existing user account is fine — the
    // legitimate owner just waits the lock-duration out.)
    if (cred) {
      await credentialsRepo.incrementFailedAttempts({
        userId: cred.user_id,
        lockAfter: config.lockout.failsBeforeLock,
        lockDurationSeconds: config.lockout.lockDurationSeconds,
      });
    }
    await loginAttemptsRepo.insert({
      emailHash,
      ip,
      outcome: 'PASS_FAIL',
      reason: 'INVALID_PASSWORD',
      userId: user ? user.user_id : null,
    });
    await audit.publish({
      type: audit.EVENT.LOGIN_FAIL,
      severity: audit.SEVERITY.WARN,
      userId: user ? user.user_id : null,
      ip,
      ua,
      context: { emailHash, reason: 'INVALID_CREDENTIALS' },
    });
    // Generic error — NEVER reveal whether email exists. This is one of the
    // most common information-disclosure bugs in homemade auth systems.
    throw E.unauthorized(CODES.INVALID_CREDENTIALS, 'Invalid email or password');
  }

  // ----- Password OK → reset the fail counter so honest typos don't lock -----
  if (cred.failed_attempts > 0) {
    await credentialsRepo.resetFailedAttempts(user.user_id);
  }

  // ----- Trusted device shortcut: skip MFA if cookie + fingerprint match -----
  let skippedMfaByDevice = false;
  if (deviceFingerprint && trustCookie) {
    const td = await deviceService.matchTrustCookie({
      userId: user.user_id,
      deviceFingerprint,
      trustCookie,
    });
    if (td) {
      skippedMfaByDevice = true;
      // Bump last_seen_at so the device looks "recently active" in /account/devices.
      await trustedDevicesRepo.touch(td.id);
    }
  }

  // ----- Decide whether to gate on MFA -----
  const activeFactors = await mfaFactorsRepo.findActiveByUserId(user.user_id);
  const mfaEnabled = activeFactors.length > 0;

  if (mfaEnabled && !skippedMfaByDevice) {
    // Build the list of factor types the client can use to satisfy this
    // challenge. Always append RECOVERY as a fallback option.
    const factorTypes = Array.from(new Set(activeFactors.map((f) => f.type)));
    factorTypes.push('RECOVERY');

    const challenge = signChallengeToken({ userId: user.user_id, factors: factorTypes });

    await audit.publish({
      type: audit.EVENT.MFA_VERIFY_OK, // tagged as "challenge issued" via context
      severity: audit.SEVERITY.INFO,
      userId: user.user_id,
      ip,
      ua,
      context: { stage: 'CHALLENGE_ISSUED', factors: factorTypes },
    });

    return {
      kind: 'CHALLENGE',
      challengeToken: challenge.token,
      factors: factorTypes,
      expiresIn: challenge.expiresIn,
    };
  }

  // ----- No MFA needed → cut the session straight away -----
  return _issueSession({
    userId: user.user_id,
    mfaVerified: true, // "no MFA" is treated as MFA-satisfied for routing purposes
    ip,
    ua,
    emailHash,
    note: skippedMfaByDevice ? 'TRUSTED_DEVICE' : 'NO_MFA',
  });
}

// =============================================================================
// _issueSession — the actual "issue access + refresh tokens" path.
// -----------------------------------------------------------------------------
// Called by:
//   * login()                       — when MFA is not required
//   * mfa.service.verifyChallenge() — when MFA completes successfully
//
// What happens here:
//   * Allocate sessionId + refreshFamily (both UUIDs).
//   * Generate a 256-bit opaque refresh token. Store ONLY sha256(token).
//   * Open a transaction so the session row and the first refresh row are
//     created together (no orphaned sessions if anything fails).
//   * Sign a short-lived access JWT.
// =============================================================================
async function _issueSession({ userId, mfaVerified, ip, ua, emailHash, note, deviceId }) {
  const sessionId = uuidv4();
  const family = uuidv4();
  const refreshJti = uuidv4();

  // The opaque token is the RAW secret the client gets. We never store this.
  const refreshOpaque = randomOpaqueToken();
  // The DB stores only the SHA-256 of the token. If the DB leaks, the
  // attacker has hashes — not usable refresh tokens.
  const refreshHash = sha256Hex(refreshOpaque);

  await tx(async (conn) => {
    await sessionsRepo.insert(
      {
        id: sessionId,
        userId,
        refreshFamily: family,
        deviceId: deviceId || null,
        ipCreated: ip || '',
        uaCreated: ua || '',
        authLevel: AUTH_LEVEL.LOW,
      },
      conn,
    );
    await refreshRepo.insert(
      {
        jti: refreshJti,
        userId,
        sessionId,
        family,
        tokenHash: refreshHash,
        parentJti: null, // root of a new rotation chain
        ttlSeconds: config.refresh.ttlSeconds,
      },
      conn,
    );
  });

  const access = signAccessToken({
    userId,
    sessionId,
    mfaVerified,
    authLevel: AUTH_LEVEL.LOW,
  });

  // Attempt log row (separate from audit; this drives rate limit analysis).
  await loginAttemptsRepo.insert({
    emailHash,
    ip: ip || '',
    outcome: 'PASS_OK',
    reason: note || null,
    userId,
  });
  await audit.publish({
    type: audit.EVENT.LOGIN_SUCCESS,
    userId,
    ip,
    ua,
    context: { sessionId, mfaVerified, note },
  });

  return {
    kind: 'TOKENS',
    accessToken: access.token,
    refreshToken: refreshOpaque,
    expiresIn: access.expiresIn,
    refreshExpiresIn: config.refresh.ttlSeconds,
    sessionId,
  };
}

// =============================================================================
// REFRESH — rotate the refresh token with reuse detection.
// -----------------------------------------------------------------------------
// Theory:
//   A refresh token is the long-lived credential. If it ever leaks, the
//   attacker can mint access tokens forever. To minimize the damage we:
//     1) Make refresh tokens ROTATE: every refresh swaps the old token for
//        a new one (the old one is marked `used_at`).
//     2) Detect REUSE: if a token marked `used_at` is presented again, the
//        legitimate client and the attacker BOTH have access to a token. We
//        cannot tell which is which. Safest move: revoke the whole "family"
//        (the chain of all tokens that rotated from the same root) and
//        force re-login.
//
// Why "family" instead of just the current token?
//   Suppose attacker steals token T1. Legit client rotates T1→T2 normally.
//   Attacker also calls /refresh with T1. We detect "T1 already used".
//   If we only revoked T1, the attacker's earlier successful rotation
//   (somewhere in the chain) might still be valid. By revoking the entire
//   family, we cut the attacker (and the legit user) off in one stroke.
//
// Race condition handling:
//   markUsed() is an UPDATE ... WHERE used_at IS NULL — it returns 1 only
//   if THIS call won the race. If 0 rows updated, two concurrent rotations
//   tried to use the same token. Treat that as reuse (safer than wrong).
// =============================================================================
async function refresh({ refreshToken, ip, ua }) {
  if (!refreshToken || typeof refreshToken !== 'string') {
    throw E.unauthorized(CODES.TOKEN_INVALID, 'Missing refresh token');
  }
  const tokenHash = sha256Hex(refreshToken);
  const rt = await refreshRepo.findByTokenHash(tokenHash);
  if (!rt) {
    // Unknown hash = forged or already-purged token. Generic error.
    throw E.unauthorized(CODES.TOKEN_INVALID, 'Invalid refresh token');
  }
  if (rt.revoked_at) {
    throw E.unauthorized(CODES.TOKEN_REVOKED, 'Refresh token revoked');
  }
  if (new Date(rt.expires_at) < new Date()) {
    throw E.unauthorized(CODES.TOKEN_EXPIRED, 'Refresh token expired');
  }

  // ----- REUSE DETECTION (the most important branch in this file) -----
  if (rt.used_at) {
    await tx(async (conn) => {
      // Wipe the whole rotation chain + all sessions tied to it.
      await refreshRepo.revokeFamily({ family: rt.family, reason: 'REUSE' }, conn);
      await sessionsRepo.revokeByRefreshFamily(
        { family: rt.family, reason: 'REFRESH_REUSE' },
        conn,
      );
    });
    await audit.publish({
      type: audit.EVENT.REFRESH_REUSE_DETECTED,
      severity: audit.SEVERITY.HIGH, // page security
      userId: rt.user_id,
      ip,
      ua,
      context: { family: rt.family, sessionId: rt.session_id },
    });
    throw E.unauthorized(CODES.SESSION_COMPROMISED, 'Session compromised. Please login again.');
  }

  // ----- Session sanity (server-side revocation) -----
  // Even if the refresh token itself is fine, the session may have been
  // revoked (e.g., user clicked "log out everywhere"). Honor that.
  const session = await sessionsRepo.findById(rt.session_id);
  if (!session || session.revoked_at) {
    throw E.unauthorized(CODES.TOKEN_REVOKED, 'Session revoked');
  }

  // ----- Rotate -----
  const newJti = uuidv4();
  const newOpaque = randomOpaqueToken();
  const newHash = sha256Hex(newOpaque);

  await tx(async (conn) => {
    // markUsed enforces "first writer wins" — atomic UPDATE with WHERE.
    const marked = await refreshRepo.markUsed(rt.jti, conn);
    if (!marked) {
      // Lost a race with a concurrent rotation = effectively reuse.
      await refreshRepo.revokeFamily({ family: rt.family, reason: 'REUSE_RACE' }, conn);
      await sessionsRepo.revokeByRefreshFamily(
        { family: rt.family, reason: 'REFRESH_RACE' },
        conn,
      );
      throw E.unauthorized(CODES.SESSION_COMPROMISED, 'Session compromised. Please login again.');
    }
    // Insert the NEW token in the same family. parent_jti links the chain.
    await refreshRepo.insert(
      {
        jti: newJti,
        userId: rt.user_id,
        sessionId: rt.session_id,
        family: rt.family,
        tokenHash: newHash,
        parentJti: rt.jti,
        ttlSeconds: config.refresh.ttlSeconds,
      },
      conn,
    );
    // Bump session.last_seen_at — useful for "active sessions" UIs.
    await sessionsRepo.touch(rt.session_id, conn);
  });

  // New access token. mfa_verified is implicitly true because the original
  // login (root of this family) passed MFA — refresh never gates on MFA.
  const access = signAccessToken({
    userId: rt.user_id,
    sessionId: rt.session_id,
    mfaVerified: true,
    authLevel: AUTH_LEVEL.LOW,
  });

  await audit.publish({
    type: audit.EVENT.REFRESH_ROTATED,
    userId: rt.user_id,
    ip,
    ua,
    context: { sessionId: rt.session_id, family: rt.family },
  });

  return {
    accessToken: access.token,
    refreshToken: newOpaque,
    expiresIn: access.expiresIn,
    refreshExpiresIn: config.refresh.ttlSeconds,
  };
}

// =============================================================================
// LOGOUT — revoke a single session + all its refresh tokens.
// -----------------------------------------------------------------------------
// We revoke the refresh chain (not just the session) so a leaked refresh
// token cannot resurrect a "logged out" session.
// =============================================================================
async function logout({ sessionId, userId, ip, ua, reason = 'LOGOUT' }) {
  await tx(async (conn) => {
    await sessionsRepo.revoke({ id: sessionId, reason }, conn);
    await refreshRepo.revokeBySession(sessionId, conn);
  });
  await audit.publish({
    type: audit.EVENT.LOGOUT,
    userId,
    ip,
    ua,
    context: { sessionId, reason },
  });
}

// =============================================================================
// LOGOUT-ALL — useful after password change, MFA disable, suspected compromise.
// -----------------------------------------------------------------------------
// `exceptSessionId` is the caller's own session — we keep it alive so the
// user isn't immediately kicked out of the device they just used to change
// their password. The UX is: "all OTHER sessions are revoked".
// =============================================================================
async function logoutAll({ userId, exceptSessionId, ip, ua, reason }) {
  await tx(async (conn) => {
    await sessionsRepo.revokeAllForUser({ userId, reason, exceptSessionId }, conn);
    // Also revoke the refresh tokens for those sessions. Repo doesn't have a
    // single "by user except sessionId" helper yet, so do it inline here.
    await conn.execute(
      `UPDATE refresh_tokens
          SET revoked_at = NOW(3)
        WHERE user_id = ? AND revoked_at IS NULL
          ${exceptSessionId ? 'AND session_id <> ?' : ''}`,
      exceptSessionId ? [userId, exceptSessionId] : [userId],
    );
  });
  await audit.publish({
    type: audit.EVENT.SESSION_REVOKED,
    severity: audit.SEVERITY.WARN,
    userId,
    ip,
    ua,
    context: { reason, exceptSessionId: exceptSessionId || null, scope: 'ALL' },
  });
}

// =============================================================================
// CHANGE PASSWORD
// -----------------------------------------------------------------------------
// Guard at the route layer requires step-up (HIGH auth_level). On top of that
// we ALSO require the user to re-enter the CURRENT password. Why both?
//   * Step-up proves recent MFA (defeats stolen-cookie attacks).
//   * Current-password proves they know the existing secret (defeats a
//     session-hijack scenario where attacker has the cookie but not the pw).
// Belt and braces — this is the most sensitive auth-flow change.
//
// After success:
//   * Old hash goes into history (so it can't be reused next time).
//   * ALL other sessions are killed — if an attacker is sitting on a stolen
//     refresh token, this evicts them. Caller's session stays alive.
// =============================================================================
async function changePassword({ userId, currentPassword, newPassword, ip, ua, currentSessionId }) {
  _validatePassword(newPassword);
  const cred = await credentialsRepo.findByUserId(userId);
  if (!cred) throw E.notFound('Credential not found');

  const ok = await verifyPassword(cred.password_hash, currentPassword);
  if (!ok) {
    throw E.unauthorized(CODES.INVALID_CREDENTIALS, 'Current password incorrect');
  }
  // No-reuse check.
  const history = await _enforcePasswordHistory(userId, newPassword);

  const newHash = await hashPassword(newPassword);
  // Prepend old hash; trim to N entries (config-driven).
  const newHistory = [cred.password_hash, ...history].slice(0, 5);

  await credentialsRepo.updatePassword({ userId, newPasswordHash: newHash, history: newHistory });

  // Kill every other device so a stolen session can't survive a password change.
  await logoutAll({
    userId,
    exceptSessionId: currentSessionId,
    ip,
    ua,
    reason: 'PASSWORD_CHANGED',
  });

  await audit.publish({
    type: audit.EVENT.PASSWORD_CHANGED,
    severity: audit.SEVERITY.WARN,
    userId,
    ip,
    ua,
    context: {},
  });
}

module.exports = {
  register,
  login,
  refresh,
  logout,
  logoutAll,
  changePassword,
  // Exposed to mfa.service so it can issue tokens after a successful MFA verify.
  _issueSession,
};
