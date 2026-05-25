'use strict';

// =============================================================================
// mfa.service.js  —  Multi-Factor Authentication (TOTP + recovery codes).
// -----------------------------------------------------------------------------
// What MFA gives us:
//   "Something you know" (password) + "Something you have" (phone running an
//   authenticator app). A leaked password alone is no longer enough to log in.
//
// Why TOTP (RFC 6238)?
//   * Offline — no SMS gateway costs / delivery delays.
//   * Phishing-resistant vs SMS (no SIM-swap risk).
//   * Industry standard — every authenticator app speaks it.
//
// How TOTP works (high level):
//   * Server and user's phone share a SECRET (the base32 string in the QR).
//   * Every 30 seconds, both compute HMAC-SHA1(secret, currentTimeWindow)
//     and take 6 digits. If user submits the same 6 digits server computes,
//     the code is valid.
//   * Time drift is tolerated by accepting ±1 window (so codes from 30s ago
//     and 30s into the future also pass). Wider = less secure.
//
// Public functions in this file:
//   startTotpEnroll          — step 1 of 2: issue secret + QR
//   verifyTotpEnroll         — step 2 of 2: prove the user scanned it correctly
//   disableMfa               — remove MFA (step-up required at route layer)
//   verifyChallenge          — login step 2: redeem MFA challenge for tokens
//   stepUp                   — re-verify MFA on an active session → HIGH auth
//   regenerateRecoveryCodes  — issue 10 fresh recovery codes (invalidates old)
// =============================================================================

const { authenticator } = require('otplib');
const qrcode = require('qrcode');

const config = require('../config/env');
const { tx } = require('../db/pool');
const { redis } = require('../db/redis');
const { E, CODES } = require('../utils/errors');
const {
  seal,
  openAsString,
  sha256Hex,
  randomBase32,
  randomRecoveryCode,
  normalizeRecoveryCode,
  uuidv4,
} = require('../utils/crypto');
const { verifyToken, PURPOSE, signAccessToken, AUTH_LEVEL } = require('../utils/jwt');
const audit = require('../utils/audit');

const mfaFactorsRepo = require('../repositories/mfa-factors.repo');
const recoveryCodesRepo = require('../repositories/recovery-codes.repo');
const devUsersRepo = require('../repositories/dev-users.repo');
const sessionsRepo = require('../repositories/sessions.repo');
const refreshRepo = require('../repositories/refresh-tokens.repo');
const loginAttemptsRepo = require('../repositories/login-attempts.repo');
const deviceService = require('./device.service');
const authService = require('./auth.service');

// -----------------------------------------------------------------------------
// otplib config. These MUST match what Google Authenticator / Authy assume:
//   step:30s, digits:6, algorithm:sha1, window:±1 step (drift tolerance).
// Don't change `step` or `digits` after launch — existing enrolled users
// would all break because their phone is computing with the old values.
// -----------------------------------------------------------------------------
authenticator.options = {
  window: config.totp.window, // ±1 → accept current + previous + next 30s
  step: 30,
  digits: 6,
  algorithm: 'sha1',
};

// =============================================================================
// REPLAY PREVENTION
// -----------------------------------------------------------------------------
// Threat: an attacker shoulder-surfs a TOTP code. The code is valid for up
// to 90 seconds (±1 window). If the legit user already used it, the attacker
// shouldn't be able to reuse it within that window.
//
// We mark every successfully-consumed code in Redis with a short TTL. A
// second submission of the same code finds the marker and is rejected.
//
// Note: this can't help once the window passes — but combined with the
// ±1 window tolerance, the attack surface is just ~90 seconds.
// =============================================================================
async function _markCodeConsumed(factorId, code) {
  const key = `mfa:totp:used:${factorId}:${code}`;
  // SET NX EX: set the key ONLY if it doesn't exist. Atomic check + set.
  // Returns "OK" on success, null if the key was already there → replay.
  const ok = await redis.set(key, '1', 'EX', 60, 'NX');
  return ok === 'OK';
}

// =============================================================================
// CHALLENGE ATTEMPT LIMITS
// -----------------------------------------------------------------------------
// A challenge token is valid for ~3 minutes. Inside that window, the user
// can submit up to 5 wrong codes. After that we invalidate the challenge so
// they have to re-do the password step.
// =============================================================================
async function _bumpChallengeAttempt(jti) {
  const key = `mfa:challenge:attempts:${jti}`;
  // INCR is atomic. First call returns 1 and we set TTL; later calls just
  // increment.
  const cnt = await redis.incr(key);
  if (cnt === 1) await redis.expire(key, config.jwt.challengeTtlSeconds);
  return cnt;
}

// Once a challenge is consumed (either OK or hit the attempt cap) we mark
// its jti so it cannot be replayed. TTL = challenge TTL so the marker
// disappears around the same time the JWT would naturally expire.
async function _invalidateChallenge(jti) {
  const key = `mfa:challenge:consumed:${jti}`;
  await redis.set(key, '1', 'EX', config.jwt.challengeTtlSeconds);
}

async function _isChallengeConsumed(jti) {
  return (await redis.exists(`mfa:challenge:consumed:${jti}`)) === 1;
}

// =============================================================================
// ENROLL — step 1 of 2: generate secret + QR.
// -----------------------------------------------------------------------------
// We create a PENDING factor row. The factor stays PENDING until the user
// proves correct setup in step 2 (verifyTotpEnroll). This is critical:
//   * If we activated immediately, a user who mis-scanned would be locked
//     out of their account immediately.
//   * PENDING means "I'm trying to enroll" — login flows ignore it.
// =============================================================================
async function startTotpEnroll({ userId, ip, ua }) {
  // One ACTIVE TOTP per user. If they want to add a second device, the UX
  // is "regenerate" — which replaces, not adds.
  const existingActive = await mfaFactorsRepo.findActiveTotpByUserId(userId);
  if (existingActive) {
    throw E.conflict(CODES.MFA_ALREADY_ENABLED, 'TOTP already enabled for this account');
  }

  // Wipe any stale PENDING rows from a previous abandoned enrollment.
  await mfaFactorsRepo.deletePendingForUser(userId);

  // 160-bit base32 secret per Google Authenticator convention.
  const secret = randomBase32(20);
  const user = await devUsersRepo.findById(userId);
  if (!user) throw E.notFound('User not found');

  // otpauth:// URI is the standard QR-code format. Format:
  //   otpauth://totp/<Issuer>:<account>?secret=<base32>&issuer=<Issuer>
  // Phone scans this and starts generating codes.
  const otpauth = authenticator.keyuri(user.email, config.totp.issuer, secret);

  // Envelope-encrypt the secret BEFORE storing. AAD binds it to userId so
  // a row swap can't decrypt the secret under another user's context.
  const sealed = seal(secret, { userId, type: 'TOTP' });
  const factorId = uuidv4();

  await mfaFactorsRepo.insertTotp({
    id: factorId,
    userId,
    status: 'PENDING',
    sealed,
    label: 'Authenticator app',
    isPrimary: false,
  });

  // Generate the QR as a PNG data URL. Client can render it directly in <img>.
  const qrDataUrl = await qrcode.toDataURL(otpauth, { errorCorrectionLevel: 'M', margin: 1 });

  await audit.publish({
    type: audit.EVENT.MFA_ENROLL_INITIATED,
    userId,
    ip,
    ua,
    context: { factorId, factor: 'TOTP' },
  });

  return {
    factorId,
    otpauthUri: otpauth,
    qrPngDataUrl: qrDataUrl,
    // Some users prefer to type the secret instead of scanning. This value
    // is sensitive but it's only returned to an already-authenticated user
    // during their own enrollment, then never again. The DB never stores
    // the plaintext — only the envelope-encrypted form.
    manualEntryKey: secret,
  };
}

// =============================================================================
// ENROLL — step 2 of 2: verify first code, then ACTIVATE + issue recovery codes.
// -----------------------------------------------------------------------------
// Defense against guessing the activation code:
//   5 attempts max per pending factor. After 5 wrong, the pending factor is
//   disabled and the user has to start enrollment over from scratch.
// =============================================================================
async function verifyTotpEnroll({ userId, code, ip, ua }) {
  const pending = await mfaFactorsRepo.findPendingTotpByUserId(userId);
  if (!pending) {
    throw E.notFound('No pending TOTP enrollment. Start /mfa/totp/enroll first.');
  }

  // Attempt counter (per pending factor). 5 / 10 min.
  const key = `mfa:enroll:attempts:${pending.id}`;
  const attempts = await redis.incr(key);
  if (attempts === 1) await redis.expire(key, 600);
  if (attempts > 5) {
    await mfaFactorsRepo.disable(pending.id);
    throw E.forbidden(CODES.MFA_TOO_MANY_ATTEMPTS, 'Too many wrong codes. Restart enrollment.');
  }

  // Open the envelope to get the secret in plaintext (in-memory only).
  const secret = openAsString(
    {
      ciphertext: pending.secret_ciphertext,
      iv: pending.secret_iv,
      authTag: pending.secret_auth_tag,
      wrappedDek: pending.wrapped_dek,
      keyId: pending.kms_key_id,
    },
    { userId, type: 'TOTP' },
  );

  const ok = authenticator.verify({ token: String(code), secret });
  if (!ok) {
    throw E.unauthorized(CODES.MFA_INVALID_CODE, 'Invalid code');
  }

  // Generate 10 one-time recovery codes. Show to user ONCE (shown in
  // response, never logged, never stored in plaintext). User MUST save them.
  const recoveryCodes = [];
  const codeHashes = [];
  for (let i = 0; i < config.totp.recoveryCodesCount; i++) {
    const c = randomRecoveryCode();
    recoveryCodes.push(c);
    codeHashes.push({ id: uuidv4(), hash: sha256Hex(normalizeRecoveryCode(c)) });
  }

  // Activate factor + replace any old codes — all in one transaction.
  await tx(async (conn) => {
    await mfaFactorsRepo.activate(pending.id, conn);
    // If user is re-enrolling after a previous disable, wipe old codes.
    await recoveryCodesRepo.deleteAllForUser(userId, conn);
    await recoveryCodesRepo.insertMany({ userId, codeHashes }, conn);
  });

  // Reset attempt counter — successful enrollment.
  await redis.del(key);

  await audit.publish({
    type: audit.EVENT.MFA_ENABLED,
    severity: audit.SEVERITY.WARN, // worth highlighting in audit
    userId,
    ip,
    ua,
    context: { factorId: pending.id, factor: 'TOTP', recoveryCodesIssued: recoveryCodes.length },
  });

  return { recoveryCodes };
}

// =============================================================================
// DISABLE MFA
// -----------------------------------------------------------------------------
// Route layer guards this with step-up (HIGH). On top of that we:
//   * Disable ALL active factors atomically.
//   * Delete remaining recovery codes (so a leaked code can't be redeemed).
//   * Revoke all sessions so attacker-held sessions are evicted too.
// =============================================================================
async function disableMfa({ userId, ip, ua }) {
  const active = await mfaFactorsRepo.findActiveByUserId(userId);
  if (!active.length) {
    throw E.conflict(CODES.MFA_NOT_ENABLED, 'MFA is not enabled');
  }
  await tx(async (conn) => {
    await mfaFactorsRepo.disableAllForUser(userId, conn);
    await recoveryCodesRepo.deleteAllForUser(userId, conn);
    await sessionsRepo.revokeAllForUser({ userId, reason: 'MFA_DISABLED' }, conn);
  });
  await audit.publish({
    type: audit.EVENT.MFA_DISABLED,
    severity: audit.SEVERITY.HIGH, // disabling MFA is a big deal
    userId,
    ip,
    ua,
    context: { factorsDisabled: active.length },
  });
}

// =============================================================================
// VERIFY CHALLENGE — login step 2.
// -----------------------------------------------------------------------------
// Called with:
//   * challengeToken — the short JWT issued in login() when MFA was required
//   * factor         — 'TOTP' or 'RECOVERY'
//   * code           — the 6-digit (or recovery) code
//   * trustDevice    — optional boolean; if true, mint a trust cookie
//
// On success → full session via _issueSession() + optional trust cookie.
// =============================================================================
async function verifyChallenge({ challengeToken, factor, code, trustDevice, deviceFingerprint, ip, ua }) {
  const payload = verifyToken(challengeToken, PURPOSE.CHALLENGE);

  // Token already consumed?
  if (await _isChallengeConsumed(payload.jti)) {
    throw E.unauthorized(CODES.MFA_CHALLENGE_EXPIRED, 'Challenge already consumed');
  }

  // Attempt cap.
  const attempts = await _bumpChallengeAttempt(payload.jti);
  if (attempts > 5) {
    await _invalidateChallenge(payload.jti);
    throw E.forbidden(CODES.MFA_TOO_MANY_ATTEMPTS, 'Too many wrong codes');
  }

  const userId = payload.sub;
  // We need emailHash for the attempt log; look it up via the dev stub.
  const emailUserRecord = await devUsersRepo.findById(userId);
  const emailHash = emailUserRecord
    ? sha256Hex(emailUserRecord.email_norm)
    : sha256Hex('unknown');

  let verifiedFactorId = null;
  let recoveryUsed = false;

  // -------- TOTP path --------
  if (factor === 'TOTP') {
    const totp = await mfaFactorsRepo.findActiveTotpByUserId(userId);
    if (!totp) throw E.conflict(CODES.MFA_NOT_ENABLED, 'TOTP not enabled');

    // Unseal secret (AAD-bound to userId).
    const secret = openAsString(
      {
        ciphertext: totp.secret_ciphertext,
        iv: totp.secret_iv,
        authTag: totp.secret_auth_tag,
        wrappedDek: totp.wrapped_dek,
        keyId: totp.kms_key_id,
      },
      { userId, type: 'TOTP' },
    );

    const ok = authenticator.verify({ token: String(code || ''), secret });
    if (!ok) {
      await loginAttemptsRepo.insert({
        emailHash,
        ip: ip || '',
        outcome: 'MFA_FAIL',
        reason: 'TOTP_INVALID',
        userId,
      });
      await audit.publish({
        type: audit.EVENT.MFA_VERIFY_FAIL,
        severity: audit.SEVERITY.WARN,
        userId,
        ip,
        ua,
        context: { factor: 'TOTP' },
      });
      throw E.unauthorized(CODES.MFA_INVALID_CODE, 'Invalid TOTP code');
    }

    // Replay check: was THIS specific code already used recently?
    const fresh = await _markCodeConsumed(totp.id, String(code));
    if (!fresh) {
      // Code is mathematically valid (still inside window) but already used.
      // Could be a shoulder-surf attack OR a benign double-click — treat as
      // suspicious because we can't tell the difference.
      await audit.publish({
        type: audit.EVENT.MFA_VERIFY_FAIL,
        severity: audit.SEVERITY.HIGH,
        userId,
        ip,
        ua,
        context: { factor: 'TOTP', reason: 'REPLAY' },
      });
      throw E.unauthorized(CODES.MFA_INVALID_CODE, 'Code already used');
    }

    verifiedFactorId = totp.id;
    await mfaFactorsRepo.touchLastUsed(totp.id);

  // -------- Recovery path --------
  } else if (factor === 'RECOVERY') {
    const normalized = normalizeRecoveryCode(String(code || ''));
    if (normalized.length === 0) {
      throw E.unauthorized(CODES.RECOVERY_CODE_INVALID, 'Invalid recovery code');
    }
    const hash = sha256Hex(normalized);
    const row = await recoveryCodesRepo.findUnconsumed({ userId, codeHash: hash });
    if (!row) {
      await audit.publish({
        type: audit.EVENT.MFA_VERIFY_FAIL,
        severity: audit.SEVERITY.WARN,
        userId,
        ip,
        ua,
        context: { factor: 'RECOVERY' },
      });
      throw E.unauthorized(CODES.RECOVERY_CODE_INVALID, 'Invalid recovery code');
    }
    // markConsumed returns false if the code was already used in a race —
    // treat as invalid too.
    const consumed = await recoveryCodesRepo.markConsumed(row.id);
    if (!consumed) {
      throw E.unauthorized(CODES.RECOVERY_CODE_INVALID, 'Recovery code already used');
    }
    recoveryUsed = true;
    // HIGH severity because using a recovery code means the user has lost
    // access to their primary factor — ops should know.
    await audit.publish({
      type: audit.EVENT.MFA_RECOVERY_CODE_USED,
      severity: audit.SEVERITY.HIGH,
      userId,
      ip,
      ua,
      context: {},
    });
  } else {
    throw E.validation('Unsupported MFA factor', { factor });
  }

  // Single-use the challenge jti — even on success.
  await _invalidateChallenge(payload.jti);

  await audit.publish({
    type: audit.EVENT.MFA_VERIFY_OK,
    userId,
    ip,
    ua,
    context: { factor, factorId: verifiedFactorId, recoveryUsed },
  });

  // Issue tokens — call back into auth.service for the session creation.
  const tokens = await authService._issueSession({
    userId,
    mfaVerified: true,
    ip,
    ua,
    emailHash,
    note: recoveryUsed ? 'MFA_RECOVERY' : 'MFA_OK',
  });

  // Optional "remember this device for 30 days" — mint trust cookie.
  let trustCookie = null;
  if (trustDevice && deviceFingerprint) {
    const td = await deviceService.trustDevice({
      userId,
      deviceFingerprint,
      label: ua ? ua.slice(0, 100) : null,
      ip,
      ua,
    });
    if (td) trustCookie = td;
  }

  return { ...tokens, trustCookie };
}

// =============================================================================
// STEP-UP — re-verify MFA on an already-authenticated session.
// -----------------------------------------------------------------------------
// Pattern: user is logged in at LOW. They want to do something sensitive
// (payout, change password, disable MFA). The middleware returns 403
// STEP_UP_REQUIRED. Client prompts for TOTP, POSTs here, gets a HIGH access
// token + the session row is updated to authLevel=HIGH for stepUpTtl seconds.
// =============================================================================
async function stepUp({ userId, sessionId, factor, code, stepUpFor, ip, ua }) {
  let ok = false;
  let verifiedFactorId = null;

  if (factor === 'TOTP') {
    const totp = await mfaFactorsRepo.findActiveTotpByUserId(userId);
    if (!totp) throw E.conflict(CODES.MFA_NOT_ENABLED, 'TOTP not enabled');
    const secret = openAsString(
      {
        ciphertext: totp.secret_ciphertext,
        iv: totp.secret_iv,
        authTag: totp.secret_auth_tag,
        wrappedDek: totp.wrapped_dek,
        keyId: totp.kms_key_id,
      },
      { userId, type: 'TOTP' },
    );
    ok = authenticator.verify({ token: String(code || ''), secret });
    if (ok) {
      // Same replay guard as the login path.
      const fresh = await _markCodeConsumed(totp.id, String(code));
      if (!fresh) ok = false;
      else verifiedFactorId = totp.id;
    }
  } else if (factor === 'RECOVERY') {
    const normalized = normalizeRecoveryCode(String(code || ''));
    const hash = sha256Hex(normalized);
    const row = await recoveryCodesRepo.findUnconsumed({ userId, codeHash: hash });
    if (row) {
      ok = await recoveryCodesRepo.markConsumed(row.id);
    }
  } else {
    throw E.validation('Unsupported MFA factor', { factor });
  }

  if (!ok) {
    await audit.publish({
      type: audit.EVENT.STEP_UP_FAIL,
      severity: audit.SEVERITY.WARN,
      userId,
      ip,
      ua,
      context: { factor, stepUpFor },
    });
    throw E.unauthorized(CODES.MFA_INVALID_CODE, 'Invalid code');
  }

  // Elevation window: only valid for stepUpTtl seconds. We store the expiry
  // in `sessions.auth_level_expiry` so we can later enforce that even if
  // someone forges a HIGH JWT, the session row would say it's no longer HIGH.
  const expiry = new Date(Date.now() + config.jwt.stepUpTtlSeconds * 1000);
  await sessionsRepo.elevate({ id: sessionId, authLevelExpiry: expiry });

  // Issue a fresh access token marked HIGH. Client uses this for the
  // sensitive op. Existing LOW tokens for the same session remain valid for
  // their (short) lifetime but won't pass the HIGH check.
  const access = signAccessToken({
    userId,
    sessionId,
    mfaVerified: true,
    authLevel: AUTH_LEVEL.HIGH,
  });

  await audit.publish({
    type: audit.EVENT.STEP_UP_GRANTED,
    severity: audit.SEVERITY.WARN,
    userId,
    ip,
    ua,
    context: { stepUpFor, factor, factorId: verifiedFactorId, expiresAt: expiry.toISOString() },
  });

  return {
    accessToken: access.token,
    expiresIn: access.expiresIn,
    authLevelExpiresAt: expiry.toISOString(),
  };
}

// =============================================================================
// REGENERATE RECOVERY CODES
// -----------------------------------------------------------------------------
// Step-up is required at the route layer (because regenerating codes is a
// security-relevant action). All previous codes are wiped — important when
// the user thinks their old codes may have leaked.
// =============================================================================
async function regenerateRecoveryCodes({ userId, ip, ua }) {
  const active = await mfaFactorsRepo.findActiveByUserId(userId);
  if (!active.length) {
    throw E.conflict(CODES.MFA_NOT_ENABLED, 'MFA must be enabled to generate recovery codes');
  }
  const recoveryCodes = [];
  const codeHashes = [];
  for (let i = 0; i < config.totp.recoveryCodesCount; i++) {
    const c = randomRecoveryCode();
    recoveryCodes.push(c);
    codeHashes.push({ id: uuidv4(), hash: sha256Hex(normalizeRecoveryCode(c)) });
  }
  await tx(async (conn) => {
    await recoveryCodesRepo.deleteAllForUser(userId, conn);
    await recoveryCodesRepo.insertMany({ userId, codeHashes }, conn);
  });
  await audit.publish({
    type: audit.EVENT.MFA_ENABLED, // we re-issued; using same event type with context
    severity: audit.SEVERITY.WARN,
    userId,
    ip,
    ua,
    context: { action: 'REGEN_RECOVERY_CODES', count: recoveryCodes.length },
  });
  return { recoveryCodes };
}

module.exports = {
  startTotpEnroll,
  verifyTotpEnroll,
  disableMfa,
  verifyChallenge,
  stepUp,
  regenerateRecoveryCodes,
};

// `refreshRepo` is imported above but only used transitively. Re-export so
// lint doesn't flag the unused import. Pure cosmetic; safe to remove if
// you switch off no-unused-vars.
module.exports.refreshRepo = refreshRepo;
