'use strict';

// =============================================================================
// device.service.js  —  Trusted device ("don't ask MFA for 30 days").
// -----------------------------------------------------------------------------
// UX problem: typing a TOTP every single login is painful for trusted
// personal devices (your own laptop, your own phone). Banks/fintechs solve
// this with "remember this device" — a long-lived cookie that lets the
// server skip MFA when the same device shows up again.
//
// Security model:
//
//   1) The server mints a 256-bit random "trust token" at MFA-verify time
//      when the user opts in.
//   2) The server stores ONLY sha256(trust_token) in the DB. The cookie
//      value is unrecoverable from a DB dump.
//   3) The server also stores sha256(deviceFingerprint) — a hash of a
//      client-generated FingerprintJS-style ID. The cookie alone is not
//      enough; the device must also "look like" the device that opted in.
//   4) Match requires ALL THREE to line up:
//        userId  +  sha256(cookie value)  +  sha256(device fingerprint)
//      So a stolen cookie used on a different device fails the FP check.
//   5) Cookie attributes are strict:
//        HttpOnly      → JS can't read the cookie (XSS-resistant)
//        Secure        → HTTPS only (prod)
//        SameSite=Strict → not sent on cross-site requests (CSRF-resistant)
//        Path=/         → scoped to this app
//        Max-Age=30d    → forced expiry
//   6) Users can list and revoke devices any time via /account/devices.
//      A revoked device cannot be used to skip MFA; it must re-opt-in.
//
// Bypassed when?
//   * Geo / IP anomaly checks (future) can force MFA even on a trusted device.
//   * Step-up auth ALWAYS requires fresh MFA — trusted device cannot
//     short-circuit step-up.
// =============================================================================

const config = require('../config/env');
const { sha256Hex, randomOpaqueToken, uuidv4 } = require('../utils/crypto');
const trustedDevicesRepo = require('../repositories/trusted-devices.repo');
const audit = require('../utils/audit');

// Name used for the cookie itself + recognized by the controller layer.
// `td` = "trusted device". Keep short — cookies count against header size.
const COOKIE_NAME = 'td';

// We hash the fingerprint with a fixed prefix instead of using raw SHA-256.
// The prefix is a domain-separation trick: even if two systems both hash
// raw fingerprints, our prefixed hash space doesn't collide with theirs.
// Cheap, safe, no-downside.
function _fpHash(deviceFingerprint) {
  return sha256Hex(`fp:${deviceFingerprint || ''}`);
}

/**
 * Mint a trust token and persist its hash. Returns the cookie value the
 * controller should set on the response.
 *
 * Called only:
 *   - After a successful MFA verification (mfa.service.verifyChallenge)
 *     when the client requested trustDevice=true.
 */
async function trustDevice({ userId, deviceFingerprint, label, ip, ua }) {
  // Without a fingerprint, the cookie alone would be the only secret.
  // We refuse to issue a trust record in that case — fail closed.
  if (!deviceFingerprint) return null;

  // 32 random bytes → base64url. This is the only value the client sees.
  const trustToken = randomOpaqueToken();
  const id = uuidv4();

  await trustedDevicesRepo.insert({
    id,
    userId,
    fingerprintHash: _fpHash(deviceFingerprint),
    // DB gets only the HASH. The plaintext token lives only in the cookie.
    trustTokenHash: sha256Hex(trustToken),
    label: label || null,
    ipCreated: ip || '',
    ttlSeconds: config.trustedDevice.ttlSeconds,
  });

  await audit.publish({
    type: audit.EVENT.DEVICE_TRUSTED,
    userId,
    ip,
    ua,
    context: { deviceId: id, label: label || null },
  });

  // Controller will pass these to res.cookie(...).
  return { id, cookieName: COOKIE_NAME, cookieValue: trustToken };
}

/**
 * Lookup a (userId + fingerprint + cookie) tuple. Returns the row if it
 * exists, is not revoked, and has not expired. Returns null otherwise.
 *
 * The matching is exact on all three values — no partial matches.
 */
async function matchTrustCookie({ userId, deviceFingerprint, trustCookie }) {
  if (!userId || !deviceFingerprint || !trustCookie) return null;
  return trustedDevicesRepo.findMatching({
    userId,
    fingerprintHash: _fpHash(deviceFingerprint),
    trustTokenHash: sha256Hex(trustCookie),
  });
}

/** List devices for the user's self-service "active devices" UI. */
async function listForUser(userId) {
  return trustedDevicesRepo.listForUser(userId);
}

/**
 * Revoke a single device. Returns true if the row was updated, false if it
 * didn't exist (already revoked or wrong userId).
 *
 * The userId is part of the WHERE clause — without it, user A could revoke
 * user B's device by guessing the id.
 */
async function revoke({ userId, deviceId, ip, ua }) {
  const ok = await trustedDevicesRepo.revoke({ id: deviceId, userId });
  if (ok) {
    await audit.publish({
      type: audit.EVENT.DEVICE_REVOKED,
      userId,
      ip,
      ua,
      context: { deviceId },
    });
  }
  return ok;
}

/**
 * Nuke all devices for the user. Useful from "I lost my laptop" flows.
 */
async function revokeAll({ userId, ip, ua }) {
  await trustedDevicesRepo.revokeAllForUser(userId);
  await audit.publish({
    type: audit.EVENT.DEVICE_REVOKED,
    severity: audit.SEVERITY.WARN,
    userId,
    ip,
    ua,
    context: { scope: 'ALL' },
  });
}

module.exports = {
  COOKIE_NAME,
  trustDevice,
  matchTrustCookie,
  listForUser,
  revoke,
  revokeAll,
};
