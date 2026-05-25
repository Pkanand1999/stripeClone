'use strict';

// =============================================================================
// crypto.js  —  ALL cryptographic primitives used by the auth service.
// -----------------------------------------------------------------------------
// What lives here:
//   1) Password hashing (argon2id)               → for the user's password
//   2) SHA-256 helpers                           → for tokens, emails, fingerprints
//   3) Random generators                         → tokens, TOTP secrets, recovery codes
//   4) Constant-time string compare              → defeat timing attacks
//   5) Envelope encryption (AES-256-GCM + KMS)   → for TOTP secrets in the DB
//
// Why one file:
//   Centralizing all crypto means we audit one file. If someone wants to add
//   a new algorithm or rotate a parameter, they cannot accidentally bypass
//   our standard. Never do `require('crypto')` directly in service code.
//
// Golden rules followed here:
//   * NEVER DIY a crypto algorithm. Always use node:crypto or argon2.
//   * NEVER store a TOTP secret in plaintext. Always envelope-encrypt it.
//   * NEVER compare secret strings with `===`. Always use timingSafeEqual.
//   * NEVER use Math.random() for security. Always crypto.randomBytes().
// =============================================================================

const crypto = require('node:crypto');
const argon2 = require('argon2');
const config = require('../config/env');

// -----------------------------------------------------------------------------
// 1) PASSWORD HASHING
// -----------------------------------------------------------------------------
// We use argon2id (the modern OWASP-recommended algorithm). Why not bcrypt?
//   - bcrypt is fine but argon2id is GPU-resistant + memory-hard, which makes
//     offline brute-force attacks much more expensive.
//   - Argon2 won the 2015 Password Hashing Competition.
//
// "memoryCost" (in KiB) controls how much RAM each hash uses. Higher = slower
//   to crack on a GPU farm, but also slower for our server. 64 MiB (65536 KiB)
//   is a good fintech baseline. Bump it in prod once you measure the latency.
// "timeCost" = number of iterations (= number of passes over memory).
// "parallelism" = parallel lanes inside one hash. Usually 1-4.
//
// Output format: argon2 returns an "encoded" string that already contains the
//   algorithm, params, salt, and digest. We store this single string and
//   pass it back to verify(). Salt generation is handled by the library.
// -----------------------------------------------------------------------------

/**
 * Hash a plaintext password for storage.
 * Use only at registration and password-change time (NOT per request).
 * Returns a self-describing string like:
 *   $argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>
 */
async function hashPassword(plaintext) {
  return argon2.hash(plaintext, {
    type: argon2.argon2id,                  // argon2id = best general default
    memoryCost: config.argon2.memoryKib,    // RAM per hash (KiB)
    timeCost: config.argon2.iterations,     // passes over the memory
    parallelism: config.argon2.parallelism, // parallel lanes
  });
}

/**
 * Verify a plaintext password against a stored argon2 hash.
 * Returns true/false. Never throws on a wrong password — only logs internal
 * errors and returns false. This way the caller never has to try/catch.
 */
async function verifyPassword(hash, plaintext) {
  try {
    return await argon2.verify(hash, plaintext);
  } catch {
    // Could mean: malformed hash string, hash uses a newer argon2 version
    // we don't support, etc. Treat ALL of these as "wrong password" to
    // avoid leaking internal state to the attacker.
    return false;
  }
}

// -----------------------------------------------------------------------------
// 2) HASHING HELPERS (NOT for passwords — for tokens, emails, fingerprints)
// -----------------------------------------------------------------------------
// SHA-256 is great when we want a deterministic fingerprint of some value
// for lookup or storage. Examples:
//   - Refresh token stored as sha256(token) so a stolen DB row is useless.
//   - Email stored as sha256(emailLower) in login_attempts so plaintext
//     emails never leak through query logs.
//
// SHA-256 is NOT for passwords. Passwords MUST use argon2/bcrypt because
// SHA-256 is too fast for an attacker with stolen hashes.
// -----------------------------------------------------------------------------

function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

/** Email fingerprint: lowercase + trim, then SHA-256. Used in attempt logs. */
function normalizedEmailHash(email) {
  return sha256Hex(String(email).trim().toLowerCase());
}

/** Canonical email form for DB lookups (case- and whitespace-insensitive). */
function normalizeEmail(email) {
  return String(email).trim().toLowerCase();
}

// -----------------------------------------------------------------------------
// 3) RANDOM GENERATORS
// -----------------------------------------------------------------------------

/**
 * 256-bit cryptographically-random opaque token, URL-safe.
 * Use for: refresh tokens, trusted-device cookies.
 *
 * Why base64url (no padding, '-' and '_' instead of '+' and '/')?
 *   It is safe in cookies, headers, and URLs without escaping.
 */
function randomOpaqueToken() {
  return crypto.randomBytes(32).toString('base64url');
}

/**
 * Random base32 string per RFC 4648 (no padding, uppercase A-Z + 2-7).
 *
 * Why base32 specifically?
 *   The otpauth:// URI standard (which authenticator apps scan from QR codes)
 *   REQUIRES the secret to be base32. We cannot use hex or base64 here.
 *
 * 20 bytes = 160 bits = standard TOTP secret length per Google Authenticator.
 */
function randomBase32(byteLength = 20) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bytes = crypto.randomBytes(byteLength);
  // Standard base32 bit-stream encoding: read 5 bits at a time.
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

/**
 * Generate a human-friendly one-time recovery code: "XXXX-XXXX".
 * Alphabet excludes I, L, O, 0, 1 — characters users routinely misread.
 * Format with a dash for readability. We normalize on input so the user
 * can type with/without the dash, in any case.
 */
function randomRecoveryCode() {
  const alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  const pick = () => {
    let s = '';
    for (let i = 0; i < 4; i++) s += alphabet[crypto.randomInt(0, alphabet.length)];
    return s;
  };
  return `${pick()}-${pick()}`;
}

/** Normalize user-typed recovery code: strip dashes/spaces, uppercase. */
function normalizeRecoveryCode(code) {
  return String(code).replace(/[\s-]/g, '').toUpperCase();
}

/** UUID v4 — used for primary keys (sessions, factor ids, etc). */
function uuidv4() {
  return crypto.randomUUID();
}

// -----------------------------------------------------------------------------
// 4) CONSTANT-TIME COMPARE
// -----------------------------------------------------------------------------
// Why: if you compare two secret strings with `===`, the comparison short-
// circuits as soon as it finds a different byte. An attacker can measure
// how long the comparison took and infer character-by-character what the
// secret starts with (a "timing attack"). timingSafeEqual always takes the
// same time for equal-length inputs.
//
// Only use this on secrets you're matching (e.g., trust-token compares).
// For TOTP / argon2 the library already does this internally.
// -----------------------------------------------------------------------------
function constantTimeEqual(a, b) {
  const ab = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ab.length !== bb.length) return false;   // safe: length is not secret
  return crypto.timingSafeEqual(ab, bb);
}

// =============================================================================
// 5) ENVELOPE ENCRYPTION  —  the most important pattern in this file
// =============================================================================
// Problem: we must store TOTP secrets in the DB. If the DB is dumped, the
//   attacker would have permanent OTP generators for every user.
//
// Naive solution: encrypt every secret with one app-wide master key.
//   - Bad: rotating the master key means re-encrypting every row.
//   - Bad: one key is decrypting millions of secrets → high blast radius.
//
// Industry pattern: ENVELOPE ENCRYPTION.
//   Step 1: For each secret, generate a fresh random "Data Encryption Key"
//           (DEK = 32 random bytes).
//   Step 2: Encrypt the secret with the DEK (using AES-256-GCM).
//   Step 3: Encrypt the DEK with the Master Key (the "envelope").
//   Step 4: Store the encrypted secret AND the encrypted DEK in the DB.
//   Step 5: At decrypt time, decrypt the DEK with the master key, then
//           decrypt the secret with the DEK. DEK lives only in RAM, briefly.
//
// Why this is better:
//   * To rotate the master key, you only re-encrypt the small wrapped DEKs,
//     not the (potentially huge) ciphertexts. Cheap, fast operation.
//   * The master key never directly encrypts user secrets — limiting how
//     much data any one key processes (NIST recommends bounding this).
//   * In production, the master key lives in AWS KMS / HashiCorp Vault and
//     NEVER leaves their HSM. The "decrypt the DEK" step is an API call.
//     We only ever hold the unwrapped DEK in memory for a few microseconds.
//
// Why AES-256-GCM specifically (not AES-CBC)?
//   * GCM is "authenticated encryption": the ciphertext carries an "auth tag"
//     that proves nobody tampered with it. CBC has no built-in authenticity.
//   * GCM is the modern default chosen by TLS 1.3, AWS KMS, etc.
//
// Why AAD (Additional Authenticated Data)?
//   * We bind the encryption to a CONTEXT (e.g., { userId, type: 'TOTP' }).
//   * If an attacker swaps row A's ciphertext onto user B's row, decryption
//     FAILS because the AAD won't match. Prevents "row swap" attacks.
//
// Local-dev simulation:
//   * In dev we use a master key from env (32 bytes base64). NOT for prod.
//   * In prod, replace `seal()` / `open()` to call KMS.GenerateDataKey() and
//     KMS.Decrypt() — the call shape stays the same so service code is unchanged.
// =============================================================================

// Master key for the wrapping step. Loaded once at startup. 32 bytes = 256 bits.
const MASTER_KEY = Buffer.from(config.encryption.masterKeyBase64, 'base64');

// Identifies WHICH master key was used to wrap a given DEK. When we eventually
// rotate the master key, this lets us distinguish old vs new and re-wrap them.
// Real KMS calls return an ARN; we use a fake id for local dev.
const LOCAL_KMS_KEY_ID = 'local-dev/v1';

function _aadBuf(aad) {
  // GCM accepts AAD as raw bytes. We serialize the context object to JSON
  // so we get a deterministic byte sequence from a structured input.
  return Buffer.from(JSON.stringify(aad || {}));
}

/**
 * Encrypt `plaintext` under a fresh DEK and return all the bits needed for
 * later decryption.
 *
 * @param {string|Buffer} plaintext  Secret to protect (e.g. TOTP secret).
 * @param {object} aad               Context bound into the auth tag. MUST be
 *                                   passed identically to open(). Example:
 *                                   { userId: '...', type: 'TOTP' }
 * @returns {{ciphertext, iv, authTag, wrappedDek, keyId}} all base64 strings.
 */
function seal(plaintext, aad) {
  const data = Buffer.isBuffer(plaintext)
    ? plaintext
    : Buffer.from(String(plaintext), 'utf8');

  // Step 1: generate a fresh DEK for THIS secret only.
  // Each row gets its own DEK; never reuse.
  const dek = crypto.randomBytes(32);

  // Step 2: wrap (encrypt) the DEK with the master key.
  // We use AES-256-GCM here too, with the SAME AAD so even the wrapped DEK is
  // bound to the context. Random 12-byte IV per encryption (GCM requirement).
  const wrapIv = crypto.randomBytes(12);
  const wrapCipher = crypto.createCipheriv('aes-256-gcm', MASTER_KEY, wrapIv);
  wrapCipher.setAAD(_aadBuf(aad));
  const wrapEnc = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
  const wrapTag = wrapCipher.getAuthTag();
  // Pack [iv | tag | ciphertext] together so we only need to store ONE string.
  const wrappedDek = Buffer.concat([wrapIv, wrapTag, wrapEnc]).toString('base64');

  // Step 3: encrypt the actual plaintext with the DEK. Fresh IV.
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(_aadBuf(aad));
  const enc = Buffer.concat([cipher.update(data), cipher.final()]);
  const authTag = cipher.getAuthTag();

  // Step 4: wipe the DEK from memory ASAP. (Best-effort in JS — GC may have
  // already copied the buffer, but doing this minimizes our exposure window.)
  dek.fill(0);

  // Step 5: return all the pieces. The caller stores these in the DB.
  return {
    ciphertext: enc.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    wrappedDek,
    keyId: LOCAL_KMS_KEY_ID,
  };
}

/**
 * Reverse of seal(). Returns the original plaintext as a Buffer.
 * MUST be called with the SAME `aad` that was passed to seal() — otherwise
 * the GCM auth tag check fails and decipher.final() throws.
 */
function open(sealed, aad) {
  // Key-id check: if we ever rotate, we'll have multiple key ids in DB. For
  // now this catches stale data + protects against future bugs.
  if (sealed.keyId !== LOCAL_KMS_KEY_ID) {
    throw new Error(
      `Cannot unwrap key with id "${sealed.keyId}"; current keyId is "${LOCAL_KMS_KEY_ID}".`,
    );
  }

  // Step 1: unwrap the DEK using the master key.
  const wrappedBuf = Buffer.from(sealed.wrappedDek, 'base64');
  const wrapIv = wrappedBuf.subarray(0, 12);   // first 12 bytes  = IV
  const wrapTag = wrappedBuf.subarray(12, 28); // next 16 bytes  = auth tag
  const wrapEnc = wrappedBuf.subarray(28);     // remainder       = ciphertext
  const wrapDecipher = crypto.createDecipheriv('aes-256-gcm', MASTER_KEY, wrapIv);
  wrapDecipher.setAuthTag(wrapTag);
  wrapDecipher.setAAD(_aadBuf(aad));
  // If AAD doesn't match what was used in seal(), THIS line throws.
  const dek = Buffer.concat([wrapDecipher.update(wrapEnc), wrapDecipher.final()]);

  try {
    // Step 2: decrypt the actual ciphertext with the unwrapped DEK.
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      dek,
      Buffer.from(sealed.iv, 'base64'),
    );
    decipher.setAuthTag(Buffer.from(sealed.authTag, 'base64'));
    decipher.setAAD(_aadBuf(aad));
    return Buffer.concat([
      decipher.update(Buffer.from(sealed.ciphertext, 'base64')),
      decipher.final(),
    ]);
  } finally {
    // Always wipe the DEK, even if decryption threw.
    dek.fill(0);
  }
}

/** Convenience: open() but return a UTF-8 string (used for TOTP secrets). */
function openAsString(sealed, aad) {
  const buf = open(sealed, aad);
  try {
    return buf.toString('utf8');
  } finally {
    buf.fill(0);
  }
}

module.exports = {
  // password hashing
  hashPassword,
  verifyPassword,
  // hashing helpers
  sha256Hex,
  normalizedEmailHash,
  normalizeEmail,
  // random generation
  randomOpaqueToken,
  randomBase32,
  randomRecoveryCode,
  normalizeRecoveryCode,
  uuidv4,
  // safe compare
  constantTimeEqual,
  // envelope encryption
  seal,
  open,
  openAsString,
};
