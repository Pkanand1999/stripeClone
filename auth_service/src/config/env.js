'use strict';

// =============================================================================
// env.js  —  Loads + validates every environment variable, exposes a frozen
//            `config` object the rest of the code reads from.
// -----------------------------------------------------------------------------
// Why centralize this?
//   * One file to grep when you wonder "where does this value come from?".
//   * Validation runs at startup → bad config crashes the process before
//     it can serve traffic. (Failing fast > silently misbehaving.)
//   * `Object.freeze` prevents code accidentally mutating config at runtime.
//   * Type coercion happens HERE; everything downstream gets real types.
//
// Why not `process.env.X` everywhere?
//   * Each callsite duplicates parsing logic (Number(...) || default).
//   * Typos in variable names silently become `undefined`.
//   * No single place to harden in prod.
// =============================================================================

require('dotenv').config();

// -----------------------------------------------------------------------------
// Tiny readers — keep validation simple. Throw early with a clear message.
// -----------------------------------------------------------------------------

/** Throws if `name` is missing/empty. Use for values with no safe default. */
function required(name) {
  const v = process.env[name];
  if (v === undefined || v === '') {
    throw new Error(`Missing required env: ${name}`);
  }
  return v;
}

/** Reads an int env with a default. Validates it's actually an integer. */
function intEnv(name, def) {
  const v = process.env[name];
  if (v === undefined || v === '') return def;
  const n = Number(v);
  if (!Number.isInteger(n)) throw new Error(`Env ${name} must be integer, got "${v}"`);
  return n;
}

/** Reads a string env with a default. */
function strEnv(name, def) {
  const v = process.env[name];
  return v === undefined || v === '' ? def : v;
}

// -----------------------------------------------------------------------------
// `config` is FROZEN (top-level + nested). The double Object.freeze ensures
// you can't do `config.db.host = 'evil.com'` from anywhere in the code.
// -----------------------------------------------------------------------------
const config = Object.freeze({
  nodeEnv:  strEnv('NODE_ENV', 'development'),
  port:     intEnv('PORT', 3001),
  logLevel: strEnv('LOG_LEVEL', 'info'),

  // MySQL — used by the connection pool in src/db/pool.js
  db: Object.freeze({
    host:            required('DB_HOST'),
    port:            intEnv('DB_PORT', 3306),
    user:            required('DB_USER'),
    password:        strEnv('DB_PASSWORD', ''),
    database:        required('DB_NAME'),
    connectionLimit: intEnv('DB_CONNECTION_LIMIT', 20),
  }),

  // Redis — used for rate limit, challenge state, replay prevention
  redis: Object.freeze({
    host:     strEnv('REDIS_HOST', 'localhost'),
    port:     intEnv('REDIS_PORT', 6379),
    // Empty string from env → no password (different from "the string ''").
    password: strEnv('REDIS_PASSWORD', '') || undefined,
    db:       intEnv('REDIS_DB', 0),
  }),

  // JWT signing. HS256 today; switch to RS256 with key paths when we go
  // multi-service. The `issuer`/`audience` are baked into every signed token
  // so downstream services can verify them.
  jwt: Object.freeze({
    secret:               required('JWT_SECRET'),
    issuer:               strEnv('JWT_ISSUER', 'stripeclone-auth'),
    audience:             strEnv('JWT_AUDIENCE', 'stripeclone-api'),
    accessTtlSeconds:     intEnv('JWT_ACCESS_TTL_SECONDS', 600),       // 10 min
    challengeTtlSeconds:  intEnv('JWT_CHALLENGE_TTL_SECONDS', 180),    // 3 min
    stepUpTtlSeconds:     intEnv('JWT_STEPUP_TTL_SECONDS', 300),       // 5 min
  }),

  // Refresh tokens are opaque (not JWT). TTL governs how long a session can
  // survive without the user re-entering credentials. 14 days = standard.
  refresh: Object.freeze({
    ttlSeconds: intEnv('REFRESH_TTL_SECONDS', 1_209_600),
  }),

  // Local-dev master key for envelope encryption. Validated for length below.
  encryption: Object.freeze({
    masterKeyBase64: required('LOCAL_ENCRYPTION_MASTER_KEY'),
  }),

  // argon2id parameters. Higher = slower for attackers (and us). Measure
  // before tuning in prod; ~100ms per hash is a typical sweet spot.
  argon2: Object.freeze({
    memoryKib:   intEnv('ARGON2_MEMORY_KIB', 65_536), // 64 MiB
    iterations:  intEnv('ARGON2_ITERATIONS', 3),
    parallelism: intEnv('ARGON2_PARALLELISM', 4),
  }),

  // Lockout thresholds. After N failed attempts the account is temporarily
  // locked. Tune `lockDurationSeconds` against support load — too aggressive
  // and you'll flood the helpdesk; too lax and brute force succeeds.
  lockout: Object.freeze({
    failsBeforeLock:    intEnv('ACCOUNT_LOCK_AFTER_FAILS', 10),
    lockDurationSeconds: intEnv('ACCOUNT_LOCK_DURATION_SECONDS', 900),
  }),

  // TOTP / recovery codes.
  totp: Object.freeze({
    issuer:             strEnv('TOTP_ISSUER', 'StripeClone'),
    // window:1 = accept ±30s drift. Don't raise this — every window doubles
    // the attacker's brute-force surface.
    window:             intEnv('TOTP_WINDOW', 1),
    recoveryCodesCount: intEnv('RECOVERY_CODES_COUNT', 10),
  }),

  // Trusted device cookie TTL — how long "remember this device" lasts.
  trustedDevice: Object.freeze({
    ttlSeconds: intEnv('TRUSTED_DEVICE_TTL_SECONDS', 2_592_000), // 30 days
  }),

  // Rate limit windows. Each is a tuple (max, windowSeconds). See routes/
  // for which endpoint uses which bucket.
  ratelimit: Object.freeze({
    loginMax:           intEnv('RATELIMIT_LOGIN_MAX', 5),
    loginWindowSeconds: intEnv('RATELIMIT_LOGIN_WINDOW_SECONDS', 900),
    mfaMax:             intEnv('RATELIMIT_MFA_MAX', 5),
    mfaWindowSeconds:   intEnv('RATELIMIT_MFA_WINDOW_SECONDS', 600),
  }),
});

// -----------------------------------------------------------------------------
// Post-load validation. These checks would be hard to express with simple
// types — we run them explicitly here so a bad value crashes startup.
// -----------------------------------------------------------------------------

// AES-256-GCM needs a 32-byte (256-bit) master key. Anything else = invalid.
const masterKey = Buffer.from(config.encryption.masterKeyBase64, 'base64');
if (masterKey.length !== 32) {
  throw new Error(
    `LOCAL_ENCRYPTION_MASTER_KEY must decode to 32 bytes (got ${masterKey.length}). ` +
      `Generate: node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"`,
  );
}

// Production guard: enforce a strong JWT secret. Anyone running NODE_ENV=production
// with a 12-char placeholder secret will be stopped cold. In real prod we'd
// also force RS256 + KMS-backed keys.
if (config.nodeEnv === 'production' && config.jwt.secret.length < 64) {
  throw new Error('JWT_SECRET must be >= 64 chars in production. Use RS256 keys ideally.');
}

module.exports = config;
