'use strict';

// =============================================================================
// errors.js  —  Domain error taxonomy.
// -----------------------------------------------------------------------------
// Two patterns in here:
//
// 1) ERROR CODES (constants)
//    Stable, machine-readable strings the client switches on. Example:
//      if (resp.error.code === 'MFA_REQUIRED') showOtpScreen();
//    Clients should NEVER parse human messages — those are for humans/logs
//    and may change (i18n, copy edits). Codes are the contract.
//
// 2) AppError class + `E.*` factory helpers
//    A single error class with a `code`, `httpStatus`, and a `context` bag.
//    Why one class instead of dozens?
//      * Less code, less ceremony.
//      * The global error middleware can handle ALL of them with one
//        `instanceof AppError` branch.
//    The `E.*` helpers make call sites short and consistent:
//      throw E.unauthorized(CODES.INVALID_CREDENTIALS, 'Invalid email or password');
//
// Rule:
//   - Throw AppError for EXPECTED business errors (wrong password, expired
//     token, etc). The middleware will map them to the right HTTP status.
//   - Let unexpected errors propagate naturally (DB connection lost,
//     programming bugs). The middleware returns 500 + logs the stack.
// =============================================================================

// -----------------------------------------------------------------------------
// CODES — flat catalog. Group by area to keep this readable as it grows.
// -----------------------------------------------------------------------------
const CODES = Object.freeze({
  // ---- generic ----
  INTERNAL:                'INTERNAL_ERROR',
  VALIDATION:              'VALIDATION_FAILED',
  NOT_FOUND:               'NOT_FOUND',
  RATE_LIMITED:            'RATE_LIMITED',

  // ---- credentials / account state ----
  INVALID_CREDENTIALS:     'AUTH_INVALID_CREDENTIALS',  // wrong email/password
  ACCOUNT_LOCKED:          'AUTH_ACCOUNT_LOCKED',       // too many failed attempts
  ACCOUNT_SUSPENDED:       'AUTH_ACCOUNT_SUSPENDED',    // ops manually disabled the account
  EMAIL_TAKEN:             'AUTH_EMAIL_TAKEN',          // register collision
  PASSWORD_REUSED:         'AUTH_PASSWORD_REUSED',      // new password matches recent history
  PASSWORD_TOO_WEAK:       'AUTH_PASSWORD_TOO_WEAK',    // fails strength policy

  // ---- tokens ----
  TOKEN_INVALID:           'AUTH_TOKEN_INVALID',        // bad signature / malformed / wrong purpose
  TOKEN_EXPIRED:           'AUTH_TOKEN_EXPIRED',        // jwt exp passed
  TOKEN_REVOKED:           'AUTH_TOKEN_REVOKED',        // session.revoked_at is set
  SESSION_COMPROMISED:     'AUTH_SESSION_COMPROMISED',  // refresh token reuse detected

  // ---- MFA ----
  MFA_REQUIRED:            'MFA_REQUIRED',              // user must complete MFA first
  MFA_INVALID_CODE:        'MFA_INVALID_CODE',          // wrong TOTP / wrong step-up code
  MFA_CHALLENGE_EXPIRED:   'MFA_CHALLENGE_EXPIRED',     // challenge token used or expired
  MFA_TOO_MANY_ATTEMPTS:   'MFA_TOO_MANY_ATTEMPTS',     // 5 wrong codes for one challenge
  MFA_ALREADY_ENABLED:     'MFA_ALREADY_ENABLED',       // can't enroll twice
  MFA_NOT_ENABLED:         'MFA_NOT_ENABLED',           // can't disable / step-up without MFA
  RECOVERY_CODE_INVALID:   'MFA_RECOVERY_CODE_INVALID', // unknown or already-consumed code

  // ---- step-up ----
  STEP_UP_REQUIRED:        'STEP_UP_REQUIRED',          // op needs HIGH auth level
  STEP_UP_EXPIRED:         'STEP_UP_EXPIRED',           // HIGH window passed
});

// -----------------------------------------------------------------------------
// AppError — the only error type service code should throw.
// -----------------------------------------------------------------------------
class AppError extends Error {
  constructor(code, message, httpStatus, context = {}) {
    super(message);
    this.name = 'AppError';
    this.code = code;             // stable machine code from CODES
    this.httpStatus = httpStatus; // mapped to HTTP response status
    this.context = context;       // extra info shown in response body + logs
    // `isOperational` is a Node.js convention: true means "expected, handled",
    // false means "programmer bug, may not be safe to continue". We always set
    // true here because AppError is for expected business errors.
    this.isOperational = true;
  }

  // Lets `JSON.stringify(err)` produce a useful payload (handy for logs).
  toJSON() {
    return { code: this.code, message: this.message, context: this.context };
  }
}

// -----------------------------------------------------------------------------
// `E` — factory helpers. Pre-baked HTTP statuses so callers don't pick them.
//
// Usage examples:
//   throw E.unauthorized(CODES.INVALID_CREDENTIALS, 'Invalid email or password');
//   throw E.locked('Account temporarily locked', { lockedUntil });
//   throw E.rateLimited(retryAfter, { bucket });
// -----------------------------------------------------------------------------
const E = Object.freeze({
  validation:   (msg, ctx) => new AppError(CODES.VALIDATION, msg, 400, ctx),
  unauthorized: (code, msg, ctx) => new AppError(code, msg, 401, ctx),
  forbidden:    (code, msg, ctx) => new AppError(code, msg, 403, ctx),
  notFound:     (msg = 'Not found', ctx) => new AppError(CODES.NOT_FOUND, msg, 404, ctx),
  conflict:     (code, msg, ctx) => new AppError(code, msg, 409, ctx),
  // 423 Locked is the precise status for "account locked due to failed attempts"
  locked:       (msg, ctx) => new AppError(CODES.ACCOUNT_LOCKED, msg, 423, ctx),
  // 429 ALWAYS comes with a retryAfterSeconds so the error middleware can
  // set the standard Retry-After response header.
  rateLimited:  (retryAfterSeconds, ctx = {}) =>
    new AppError(CODES.RATE_LIMITED, 'Too many requests', 429, { ...ctx, retryAfterSeconds }),
  internal:     (msg = 'Internal error', ctx) => new AppError(CODES.INTERNAL, msg, 500, ctx),
});

module.exports = { AppError, CODES, E };
