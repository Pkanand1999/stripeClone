'use strict';

// =============================================================================
// gen-secrets.js  —  Generate strong random secrets for first-time setup.
// -----------------------------------------------------------------------------
// Run with:    npm run secrets:gen
// Then PASTE the two lines into auth_service/.env, replacing the REPLACE_*
// placeholders.
//
// Two values we need:
//
//   JWT_SECRET                  64 random bytes → 128 hex chars.
//                               Long enough that brute-forcing the HMAC key
//                               is infeasible. (HS256 needs ≥ 256 bits; we
//                               give 512 for headroom.)
//
//   LOCAL_ENCRYPTION_MASTER_KEY 32 random bytes → ~44 base64 chars.
//                               AES-256-GCM requires exactly 32 bytes.
//                               In production this is replaced by a KMS-
//                               managed master key — this local value is
//                            dev-only and refused when NODE_ENV=production.
//
// Why crypto.randomBytes (not Math.random)?
//   Math.random is NOT cryptographically secure. It's predictable enough
//   that an attacker who sees a few outputs can recover the internal state.
//   For anything involving keys/tokens, ALWAYS use the OS RNG via crypto.
// =============================================================================

const crypto = require('node:crypto');

// HS256 signing key
const jwt = crypto.randomBytes(64).toString('hex');

// Envelope-encryption master key (for src/utils/crypto.seal / open)
const mk = crypto.randomBytes(32).toString('base64');

// Plain writes so the output can be piped into a file:
//     node scripts/gen-secrets.js >> .env.tmp
process.stdout.write(`JWT_SECRET=${jwt}\n`);
process.stdout.write(`LOCAL_ENCRYPTION_MASTER_KEY=${mk}\n`);
