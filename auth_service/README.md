# auth_service

Plain Node.js + Express + raw MySQL authentication service for **stripeClone**.
Implements password auth, TOTP MFA, refresh-token rotation with reuse detection,
trusted devices, step-up auth, and audit logging.

## Stack

- Node.js 20+
- Express 4
- MySQL 8 (raw SQL via `mysql2/promise`)
- Redis 7 (challenge state, rate limit, replay prevention)
- argon2id (passwords), otplib (TOTP), qrcode, jsonwebtoken (HS256)

> **Note on JWT signing**: HS256 with a shared secret is used here for simplicity.
> When `user_service` (and other internal services) come online, switch to
> RS256 / EdDSA with a JWKS endpoint so other services can verify tokens
> without sharing the auth secret.

## First-time setup

```bash
cd auth_service
npm install

# Generate strong secrets, paste into .env (replacing the REPLACE_* placeholders)
npm run secrets:gen

# Make sure MySQL and Redis are running, then apply schema:
npm run db:migrate

# Run
npm run dev
```

The service listens on `:3001` by default. Health: `GET /health/live`, `GET /health/ready`.

## Database design (MySQL 8)

All DDL lives in [`sql/001_init.sql`](sql/001_init.sql). Tables:

| Table | Owns |
| --- | --- |
| `auth_credentials` | argon2 password hash, lockout state, password history |
| `sessions` | active sessions, `auth_level` (LOW/HIGH), device link |
| `refresh_tokens` | opaque rotating refresh tokens (only SHA-256 stored), family tracking |
| `mfa_factors` | TOTP / SMS / Email / WebAuthn factors (envelope-encrypted secrets) |
| `mfa_recovery_codes` | one-time hashed recovery codes |
| `trusted_devices` | "remember this device" 30-day skip-MFA tokens |
| `login_attempts` | append-only attempt log (rate limit + anomaly source) |
| `audit_events` | append-only security audit trail |
| `dev_users_stub` | **temporary** — replace with `user_service` gRPC when ready |

## Folder layout

```
auth_service/
├── sql/                          # DDL migrations
├── scripts/                      # CLI helpers (db:migrate, secrets:gen)
└── src/
    ├── config/env.js             # env loader + validation
    ├── db/pool.js, redis.js      # mysql2 pool + ioredis singleton
    ├── utils/                    # crypto, jwt, errors, audit, ratelimit, logger
    ├── middleware/               # request-id, auth, ratelimit, error-handler
    ├── repositories/             # one file per table; raw SQL only
    ├── services/                 # auth, mfa, device, step-up business logic
    ├── controllers/              # request shaping + validation
    ├── routes/index.js           # all routes wired here
    └── index.js                  # bootstrap
```

## HTTP API

### Public
| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/auth/register` | Create account (dev stub) |
| POST | `/auth/login` | Password login → tokens **or** MFA challenge |
| POST | `/auth/mfa/verify` | Complete MFA challenge → tokens |
| POST | `/auth/refresh` | Rotate refresh token (reuse-detected) |

### Authenticated (Bearer access token)
| Method | Path | Extra requirement |
| --- | --- | --- |
| POST | `/auth/logout` | — |
| POST | `/auth/logout-all` | MFA-verified |
| POST | `/auth/password` | MFA-verified + step-up (`PASSWORD_CHANGE`) |
| POST | `/mfa/totp/enroll` | — |
| POST | `/mfa/totp/enroll/verify` | — |
| DELETE | `/mfa` | MFA-verified + step-up (`MFA_DISABLE`) |
| POST | `/mfa/recovery-codes/regenerate` | MFA-verified + step-up (`RECOVERY_REGEN`) |
| POST | `/auth/step-up` | MFA-verified |
| GET | `/account/sessions` | — |
| GET | `/account/mfa` | — |
| GET | `/account/devices` | — |
| DELETE | `/account/devices/:id` | MFA-verified |
| GET | `/account/audit` | — |

### Headers the client should send
- `Authorization: Bearer <accessToken>` on authenticated routes
- `X-Device-Fingerprint: <client-generated FP>` on login + MFA verify
- `X-Request-Id: <uuid>` (optional; echoed in response)

### Cookies
- `td=<opaque>` — trusted device cookie (HttpOnly, Secure, SameSite=Strict, 30d)

## Token taxonomy

| Token | Lifetime | Purpose |
| --- | --- | --- |
| Access JWT | 10 min | Full API access; carries `mfa_verified` + `auth_level` |
| Challenge JWT | 3 min | Issued after password OK, before MFA verify |
| Step-up JWT | 5 min | After re-verifying MFA on an active session |
| Refresh token | 14 days | Opaque random 256-bit; rotating; reuse → revoke family |

## Security properties implemented

- argon2id password hashing with configurable params
- Per-account lockout after N failed attempts (configurable)
- Refresh token rotation with **family-level reuse detection**
- Challenge token gate between password and MFA verify
- AES-256-GCM envelope encryption for TOTP secrets (AAD-bound to `userId`)
- TOTP code replay prevention via per-factor Redis short-TTL set
- One-time recovery codes (hashed; consumed on use)
- Trusted-device cookies (cookie value never persisted; only its hash)
- Step-up auth required for sensitive ops (password change, MFA disable)
- Sliding-window rate limit via Redis Lua script
- Constant-time email lookup (timing-safe even on miss)
- Append-only audit events, secrets redacted from logs

## Migration path (planned)

1. `user_service` (own DB) — owns identity, email, KYC. Replace `dev_users_stub`.
2. Switch JWT to RS256 + JWKS endpoint.
3. KMS / Vault for envelope encryption (replace `LocalDevKms`).
4. Move audit publishing from local DB to Kafka → `audit_service`.
5. WebAuthn / Passkeys factor.
