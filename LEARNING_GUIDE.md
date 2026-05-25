# StripeClone — The Complete Learning Guide

> A single document that explains **what we built**, **why we built it this way**, and **how every piece works** — starting from analogies anyone can follow and ending with line-level walkthroughs of the real code.

---

## Table of contents

0. [How to read this guide](#0-how-to-read-this-guide)
1. [What this project is](#1-what-this-project-is)
2. [The big picture (one diagram)](#2-the-big-picture-one-diagram)
3. [Concepts you need first — plain English primer](#3-concepts-you-need-first--plain-english-primer)
4. [Backend tour — `auth_service`](#4-backend-tour--auth_service)
   - 4.1 [Folder layout](#41-folder-layout)
   - 4.2 [Boot sequence (`src/index.js`)](#42-boot-sequence-srcindexjs)
   - 4.3 [The middleware chain](#43-the-middleware-chain)
   - 4.4 [Routes table](#44-routes-table)
   - 4.5 [Endpoint walkthroughs (request → controller → service → DB → response)](#45-endpoint-walkthroughs)
5. [Security features explained](#5-security-features-explained)
6. [Frontend tour — `auth_web`](#6-frontend-tour--auth_web)
   - 6.1 [Folder layout](#61-folder-layout)
   - 6.2 [The API client `apiFetch` (line by line)](#62-the-api-client-apifetch-line-by-line)
   - 6.3 [The auth store (Zustand)](#63-the-auth-store-zustand)
   - 6.4 [Single-flight refresh — what & why](#64-single-flight-refresh--what--why)
   - 6.5 [The step-up gate pattern](#65-the-step-up-gate-pattern)
   - 6.6 [Background token refresh](#66-background-token-refresh)
   - 6.7 [Form validation pattern](#67-form-validation-pattern)
   - 6.8 [Routing & guards](#68-routing--guards)
7. [End-to-end flows (what really happens when…)](#7-end-to-end-flows)
8. [Why these choices? — design rationale](#8-why-these-choices--design-rationale)
9. [Glossary](#9-glossary)
10. [Where to go next](#10-where-to-go-next)

---

## 0. How to read this guide

This document is written for two audiences in the same lines:

- **If you're non-technical:** read the **plain-English** paragraphs at the start of each section and skip the code blocks. The analogies (✨) are there to give you a mental model. By the end of Section 3 you should understand *what* the system does without ever looking at a single line of code.
- **If you're an engineer:** the code excerpts and *Why this way?* boxes are for you. Every claim is anchored to a file/line so you can verify it.

Each major component is explained in this order:
1. **What it is** (one sentence)
2. **Real-world analogy** (✨)
3. **Why it exists** (the problem it solves)
4. **How it works** (the mechanism)
5. **The code** (excerpt + file pointer)
6. **Why this design over alternatives**

---

## 1. What this project is

We built a **clone of Stripe's authentication system**. Two pieces:

| Piece          | What it is                                  | Tech                                         |
| -------------- | ------------------------------------------- | -------------------------------------------- |
| `auth_service` | The **backend** — a web server that holds the database and decides who's allowed in. | Node.js, Express, MySQL, Redis, argon2id, JWT |
| `auth_web`     | The **frontend** — the website users see and click. | React, Vite, TypeScript, Tailwind            |

What an auth system *does* in plain English: **it answers two questions over and over.**

1. *"Who are you?"* → **authentication** (we check your password and possibly a code from your phone).
2. *"Are you allowed to do this?"* → **authorization** (we look at your wristband and decide).

That's it. Everything else in this codebase — refresh tokens, MFA, rate limits, trusted devices — exists to make those two answers **safe**, **fast**, and **good UX**.

---

## 2. The big picture (one diagram)

```
            ┌──────────────────────────────────────────┐
            │                Your browser              │
            │           (auth_web — React app)         │
            │   stores: accessToken, refreshToken      │
            └───────────────┬──────────────────────────┘
                            │ HTTPS / JSON
                            │ Bearer <accessToken>
                            ▼
            ┌──────────────────────────────────────────┐
            │            auth_service (Node)           │
            │  ┌──────────────────────────────────┐    │
            │  │  Middleware chain (see §4.3)     │    │
            │  └──────────────┬───────────────────┘    │
            │                 ▼                        │
            │  ┌──────────────────────────────────┐    │
            │  │  Routes → Controllers            │    │
            │  └──────────────┬───────────────────┘    │
            │                 ▼                        │
            │  ┌──────────────────────────────────┐    │
            │  │  Services  (business rules)      │    │
            │  └──────────────┬───────────────────┘    │
            │                 ▼                        │
            │  ┌──────────────────────────────────┐    │
            │  │  Repositories (raw SQL)          │    │
            │  └──────┬───────────────────┬───────┘    │
            └─────────┼───────────────────┼────────────┘
                      ▼                   ▼
              ┌───────────────┐   ┌───────────────┐
              │   MySQL 8     │   │   Redis 7     │
              │ users,        │   │ rate-limit,   │
              │ sessions,     │   │ mfa-challenge,│
              │ refresh,      │   │ totp-replay,  │
              │ mfa, audit…   │   │ trust-cookies │
              └───────────────┘   └───────────────┘
```

**The journey of a single click** (e.g. "Sign in"):

```
1. User types email + password, hits "Sign in"
2. Frontend POST /auth/login          ──┐
3. Vite dev proxy strips /api          ─┤   (dev only)
4. Backend rate-limit middleware       ─┤   "have they tried 20× in 15min?"
5. Backend input-validation middleware ─┤   "is the email well-formed?"
6. Controller calls authService.login  ─┤   business logic
7. Service hashes password & compares  ─┤   argon2id
8. Service checks lockout, MFA status  ─┤   reads MySQL
9. Service signs a JWT                 ─┤   short-lived access token
10. Controller sends 200 + tokens      ─┤
11. Frontend stores tokens             ─┘
12. Frontend redirects to /dashboard
13. Dashboard calls GET /account/mfa with Bearer token
14. Backend middleware verifies token, attaches req.auth.userId
15. Controller returns MFA status JSON
16. UI renders "MFA enabled: yes"
```

Every arrow above is intentional. We'll unpack each one.

---

## 3. Concepts you need first — plain English primer

If you already know what JWTs, middleware, sessions, refresh tokens, rate limits, hashing, and MFA are, **skip to Section 4**. Otherwise, read these in order — every later section builds on these mental models.

### 3.1 An API is a vending machine

✨ *Imagine a vending machine.* You press B7, it gives you a Coke. You press C3, it gives you a Snickers. Each combo (button, response) is a fixed contract. An **API** (Application Programming Interface) is the vending machine's button panel: a list of named slots that you can press from outside, each one doing exactly one thing.

Our backend has slots like `POST /auth/login`, `GET /account/sessions`, etc. The frontend "presses buttons" by sending HTTP requests; the backend "gives Coke" by sending JSON back.

### 3.2 HTTP, requests, JSON

An **HTTP request** has four parts:
- A **method** (`GET`, `POST`, `DELETE`, `PUT`, `PATCH`) — the verb
- A **path** (`/auth/login`) — the noun / which slot
- **Headers** — meta info (`Content-Type: application/json`, `Authorization: Bearer …`)
- A **body** — the payload (often JSON: `{ "email": "...", "password": "..." }`)

The **response** has:
- A **status code** (`200` OK, `201` Created, `401` Unauthorized, `404` Not Found, `500` Server Error)
- Headers (`Set-Cookie`, `Retry-After`)
- A body (usually JSON)

That's the whole protocol. Everything else in this codebase is built on these five primitives.

### 3.3 Authentication vs Authorization

These two are constantly confused. Easy way to remember:

| Word               | Question         | Example                                  |
| ------------------ | ---------------- | ---------------------------------------- |
| **Authentication** | *Who are you?*   | You typed the right password → "you are Pankaj." |
| **Authorization**  | *Can you do X?* | "Pankaj is allowed to read his own audit log." |

Our system does both, but the harder one is authentication — once we know who you are, deciding what you can do is straightforward.

### 3.4 Sessions, cookies, and tokens (the wristband analogy)

✨ *You go to a music festival.* At the gate, you show your ticket (password). The bouncer takes the ticket and gives you a **wristband** with a hard-to-fake hologram. Now, every time you enter a tent, the staff just **glances at your wristband** — they don't make you show your ticket again.

The wristband is a **session token**.

We use two specific kinds:

- **Access token (JWT)** — short-lived wristband (10 minutes). Carried in the `Authorization: Bearer …` header on every API call.
- **Refresh token** — a backstage pass (14 days). When your wristband fades after 10 minutes, you swap your backstage pass for a fresh wristband, *and you get a brand-new backstage pass too* (the old one is destroyed — see §5.2).

We also use a third for special moments:
- **Challenge token** — a "we recognize your face but you still need to show your stamp" pass, valid for 3 minutes between password entry and MFA code entry.
- **Step-up token** — a "you've re-verified MFA in the last 5 minutes, so we trust you for sensitive ops" upgrade.

### 3.5 What's a JWT, really?

JWT stands for **J**SON **W**eb **T**oken. A JWT looks like:

```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI4YzJlOWI5YiIsInNpZCI6ImY0YTMiLCJleHAiOjE3MTYwMDAwMDB9.s3KZH2…
└── header ────────────────────────┘ └── payload ──────────────────────────────────────────────────────┘ └── sig ─┘
```

Three base64-encoded pieces separated by dots:

1. **Header** — `{"alg":"HS256","typ":"JWT"}` (which signing algorithm)
2. **Payload** — actual data (`{"sub":"user-id","exp":1716000000,…}`)
3. **Signature** — `HMAC-SHA256(base64(header) + "." + base64(payload), SECRET)`

✨ *Think of the signature as a holographic seal.* Anyone can read the payload (it's not encrypted). But only the holder of the secret key can produce a valid seal. So if the seal verifies, you know the payload hasn't been tampered with.

The server is the only party with the secret (`JWT_SECRET` in `.env`). The frontend just *carries* JWTs.

### 3.6 What is MFA / 2FA / TOTP?

**MFA** = Multi-Factor Authentication. **2FA** = the most common kind (Two-Factor).

The three factor categories:
- Something you **know** — a password
- Something you **have** — a phone with an authenticator app
- Something you **are** — your fingerprint, face

If you require two **different** categories, then a stolen password alone isn't enough. We implement "know + have" using **TOTP** = **T**ime-based **O**ne-**T**ime **P**assword.

✨ *How TOTP works:* When you enroll, the server gives you a shared secret (the QR code). Your phone and the server both run the same math: `currentCode = HMAC(secret, currentTimeRoundedTo30s)`. Every 30 seconds they both produce the same 6-digit number. You read the number off your phone, type it in, the server computes it itself and compares.

The shared secret never leaves your phone after the initial QR scan. There's nothing to "transmit" each login — both sides recompute from time.

### 3.7 Hashing vs Encryption (passwords vs secrets)

Two operations that look similar but solve opposite problems:

- **Hashing** is a **one-way** operation. We hash passwords with **argon2id**. The hash is stored in the DB. When you log in, we hash *your input* and compare hashes. **The original password is never stored.** If a hacker steals the database, they get hashes — they still have to brute-force every password individually, and argon2id is intentionally slow to make brute force expensive.
- **Encryption** is **two-way**. We encrypt your TOTP secret with AES-256-GCM. The server *can* decrypt it (because it needs to verify your codes). The encryption key (`LOCAL_ENCRYPTION_MASTER_KEY`) is stored separately from the database, so a stolen DB *alone* is useless.

Rule of thumb: **hash secrets you only need to compare** (passwords, recovery codes). **Encrypt secrets you need to read back** (TOTP shared secrets, API keys).

### 3.8 What is middleware?

✨ *Imagine an airport.* Before you get to your gate, you pass through:
1. Check-in counter (have you booked?)
2. Bag drop (any liquids over 100ml?)
3. Security (boarding pass, body scan)
4. Passport control (visa valid?)

Each station does **one thing**, decides "pass / reject", and hands you to the next one. The flight crew (the actual destination) only ever sees passengers who made it past every gate.

Express **middleware** is exactly this. Each request flows through a chain:

```
request → [security headers] → [CORS] → [body parser] → [request-id] → [logger] → [route] → controller → response
```

Each middleware can:
- Modify the request (add things to it, like `req.id`)
- Modify the response (add headers)
- Stop the chain early (e.g. rate-limit → 429)
- Call `next()` to pass to the next station

We'll diagram the entire chain in §4.3.

### 3.9 What is rate limiting?

✨ *Think of a nightclub bouncer who only lets 5 people in per minute.* If 100 people try to rush the door, 95 are turned away. This is rate limiting.

For us, it stops:
- **Password brute-force** — 5 wrong logins per email per 15 min, then 429
- **Account-creation spam** — 10 registrations per IP per hour
- **MFA brute-force** — 5 step-up attempts per user per 10 min

We implement it with **Redis** using a sliding window: each request adds a timestamp to a sorted set keyed by IP/email/user; old entries fall out; if the set has ≥ max entries, reject.

### 3.10 What's a database vs Redis?

- **MySQL** (database) — durable, structured, relational. Stores things we cannot lose: users, sessions, refresh tokens, MFA factors, audit log. Survives restarts.
- **Redis** (in-memory store) — fast, ephemeral, key/value. Stores things that *can* vanish on restart: rate-limit counters, short-lived MFA challenge state, replay-prevention sets, trusted-device cookie maps.

Rule: **MySQL = truth. Redis = scratchpad.**

---

You now have all the conceptual scaffolding. The rest of the document maps these concepts onto the real code.

---

## 4. Backend tour — `auth_service`

### 4.1 Folder layout

```
auth_service/
├── sql/                          # SQL migrations (DDL)
│   └── 001_init.sql              # Creates every table
├── scripts/                      # One-shot CLI helpers
│   ├── gen-secrets.js            # Random JWT_SECRET + master key
│   └── run-sql.js                # Applies SQL files in order
└── src/
    ├── config/env.js             # Reads + validates every env var
    ├── db/pool.js, redis.js      # Connection singletons
    ├── utils/                    # Pure helpers
    │   ├── crypto.js             # AES envelope encryption
    │   ├── jwt.js                # Sign / verify wrappers
    │   ├── errors.js             # AppError + error code catalog
    │   ├── audit.js              # Audit-log writer
    │   ├── ratelimit.js          # Redis sliding-window Lua script
    │   └── logger.js             # Pino structured logger
    ├── middleware/               # Express plumbing
    │   ├── request-id.js         # Mints a UUID per request
    │   ├── error-handler.js      # Catches everything, shapes 4xx/5xx
    │   ├── auth.js               # requireAuth / requireMfaVerified / requireStepUp
    │   └── ratelimit.js          # Builds rate-limit middleware
    ├── repositories/             # ONE FILE per table — raw SQL only
    │   ├── dev-users.repo.js     # (temp) until user_service exists
    │   ├── credentials.repo.js   # auth_credentials
    │   ├── sessions.repo.js
    │   ├── refresh-tokens.repo.js
    │   ├── mfa-factors.repo.js
    │   ├── recovery-codes.repo.js
    │   ├── trusted-devices.repo.js
    │   ├── login-attempts.repo.js
    │   └── audit.repo.js
    ├── services/                 # Business logic — no SQL, no HTTP
    │   ├── auth.service.js
    │   ├── mfa.service.js
    │   └── device.service.js
    ├── controllers/              # HTTP shaping
    │   ├── auth.controller.js
    │   ├── mfa.controller.js
    │   ├── account.controller.js
    │   └── health.controller.js
    ├── routes/index.js           # Single source of truth for all routes
    └── index.js                  # Bootstrap (express + listen + signals)
```

**The layering is intentional and rigid:**

```
HTTP request
    ▼
Middleware (cross-cutting concerns: auth, rate-limit, validation)
    ▼
Controller (HTTP shaping — read body, call service, send JSON)
    ▼
Service (business logic — "does the password match?", "is MFA needed?")
    ▼
Repository (raw SQL — "INSERT INTO sessions …")
    ▼
MySQL / Redis
```

**Each layer only knows about the one directly below it.** A controller never touches SQL. A service never touches `req.body`. A repo never knows what an HTTP request is. This is why the code feels clean: when you change "how we hash passwords", you change one file in `services/` — no SQL or HTTP code is involved.

### 4.2 Boot sequence (`src/index.js`)

When you run `npm run dev`, this is what happens, in order:

```
1. Load .env into process.env             (require('dotenv').config())
2. Read & validate every env var          (config/env.js — crashes if any missing)
3. Build the Express app                  (buildApp() in index.js)
4. Open the MySQL connection pool         (lazy — first query)
5. Open the Redis client                  (eager — connect()
6. Start listening on :3001               (app.listen)
7. Register SIGTERM / SIGINT handlers     (for k8s graceful shutdown)
```

Look at [auth_service/src/index.js:41-123](auth_service/src/index.js#L41-L123) for `buildApp()`. The order of `app.use(...)` calls **is the order of the middleware chain**. We'll dissect that next.

### 4.3 The middleware chain

Here's every middleware, in execution order, for **every** request:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ 1. trust proxy          (app.set('trust proxy', 1))                         │
│    Tells Express: "We're behind a load balancer. Trust X-Forwarded-For so   │
│    req.ip is the REAL client IP, not the LB's internal IP."                 │
│                                                                             │
│ 2. helmet               (app.use(helmet(...)))                              │
│    Sets a stack of security headers (HSTS, X-Frame-Options, etc.).          │
│    Makes the browser refuse to embed our site in <iframe>s, blocks MIME     │
│    sniffing, etc. Defense in depth.                                         │
│                                                                             │
│ 3. cors                                                                     │
│    Tells browsers from which origins (websites) they may call our API.      │
│    In dev: any. In prod: just our domain. credentials:true so the           │
│    trust-device cookie flows.                                               │
│                                                                             │
│ 4. body parsers         (express.json, express.urlencoded)                  │
│    Read the raw bytes of the request body and parse JSON into req.body.     │
│    256kb cap so a hostile 1GB body cannot DoS our memory.                   │
│                                                                             │
│ 5. cookie-parser                                                            │
│    Parses Cookie header into req.cookies (e.g. for the trust-device "td").  │
│                                                                             │
│ 6. requestId           (custom — middleware/request-id.js)                  │
│    Mints a uuid for the request, attaches to req.id. Echoed back as the     │
│    X-Request-Id response header. THIS is what threads through all logs so   │
│    you can grep for one request across hundreds of log lines.               │
│                                                                             │
│ 7. pino-http                                                                │
│    Per-request structured logging. Reuses req.id (so logs share an id with  │
│    the response header). Quiets healthy 2xx traffic to "info", upgrades     │
│    errors to "warn"/"error".                                                │
│                                                                             │
│ 8. routes (buildRouter())                                                   │
│    Tries to match the request to a route. If matched, runs the route's     │
│    per-endpoint middleware (rate-limit, validators, auth) then the         │
│    controller.                                                              │
│                                                                             │
│ 9. notFound  (404 catcher)                                                  │
│    If no route matched, returns 404 with the standard error envelope.      │
│                                                                             │
│ 10. errorHandler (4-arg signature)                                          │
│     The final station. Catches anything thrown anywhere upstream:          │
│       - AppError (expected business errors) → status from the error        │
│       - express-validator errors → 400 with field array                    │
│       - Anything else → 500 + log full stack                               │
│     ALWAYS responds in the standard shape:                                  │
│     { "error": { "code", "message", "context" }, "requestId" }              │
└─────────────────────────────────────────────────────────────────────────────┘
```

**Per-endpoint middleware** runs inside step 8. The order *within a route* is:

```
rate-limit → validators → requireAuth → requireMfaVerified → requireStepUp → controller
```

Why this order matters:
- **Rate-limit first** so bots get throttled before we do expensive work like hashing.
- **Validators second** so we reject malformed input cheaply (with a 400, no DB hits).
- **Auth chain after** so only authenticated callers reach the controller.

Look at [auth_service/src/routes/index.js:42-209](auth_service/src/routes/index.js#L42-L209) — every route is one chain of these in some combination.

### 4.4 Routes table

| # | Method   | Path                                  | Public? | MFA-verified? | Step-up? | Rate limit                                |
|---|----------|---------------------------------------|---------|---------------|----------|-------------------------------------------|
| 1 | GET      | `/health/live`                        | ✓       |               |          | —                                         |
| 2 | GET      | `/health/ready`                       | ✓       |               |          | —                                         |
| 3 | POST     | `/auth/register`                      | ✓       |               |          | 10/h per IP                               |
| 4 | POST     | `/auth/login`                         | ✓       |               |          | 20/15min per IP + 5/15min per email       |
| 5 | POST     | `/auth/mfa/verify`                    | ✓       |               |          | 30/10min per IP                           |
| 6 | POST     | `/auth/refresh`                       | ✓       |               |          | 120/15min per IP                          |
| 7 | POST     | `/auth/logout`                        | ✓ auth  |               |          | —                                         |
| 8 | POST     | `/auth/logout-all`                    | ✓ auth  | ✓             |          | —                                         |
| 9 | POST     | `/auth/password`                      | ✓ auth  | ✓             | PASSWORD_CHANGE | —                                  |
| 10 | POST    | `/mfa/totp/enroll`                    | ✓ auth  |               |          | —                                         |
| 11 | POST    | `/mfa/totp/enroll/verify`             | ✓ auth  |               |          | —                                         |
| 12 | DELETE  | `/mfa`                                | ✓ auth  | ✓             | MFA_DISABLE | —                                      |
| 13 | POST    | `/mfa/recovery-codes/regenerate`      | ✓ auth  | ✓             | RECOVERY_REGEN | —                                   |
| 14 | POST    | `/auth/step-up`                       | ✓ auth  | ✓             |          | 5/10min per user                          |
| 15 | GET     | `/account/sessions`                   | ✓ auth  |               |          | —                                         |
| 16 | GET     | `/account/mfa`                        | ✓ auth  |               |          | —                                         |
| 17 | GET     | `/account/devices`                    | ✓ auth  |               |          | —                                         |
| 18 | DELETE  | `/account/devices/:id`                | ✓ auth  | ✓             |          | —                                         |
| 19 | GET     | `/account/audit`                      | ✓ auth  |               |          | —                                         |

✓ auth = needs `Authorization: Bearer <accessToken>`.

### 4.5 Endpoint walkthroughs

Each subsection follows the same template: **(a) what the user sees, (b) the request, (c) the journey through the stack, (d) the response, (e) the code map**.

---

#### 4.5.1 `POST /auth/register` — create an account

**(a) What the user sees:** types email + password on the signup form, clicks "Create account".

**(b) Request:**
```http
POST /auth/register
Content-Type: application/json

{ "email": "alice@example.com", "password": "MySuperSecurePass123!" }
```

**(c) Journey:**
```
1. Global middleware: helmet, cors, body-parser, requestId, logger
2. Per-route rate-limit:   "byIp('register')" — at most 10 from this IP per hour
3. Per-route validators:   email is valid; password 12-256 chars
4. Controller:             auth.controller.js → register()
   - reads req.body, req.ip, req.headers['user-agent']
   - calls authService.register({ email, password, ip, ua })
5. Service:                auth.service.js → register()
   - normalizes email (lowercase, trim)
   - checks if email already exists  → if yes, throw AUTH_EMAIL_TAKEN
   - validates password strength     → if weak, throw AUTH_PASSWORD_TOO_WEAK
   - hashes password with argon2id   → produces a hash like "$argon2id$v=19$m=65536,t=3,p=4$…"
   - inserts row into dev_users_stub (temporary)
   - inserts row into auth_credentials (user_id, password_hash, history)
   - writes an audit event 'USER_REGISTERED'
   - returns { userId }
6. Controller returns 201 + { userId }
```

**(d) Response:**
```http
HTTP/1.1 201 Created
Content-Type: application/json
X-Request-Id: 7a9e…

{ "userId": "8c2e9b9b-7d4f-4e2b-9a2f-1d3c8b1c4a2e" }
```

**(e) Code map:**
- Route: [auth_service/src/routes/index.js:58-63](auth_service/src/routes/index.js#L58-L63)
- Controller: [auth_service/src/controllers/auth.controller.js:88-95](auth_service/src/controllers/auth.controller.js#L88-L95)
- Service: `src/services/auth.service.js` → `register()`
- Repo: `src/repositories/credentials.repo.js`

**Why is this "the best"?**
- **Rate-limited first** — a bot that tries to enroll 1000 fake emails from one IP gets throttled after 10.
- **argon2id, not bcrypt** — argon2 was the winner of the 2015 Password Hashing Competition and resists GPU brute-force better than bcrypt.
- **Email already-exists check** — but the controller still returns the same time-on-the-wire whether the email exists or not. Otherwise an attacker could *enumerate* which emails are registered just by timing requests.
- **Password history table** — so later when the user changes their password, we can refuse "you used this 6 months ago".

---

#### 4.5.2 `POST /auth/login` — sign in (the trickiest endpoint)

**(a) What the user sees:** types email + password, clicks "Sign in". Either gets sent to the dashboard, OR gets sent to the MFA screen.

**(b) Request:**
```http
POST /auth/login
Content-Type: application/json
X-Device-Fingerprint: 7a9e…
Cookie: td=<opaque>

{ "email": "alice@example.com", "password": "MySuperSecurePass123!" }
```

**(c) Journey:**
```
1. Middleware: rate-limit (TWO buckets — per-IP and per-email)
2. Validators: email shape; password present
3. Controller: login()
   - extracts trustDevice cookie value (if browser sent one)
   - calls authService.login(...)
4. Service:    authService.login(...)
   step A: lookup user by email                       (constant-time even on miss)
   step B: check account state (suspended? locked?)   → AUTH_ACCOUNT_SUSPENDED / AUTH_ACCOUNT_LOCKED
   step C: argon2-verify password vs stored hash      → if wrong, increment failed_attempts, possibly lock; throw AUTH_INVALID_CREDENTIALS
   step D: check MFA status:
           - if user has NO MFA factor → mint full access+refresh tokens, return TOKENS
           - if user HAS MFA, but the trustDevice cookie is valid for this fingerprint
                 → still mint full tokens (trusted device skips MFA), return TOKENS
           - else → mint a CHALLENGE TOKEN (3 min), return { kind:'CHALLENGE', factors, ... }
   step E: write login_attempt + audit event
5. Controller: shapes response based on kind ('TOKENS' or 'CHALLENGE')
```

**(d) Two possible responses:**

*Case 1: no MFA / trusted device:*
```json
{
  "mfaRequired": false,
  "accessToken": "eyJ…",        ← 10-min JWT, carries sub, sid, auth_level
  "refreshToken": "opaque-256-bit-base64url-string",
  "expiresIn": 600,
  "refreshExpiresIn": 1209600,
  "sessionId": "f4a3…"
}
```

*Case 2: MFA required:*
```json
{
  "mfaRequired": true,
  "challengeToken": "eyJ…",     ← 3-min JWT, only valid for /auth/mfa/verify
  "factors": [{ "id": "...", "type": "TOTP", "label": "Authenticator app" }],
  "expiresIn": 180
}
```

**(e) Code map:**
- Route: [auth_service/src/routes/index.js:70-84](auth_service/src/routes/index.js#L70-L84)
- Controller: [auth_service/src/controllers/auth.controller.js:97-139](auth_service/src/controllers/auth.controller.js#L97-L139)
- Service: `src/services/auth.service.js`

**Why two rate-limit buckets?**
- **Per-IP** stops one attacker from rapid-firing many emails.
- **Per-email** stops a distributed attack (many IPs targeting ONE user).

If only one were present, the other attack would slip through. Both must pass for the request to proceed.

**Why a challenge token between login and MFA verify?**
Without it, the MFA-verify endpoint would have no way to know "this is the same person who just typed their password 30 seconds ago". The challenge JWT carries the user id and the candidate factors and is the only thing /auth/mfa/verify accepts.

---

#### 4.5.3 `POST /auth/mfa/verify` — second factor

**(a) What the user sees:** the "Enter your 6-digit code" screen after login when MFA is on.

**(b) Request:**
```http
POST /auth/mfa/verify
X-Device-Fingerprint: 7a9e…

{
  "challengeToken": "eyJ…",
  "factor": "TOTP",
  "code": "123456",
  "trustDevice": true
}
```

**(c) Journey:**
```
1. Per-IP rate limit (30/10min)
2. Validators
3. Controller: verifyChallenge()
4. Service: mfa.service.js → verifyChallenge(...)
   - verify the challenge JWT signature + exp (else MFA_CHALLENGE_EXPIRED)
   - decrypt the user's TOTP secret from MFA factor row     (AES-256-GCM, AAD = userId)
   - recompute the expected 6-digit code from secret + currentTime±30s
   - constant-time compare with submitted code              (else MFA_INVALID_CODE)
   - record submitted code in a Redis short-TTL set         (REPLAY PREVENTION — same code can't be reused even if attacker steals it)
   - if trustDevice:true — mint a random 32-byte trust cookie, store its HASH in trusted_devices table
   - mint access + refresh tokens
   - audit event 'LOGIN_SUCCESS_MFA'
5. Controller — if trustCookie present, attach as Set-Cookie (HttpOnly, Secure, SameSite=Strict, 30d)
```

**(d) Response:** same shape as Case-1 login response (tokens).

**(e) Code map:**
- Route: [auth_service/src/routes/index.js:90-95](auth_service/src/routes/index.js#L90-L95)
- Controller: [auth_service/src/controllers/mfa.controller.js:113-134](auth_service/src/controllers/mfa.controller.js#L113-L134)
- Service: `src/services/mfa.service.js`

**Why TOTP replay prevention?**
A 6-digit code is valid for 30s. Without replay prevention, an attacker who sniffs the code (e.g. shoulder-surfs you) could re-submit it within the same window. We store every consumed code in Redis with a 60s TTL keyed by `factorId:code`. If the same factor sees the same code twice within the window, the second attempt is rejected.

---

#### 4.5.4 `POST /auth/refresh` — get a new access token

**(a) What the user sees:** nothing. This happens silently every ~9 minutes while you're using the app.

**(b) Request:**
```json
{ "refreshToken": "opaque-256-bit-string" }
```

**(c) Journey:**
```
1. Rate-limit (120/15min per IP — generous, mobile clients can burst)
2. Validators
3. Service: authService.refresh(...)
   - hash the submitted refreshToken (SHA-256) → look up in refresh_tokens table
   - if NOT found → AUTH_TOKEN_INVALID
   - if found but already_consumed_at IS NOT NULL → ⚠ REUSE DETECTED
        → revoke the ENTIRE family (every refresh token derived from this one)
        → kill the session
        → audit event 'SESSION_COMPROMISED'
        → throw AUTH_SESSION_COMPROMISED
   - mark the row consumed_at = NOW()
   - generate a NEW random refreshToken
   - insert a NEW row, parent_id = old row.id, same family_id
   - mint a NEW access JWT
   - return both new tokens
```

**(d) Response:** new `accessToken`, new `refreshToken`. **The old refresh token is dead.**

**(e) Code map:**
- Route: [auth_service/src/routes/index.js:100-105](auth_service/src/routes/index.js#L100-L105)
- Controller: [auth_service/src/controllers/auth.controller.js:141-147](auth_service/src/controllers/auth.controller.js#L141-L147)

**The "family reuse detection" trick — why it's brilliant:**

```
Time →
T0  user logs in     → refresh_A issued
T1  user refreshes   → refresh_B issued, refresh_A marked consumed
T2  attacker steals  refresh_A (from a backup, a log, etc.)
T3  attacker tries refresh_A again → SERVER SEES consumed_at IS NOT NULL → ALARM
T3  server revokes refresh_A, refresh_B, AND any future refresh from this lineage
T4  user's next refresh fails → AUTH_SESSION_COMPROMISED → forced to re-login

Outcome: ONE attempted reuse and the entire chain dies. The attacker gets one shot
and we both know we lost the session — much better than a silent compromise.
```

---

#### 4.5.5 `POST /auth/logout` & `POST /auth/logout-all`

**logout** — kills only the caller's session. Just needs a valid access token.
**logout-all** — kills every other session for the user. Requires MFA-verified, because we don't want a pre-MFA session to be able to nuke the user's other devices.

Both:
```
1. requireAuth middleware → verifies JWT, attaches req.auth = { userId, sessionId }
2. controller calls authService.logout / logoutAll
3. service marks sessions.revoked_at = NOW(), refresh_tokens.consumed_at = NOW()
4. audit event 'LOGOUT' / 'USER_REVOKE_ALL'
5. controller returns 204 No Content
```

---

#### 4.5.6 `POST /auth/password` — change password (the gauntlet)

The hardest endpoint to call. The route layer enforces THREE guards before the controller runs:

```
requireAuth  →  requireMfaVerified  →  requireStepUp('PASSWORD_CHANGE')  →  validators  →  controller
```

Why so strict?
- An attacker who steals a session cookie should not be able to change the password and lock the real owner out.
- Step-up means the user re-entered an MFA code within the last 5 minutes — so even with a stolen cookie, attacker doesn't have the user's phone.

Inside the service:
- argon2-verify `currentPassword` against stored hash (double-check — even though we know the session is HIGH).
- Check `newPassword` against last N hashes in `password_history` → reject if reused.
- Hash + store the new password.
- Optionally revoke ALL OTHER sessions to force re-login on stolen devices.

---

#### 4.5.7 MFA enrollment — `POST /mfa/totp/enroll` + `/verify`

**Step 1 — `POST /mfa/totp/enroll`:**
- Service generates a random 20-byte secret.
- Encrypts it with the master key (AES-256-GCM, AAD bound to userId so the same blob can't be moved to another account).
- Stores envelope in `mfa_factors` with `pending_verification = true`.
- Builds an `otpauth://` URI: `otpauth://totp/StripeClone:alice@example.com?secret=BASE32&issuer=StripeClone`
- Renders the URI as a QR code PNG, base64-encodes it into a data URL.
- Returns `{ factorId, otpauthUri, qrPngDataUrl, manualEntryKey }` to the frontend.

The frontend shows the QR. The user scans it with Google Authenticator / 1Password / Authy.

**Step 2 — `POST /mfa/totp/enroll/verify`:**
- User types the 6-digit code shown in their app.
- Service decrypts the secret, computes expected code, compares constant-time.
- If match: flips `pending_verification = false`, generates 10 recovery codes (random 8-char strings), hashes each one (one-way), stores hashes.
- Returns the 10 plaintext codes ONCE so the user can save them.

⚠ **The frontend displays these codes once and forces an acknowledgement** (see [auth_web/src/pages/MfaPage.tsx](auth_web/src/pages/MfaPage.tsx) `RecoveryCodesPanel`). After the user clicks "Done", they're gone — server stores only hashes, can never reveal them.

---

#### 4.5.8 `POST /auth/step-up` — temporarily upgrade to HIGH

When a user wants to do something sensitive (change password, disable MFA, regenerate recovery codes) the client first calls `/auth/step-up` with a fresh MFA code. On success, the server mints a NEW access token whose `auth_level` claim is `"HIGH"` and TTL is 5 minutes. The frontend swaps it into the store and now the next call to the sensitive endpoint passes the `requireStepUp` check.

The old LOW token still works for regular endpoints until its own expiry — we don't want to invalidate a perfectly good session just because the user did one privileged thing.

---

#### 4.5.9 Account read endpoints (`/account/sessions`, `/account/mfa`, `/account/devices`, `/account/audit`)

All of these:
1. `requireAuth` populates `req.auth = { userId, sessionId, ... }`.
2. Controller calls the relevant repo (`sessionsRepo.listActiveForUser(userId)` etc).
3. Repo runs a parameterized SQL query.
4. Controller translates the rows from snake_case (DB) to camelCase (JSON), and adds derived fields like `current: s.id === req.auth.sessionId` so the UI can mark "this device".

The controllers in [auth_service/src/controllers/account.controller.js](auth_service/src/controllers/account.controller.js) are intentionally thin — they're just shape adapters.

---

#### 4.5.10 `DELETE /account/devices/:id` — revoke a trusted device

After `requireAuth + requireMfaVerified`, the service deletes the row only if `device.user_id === req.auth.userId`. If the user tries to revoke someone else's device id, the row count is 0 and we return 404 — **deliberately indistinguishable from "id doesn't exist"** so an attacker can't enumerate other users' device IDs by guessing.

---

#### 4.5.11 `GET /health/live` & `/health/ready` (k8s probes)

- **Live** — cheapest possible response. "Is the process running?" No DB, no Redis. If this fails, Kubernetes kills the pod.
- **Ready** — pings DB + Redis in parallel. "Am I able to serve traffic right now?" If either is down, return 503 and Kubernetes removes us from the load balancer until we recover. This prevents serving 500s from a pod that temporarily lost its DB.

This is the endpoint we used to diagnose your 500 earlier:
```
GET /health/ready  →  503  →  { db: "down", redis: "up" }
```
Without `/health/ready` we'd have had to read logs to find that out.

---

## 5. Security features explained

The system has eight non-obvious security features. Each one stops a real attack.

### 5.1 argon2id password hashing
- **Attack stopped:** offline brute-force after a DB dump.
- **How:** argon2id is intentionally slow (~100ms per hash) and uses 64 MiB of RAM per hash. An attacker with a stolen DB needs to spend 100ms + 64MB *per password guess*. At 10 guesses/sec on a high-end GPU vs 10⁹/sec for unsalted SHA-256, brute force becomes economically infeasible.

### 5.2 Refresh-token rotation with family reuse detection
- **Attack stopped:** stolen refresh tokens (from a backup, log, XSS leak).
- **How:** every refresh consumes the old token and issues a new one. If the old one is ever presented again, the entire token "family" (every descendant) is revoked. Detailed in §4.5.4.

### 5.3 Step-up auth for sensitive operations
- **Attack stopped:** session hijack → account takeover.
- **How:** even with a stolen access token, the attacker can't change password / disable MFA without producing a fresh MFA code. The HIGH window is only 5 min — by design.

### 5.4 Trusted-device cookies (HttpOnly, Secure, SameSite=Strict)
- **Attack stopped:** UX regression from forcing MFA on every login.
- **How:** server mints a random 32-byte trust token. Stores its **hash** in DB. Browser stores the cookie (only the browser can read it via cookie protocol; JS cannot, because HttpOnly). For the next 30 days, login from this browser+device-fingerprint skips MFA. If the user clicks "Revoke device", we delete the hash row → cookie becomes useless.

### 5.5 Sliding-window rate limit via Redis Lua
- **Attack stopped:** brute force, credential stuffing, registration spam.
- **How:** for each bucket key (`ip:register`, `email:login`, `user:stepup`), we keep a Redis sorted set. Each request adds `now` as a member. Before adding, we `ZREMRANGEBYSCORE` everything older than the window. If the resulting count ≥ max, reject with 429 + Retry-After. The whole thing runs as ONE Lua script so it's atomic — no race between read and write.

### 5.6 Constant-time email lookup
- **Attack stopped:** email enumeration via timing.
- **How:** the service ALWAYS does the password hash compare, even when the email doesn't exist (against a precomputed dummy hash). A bot can't tell "email exists, wrong password" apart from "email doesn't exist" by stopwatch.

### 5.7 AES-256-GCM envelope encryption of TOTP secrets
- **Attack stopped:** DB dump → all 2FA secrets compromised.
- **How:** each TOTP secret is encrypted with a per-row data key, which is itself encrypted by the master key. The master key lives outside the DB (env var in dev, KMS in prod). A stolen DB has nothing usable without the master key.

### 5.8 Append-only audit log
- **Attack stopped:** attacker covering their tracks.
- **How:** the `audit_events` table is written-only at the application layer. We never UPDATE/DELETE. Forensics can reconstruct exactly what happened. Combined with the per-request `req.id`, you can correlate one audit row with all log lines for that request.

---

## 6. Frontend tour — `auth_web`

### 6.1 Folder layout

```
auth_web/src/
├── App.tsx                     # Router (public + protected branches)
├── main.tsx                    # ReactDOM mount + providers
├── index.css                   # Tailwind + small component layer (btn, card, input…)
├── vite-env.d.ts               # Types for import.meta.env.VITE_*
├── lib/
│   ├── api.ts                  # apiFetch — single HTTP entrypoint
│   ├── errors.ts               # ApiError + ErrorCode catalog + describeError()
│   ├── jwt.ts                  # decodeJwt / secondsUntilExpiry / isHighAuth
│   ├── fingerprint.ts          # X-Device-Fingerprint helper
│   ├── password.ts             # checkPassword + isPasswordValid
│   └── types.ts                # All request/response interfaces
├── store/
│   └── auth.ts                 # Zustand store: tokens + claims()
├── hooks/
│   ├── useAuthApi.ts           # register / login / refresh / logout / changePassword
│   ├── useMfaApi.ts            # enroll, verify, disable, regen, step-up
│   ├── useAccountApi.ts        # sessions, devices, mfa-status, audit
│   ├── useAutoRefresh.ts       # background renewal
│   └── useStepUpGate.ts        # HIGH-auth gating
├── components/
│   ├── AppShell.tsx            # Header + nav for /app
│   ├── AuthShell.tsx           # Centered card for /login /register /mfa
│   ├── FormField.tsx           # Label + input + error
│   ├── Modal.tsx               # Generic dialog
│   ├── ConfirmDialog.tsx
│   ├── StepUpModal.tsx
│   ├── PasswordChecklist.tsx
│   ├── Toast.tsx
│   └── Spinner.tsx
├── pages/                      # One file per screen
└── routes/
    └── ProtectedRoute.tsx      # ProtectedRoute + PublicOnlyRoute guards
```

### 6.2 The API client `apiFetch` (line by line)

This is the single most important function in the frontend. Every API call goes through it. Open [auth_web/src/lib/api.ts](auth_web/src/lib/api.ts).

```ts
export async function apiFetch<T = unknown>(path: string, opts: ApiOptions = {}): Promise<T> {
  const { body, skipAuth, withFingerprint, skipRefresh, headers: extraHeaders, ...init } = opts;
```
↑ The signature: takes a path and an options bag. We pull out our **custom** options (`skipAuth`, `withFingerprint`, `skipRefresh`, `body` as object) and pass the rest to fetch.

```ts
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    ...(extraHeaders ?? {}),
  };
```
↑ We build headers. `Content-Type` only when there's a body — sending it on a GET produces server warnings.

```ts
  if (!skipAuth) {
    const t = getAccessToken();
    if (t) headers['Authorization'] = `Bearer ${t}`;
  }
```
↑ Auto-attach the JWT unless the caller said `skipAuth: true` (used by `/auth/refresh` itself).

```ts
  if (withFingerprint) {
    headers['X-Device-Fingerprint'] = getDeviceFingerprint();
  }
```
↑ Attach the device fingerprint only on endpoints that need it: login and MFA verify.

```ts
  const res = await fetch(`${BASE}${path}`, {
    ...init,
    headers,
    credentials: 'include',
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
```
↑ The actual fetch. `credentials: 'include'` is critical — without it the trust-device cookie won't flow.

```ts
  if (res.status === 204) return undefined as T;
```
↑ 204 = No Content. logout returns 204; trying to parse JSON from an empty body would throw.

```ts
  const text = await res.text();
  const data = text ? safeJson(text) : null;
```
↑ Read body as text first, then parse. If parsing fails, `safeJson` returns null instead of throwing — defends against backends accidentally returning HTML on an error.

```ts
  if (!res.ok) {
    const code = errPayload?.error?.code ?? ErrorCode.INTERNAL;
    // ... destructure message/context/requestId
    if (code === ErrorCode.SESSION_COMPROMISED || code === ErrorCode.TOKEN_REVOKED) {
      forceLogout();
    }
    if (res.status === 401 && code === ErrorCode.TOKEN_EXPIRED && !skipAuth && !skipRefresh && getRefreshToken()) {
      try { await performRefresh(); } catch { forceLogout(); throw … }
      return apiFetch<T>(path, { ...opts, skipRefresh: true });
    }
    throw new ApiError({ status: res.status, code, message, context, requestId });
  }

  return data as T;
}
```
↑ The error pipeline. Three branches:
1. **Session-killing codes** → wipe local store, redirect to /login.
2. **Token expired** → run single-flight refresh, retry the original request once.
3. **Anything else** → throw a typed `ApiError` for the caller to handle.

**Why is this the best approach?**
- Every screen gets refresh + retry **for free** — no per-screen plumbing.
- Errors are typed; screens switch on `code`, never on `message` (which can change in copy edits).
- The retry has `skipRefresh: true` so we can't infinite-loop on a borked refresh.

### 6.3 The auth store (Zustand)

[auth_web/src/store/auth.ts](auth_web/src/store/auth.ts) — Zustand store, `persist` middleware to mirror state to localStorage.

```ts
export const useAuth = create<AuthState>()(
  persist(
    (set, get) => ({
      accessToken: null,
      refreshToken: null,
      sessionId: null,
      setTokens: ({ accessToken, refreshToken, sessionId }) => set({ accessToken, refreshToken, sessionId }),
      setAccessToken: (accessToken) => set({ accessToken }),
      clear: () => set({ accessToken: null, refreshToken: null, sessionId: null }),
      claims: () => { ... },
    }),
    { name: 'sc.auth', storage: createJSONStorage(() => localStorage), partialize: ... },
  ),
);
```

`useAuth` is both a React hook (for components) and a plain getter via `useAuth.getState()` (for the non-React `apiFetch`). One store, two callsites.

**Why localStorage?** Honest tradeoff:
- **Risk:** XSS could steal the tokens.
- **Mitigation:** refresh-token rotation (a stolen token works once before reuse detection fires), 10-min access TTL, no `innerHTML` from untrusted sources.
- **Alternative:** HttpOnly cookies via a Backend-For-Frontend layer. We don't have a BFF, and putting the refresh token in JS-readable storage is the pragmatic choice for a separate-origin SPA.

### 6.4 Single-flight refresh — what & why

✨ *Imagine 5 customers walk into a bank at the same moment with expired passbooks.* If each teller separately processes a renewal, the bank does 5 redundant lookups. Better: the first teller starts the renewal, the other 4 wait at the desk, and when it's done all 5 walk out with new passbooks.

In code ([api.ts:39-58](auth_web/src/lib/api.ts#L39-L58)):

```ts
let refreshPromise: Promise<void> | null = null;

async function performRefresh(): Promise<void> {
  if (refreshPromise) return refreshPromise;        // someone else is refreshing — await them
  refreshPromise = (async () => { /* call /auth/refresh */ })()
    .finally(() => { refreshPromise = null; });     // clear after settle
  return refreshPromise;
}
```

**The bug we're preventing:** without this, 5 parallel API calls all 401 at once would trigger 5 parallel refreshes. Refresh tokens **rotate**, so the first one consumes our refresh token and the other 4 then try to consume a now-dead token → reuse detection fires → session killed → user kicked out. With single-flight, all 5 share the one in-flight refresh.

### 6.5 The step-up gate pattern

Sensitive actions wrap with this helper ([useStepUpGate.ts](auth_web/src/hooks/useStepUpGate.ts)):

```ts
const stepUp = useStepUpGate();
// ...
const onSubmit = () => stepUp.request('PASSWORD_CHANGE', () => mutation.mutate(form));
// ...
<StepUpModal {...stepUp.modalProps} />
```

The hook checks the access token's `auth_level` claim:
- **If HIGH and not about to expire** → runs the action immediately.
- **Otherwise** → opens `<StepUpModal>` collecting a fresh MFA code, calls `/auth/step-up`, replaces the access token in the store with the HIGH one, then runs the action.

If the server *still* returns `STEP_UP_REQUIRED` after the action runs (clock skew, edge case), the modal reopens. The user-facing experience is "click the button → maybe type a code → it works."

### 6.6 Background token refresh

[auth_web/src/hooks/useAutoRefresh.ts](auth_web/src/hooks/useAutoRefresh.ts) — mounted once in `App.tsx`. Schedules `setTimeout(refresh, expirySeconds - 60)`. The user's next API call doesn't have to wait for a refresh round-trip; it's already done.

### 6.7 Form validation pattern

We split validation into two layers:

1. **Frontend** — instant feedback, e.g. [`<PasswordChecklist>`](auth_web/src/components/PasswordChecklist.tsx) shows the 5 rules turning green as you type. Submit button disabled until all pass.
2. **Backend** — authoritative. Even if the frontend is bypassed, the server's express-validator rejects bad input with `VALIDATION_FAILED` + a `errors[]` array.

On the response side: every form has an `extractFieldErrors()` helper that flattens the server's error array into `{ fieldName: msg }` and renders inline via `<FormField error={...} />`.

**Important rule:** the frontend can be **stricter** than the backend without issue. The reverse (frontend looser than backend) would let invalid data reach the server and result in a confusing error. So our complexity checks (upper/lower/digit/special) live on the frontend even though the backend's policy is only "length 12-256".

### 6.8 Routing & guards

[auth_web/src/App.tsx](auth_web/src/App.tsx):

```tsx
<Routes>
  <Route path="/" element={<Navigate to="/app" replace />} />
  <Route path="/login"    element={<PublicOnlyRoute><LoginPage /></PublicOnlyRoute>} />
  <Route path="/register" element={<PublicOnlyRoute><RegisterPage /></PublicOnlyRoute>} />
  <Route path="/mfa"      element={<MfaVerifyPage />} />
  <Route path="/app"      element={<ProtectedRoute><AppShell /></ProtectedRoute>}>
    <Route index            element={<DashboardPage />} />
    <Route path="sessions"  element={<SessionsPage />} />
    ...
  </Route>
  <Route path="*" element={<NotFoundPage />} />
</Routes>
```

- `<ProtectedRoute>` — if no token in store, redirect to /login (remembers where you were headed).
- `<PublicOnlyRoute>` — if already signed in, skip /login and /register entirely.
- The MFA verify page is *neither* — it depends on having a `challengeToken` passed via router state, not on being authenticated.

---

## 7. End-to-end flows

These tie every layer together. Read them top to bottom — each step shows what runs where.

### 7.1 First-time signup

```
USER: types email, password meeting all 5 rules, hits "Create account"

FRONTEND:
  RegisterPage submits
  → useRegister().mutate({ email, password })
  → apiFetch POST /auth/register

BACKEND:
  middleware: helmet, cors, body-parser, requestId, logger
  per-route: rate-limit('register', 10/h per IP)
  validators: email is valid, password 12-256 chars
  controller.register: extracts ip+ua, calls service
  service.register:
    - normalizes email
    - checks email not taken                       (constant-time)
    - argon2.hash(password)                        (~100ms)
    - INSERT INTO dev_users_stub
    - INSERT INTO auth_credentials
    - audit 'USER_REGISTERED'
    - returns { userId }
  controller: res.status(201).json({ userId })

FRONTEND:
  onSuccess: immediately call useLogin().mutate(same creds)
  → POST /auth/login (no MFA, returns tokens)
  → useAuth.setTokens(...)
  → navigate('/app')
  → AppShell renders
  → Dashboard queries /account/mfa via TanStack Query
  → "MFA: Disabled" banner appears prompting setup
```

### 7.2 Signing in with MFA enabled

```
USER: types creds, hits Sign in

FRONTEND POST /auth/login

BACKEND service.login:
  - argon2.verify OK
  - user has TOTP factor active
  - trust-device cookie not present (or invalid for this fingerprint)
  - mint challengeToken (3-min JWT)
  - return { mfaRequired:true, challengeToken, factors:[...] }

FRONTEND:
  LoginPage.onSuccess: navigate('/mfa', { state: { challengeToken, factors } })
  MfaVerifyPage reads state, shows OTP input + "Trust this device" checkbox

USER: types 6-digit code, ticks Trust this device, submits

FRONTEND POST /auth/mfa/verify
  body: { challengeToken, factor:'TOTP', code:'123456', trustDevice:true }
  header: X-Device-Fingerprint: <localStorage-stored fp>

BACKEND service.verifyChallenge:
  - verify challenge JWT (still valid?)
  - decrypt the TOTP secret (AES-GCM, AAD=userId)
  - compute expected code, constant-time compare
  - check Redis replay set for this (factorId,code) — not present, add it
  - mint trustCookie (random 32 bytes), store SHA-256 hash in trusted_devices
  - mint access + refresh tokens
  - audit 'LOGIN_SUCCESS_MFA'

FRONTEND:
  Set-Cookie: td=<opaque>  ← browser stores
  setTokens(...) → navigate('/app')

NEXT LOGIN from same browser:
  POST /auth/login → browser sends Cookie: td=<opaque>
  service.login sees valid trust cookie + matching fingerprint
  → SKIPS MFA, returns full tokens directly
```

### 7.3 Auto-refresh in the background (typical day)

```
T0:00:00  user logs in, gets accessToken expiring at T0:10:00 and refreshToken expiring at T+14d
T0:00:00  useAutoRefresh schedules setTimeout(refresh, (600 - 60) * 1000) = 9 min
T0:09:00  setTimeout fires
          → POST /auth/refresh with current refreshToken
          → server rotates: new accessToken (exp T0:19:00), new refreshToken
          → setTokens(...) updates store
          → useAutoRefresh resubscribes — schedules next at T0:18:00
T0:18:00  fires again, rotates, repeats...

User never sees a single "session expired" prompt.
```

### 7.4 Changing your password

```
USER: navigates to /app/password, types current+new+confirm, clicks Update

FRONTEND PasswordPage.submit:
  validates confirm matches
  stepUp.request('PASSWORD_CHANGE', () => mutation.mutate(form))

useStepUpGate checks:
  - accessToken.claims.auth_level === 'HIGH'?  NO (LOW)
  - opens <StepUpModal>

USER types MFA code in modal, clicks Verify

FRONTEND POST /auth/step-up
  body: { factor:'TOTP', code:'654321', stepUpFor:'PASSWORD_CHANGE' }

BACKEND:
  - verifies code
  - mints new accessToken with auth_level=HIGH, exp=T+5min
  - returns { accessToken, expiresIn, stepUpExpiresAt }

FRONTEND:
  setAccessToken(newHighToken)  ← old LOW token replaced
  modal calls onSuccess → invokes the deferred action

FRONTEND POST /auth/password  with HIGH bearer
  body: { currentPassword, newPassword }

BACKEND:
  middleware: requireAuth, requireMfaVerified, requireStepUp('PASSWORD_CHANGE')
  all pass (token is HIGH, stepUpFor matches)
  service.changePassword:
    - argon2.verify(current) OK
    - checks newPassword not in password_history → OK
    - argon2.hash(newPassword)
    - UPDATE auth_credentials
    - INSERT into password_history
    - optionally revoke other sessions
    - audit 'PASSWORD_CHANGED'
  controller: res.status(204).end()

FRONTEND:
  toast.success('Password updated.')
  clears form
```

### 7.5 A stolen refresh token (the failure mode that's actually a success)

```
T0  user logs in legitimately → refresh_A
T1  user uses the app, refresh happens silently → refresh_B (A consumed)
T2  Attacker (somehow) gets refresh_A from a backup / old log / XSS leak
T3  Attacker POSTs /auth/refresh { refreshToken: refresh_A }

BACKEND service.refresh:
  - hash(refresh_A) → lookup → row found
  - row.consumed_at IS NOT NULL  ← !!! REUSE DETECTED
  - UPDATE refresh_tokens SET revoked_at=NOW() WHERE family_id = <family>
  - UPDATE sessions SET revoked_at=NOW() WHERE id = <session>
  - audit 'SESSION_COMPROMISED'
  - throw AUTH_SESSION_COMPROMISED

ATTACKER: receives 401 — they got one shot, it was detected
LEGITIMATE USER's next request → also fails with AUTH_TOKEN_REVOKED
FRONTEND apiFetch sees TOKEN_REVOKED → forceLogout() → user back to /login

Result: a compromise that would otherwise have been silent is loud and short-lived.
The user has to re-login but at least we KNOW we lost the session, and the user
can change their password.
```

---

## 8. Why these choices? — design rationale

| Decision                              | Why this, not the alternative                                                                                                                                                                                                |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **argon2id, not bcrypt**              | argon2id is the 2015 PHC winner. It resists GPU brute force better than bcrypt because it's memory-hard (64 MiB per hash). bcrypt is fine; argon2id is better.                                                                |
| **Opaque refresh tokens, not JWT**    | Refresh tokens need to be **revocable individually**. JWTs are stateless and hard to revoke before expiry. Storing opaque tokens in a table costs us one DB lookup per refresh — cheap, and gains us instant family-revoke.   |
| **HS256 today, RS256 later**          | HS256 needs only a shared secret. Fine for ONE service. The moment we add `user_service`, `payment_service`, etc., we want RS256 + JWKS so other services can verify tokens without sharing the signing secret.              |
| **express-validator over Zod/Joi**    | This is one service with a small surface; express-validator is reliable and ships error arrays the global handler already understands. A larger codebase would benefit from a single Zod schema reused on FE+BE.             |
| **Raw SQL via mysql2, not Prisma**    | Raw SQL keeps the SQL visible and reviewable. Prisma is great when ORM abstractions help you — for an auth service where indexes and lock semantics matter, hand-written SQL is clearer.                                     |
| **Redis for rate limit (not Postgres)** | Redis sorted sets + Lua = atomic, sub-millisecond. Doing this in MySQL would mean a SELECT/COUNT/INSERT per request and locking pain.                                                                                       |
| **React + Vite over Next.js**         | We needed an SPA, not SSR. Vite's HMR is instant. Next.js shines when you want server components, file-based routing, and edge functions — we'd outgrow our auth service before we'd outgrow Vite.                            |
| **Zustand over Redux**                | Auth state is tiny (3 fields + helpers). Redux would be 10x more code for the same outcome. Zustand's `persist` middleware gives us localStorage sync in one line.                                                            |
| **TanStack Query for server state**   | Caching, deduping, refetch-on-mount are out of the box. We use it for both queries (GET /account/*) and mutations. Without it, every screen would re-implement the "loading / error / data" trio.                            |
| **Tailwind over CSS modules / SCSS**  | The auth UI has ~10 screens — utility classes scale fine here, and the `@layer components` (btn, card, input) covers the few patterns worth naming. Bundle stays under 30 KB gzipped after purging.                          |
| **`/api` proxy in dev**               | Same-origin cookies. The trust-device cookie's `SameSite=Strict` would otherwise be dropped on cross-origin requests. The proxy makes `:5173` and `:3001` look like one origin to the browser.                                 |
| **localStorage tokens, not HttpOnly cookies** | A separate-origin SPA can't easily use HttpOnly cookies without a BFF. We accept the XSS risk and pay it down with token rotation + reuse detection + 10-min access TTL.                                            |

---

## 9. Glossary

- **API** — Application Programming Interface. The "button panel" of a service.
- **argon2id** — Modern, GPU-resistant password hashing function.
- **AES-256-GCM** — Symmetric encryption mode that also authenticates (AAD). Used for TOTP-secret envelope encryption.
- **Audience (`aud`)** — JWT claim naming who the token is *for*. Receivers verify their own name matches.
- **Authentication** — Proving identity.
- **Authorization** — Granting permission.
- **BFF** — Backend For Frontend. A thin server in front of the API that does HTML rendering and/or cookie management on behalf of the SPA.
- **CORS** — Cross-Origin Resource Sharing. Browser's permission model for who can call which API.
- **CSRF** — Cross-Site Request Forgery. Attack where one site causes a request to another (mitigated by SameSite cookies and not using GETs for mutations).
- **HMAC** — Keyed hash. Used by HS256 JWTs and by TOTP.
- **HS256** — HMAC-SHA256 JWT signing. Symmetric — one secret signs and verifies.
- **HttpOnly** — Cookie attribute making the cookie invisible to JavaScript. Defeats XSS-based theft.
- **Issuer (`iss`)** — JWT claim naming who issued the token.
- **JWT** — JSON Web Token. Signed JSON payload, base64-encoded, three parts separated by dots.
- **MFA / 2FA** — Multi-Factor / Two-Factor Authentication.
- **Middleware** — Code that runs *between* request arrival and controller, in a chain.
- **PHC** — Password Hashing Competition (2015). argon2 won.
- **Refresh token** — Long-lived, opaque, single-use token that exchanges for a fresh access token.
- **RS256** — RSA-SHA256. Asymmetric — private key signs, public key verifies. Used when multiple services need to verify without sharing the signing key.
- **SameSite** — Cookie attribute controlling cross-site sending behavior.
- **Step-up** — Brief elevation of auth level after re-verifying MFA.
- **Step-up gate** — Frontend pattern that opens an MFA modal before a sensitive action.
- **TOTP** — Time-based One-Time Password. `HMAC(secret, time/30s)` → 6 digits.
- **TTL** — Time To Live.

---

## 10. Where to go next

If you want to push deeper:

- **Read the actual code** in this order:
  1. [auth_service/src/routes/index.js](auth_service/src/routes/index.js) — see the whole API in one page
  2. [auth_service/src/controllers/auth.controller.js](auth_service/src/controllers/auth.controller.js) — thin HTTP shaping
  3. [auth_service/src/services/auth.service.js](auth_service/src/services/auth.service.js) — the heart of the system
  4. [auth_service/src/middleware/auth.js](auth_service/src/middleware/auth.js) — how `requireAuth`/`requireMfaVerified`/`requireStepUp` work
  5. [auth_web/src/lib/api.ts](auth_web/src/lib/api.ts) — the single HTTP entrypoint
  6. [auth_web/src/hooks/useStepUpGate.ts](auth_web/src/hooks/useStepUpGate.ts) — the step-up pattern

- **External reading worth your time:**
  - OWASP **Authentication Cheat Sheet** — the gold-standard checklist this project tries to honor.
  - RFC 6238 — the TOTP algorithm spec.
  - RFC 7519 — JWT.
  - The argon2 paper — explains why memory-hardness matters.
  - "Web Security for Developers" by Malcolm McDonald — a friendly intro to every attack we defend against.

- **Things this project deliberately *doesn't* do** (and the right way to add them):
  - **Email verification on signup** — add a `verification_tokens` table; controller emails a link; verify endpoint flips `email_verified_at`.
  - **Password reset by email** — same shape: signed token in email, dedicated endpoints.
  - **WebAuthn / passkeys** — a new factor `type` in `mfa_factors`, new enroll + verify endpoints calling `@simplewebauthn/server`.
  - **OAuth/SSO** — add `/auth/oauth/:provider/start` and `/callback`; map external identity to local user row.
  - **A real `user_service`** — replace `dev_users_stub` with a gRPC call.

---

*Document last updated: 2026-05-25. If you find an inaccuracy as the codebase evolves, the source files are the truth — update this guide rather than the other way around.*
