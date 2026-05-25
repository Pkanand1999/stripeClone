# auth_web

React + Vite + TypeScript + Tailwind frontend for **auth_service**.
Implements every endpoint documented in
[`../auth_service/FRONTEND_API_GUIDE.txt`](../auth_service/FRONTEND_API_GUIDE.txt).

## Stack

- **React 18** + **Vite 5** + **TypeScript** (strict)
- **React Router v6** — file/route-driven navigation
- **TanStack Query v5** — server state, caching, single-flight queries
- **Zustand** (persist middleware) — auth-token store
- **Tailwind CSS** — utility-first styling, small custom component layer

No CSS-in-JS, no Redux, no axios. Bundle stays slim and every dependency
earns its place.

## Quick start

```bash
# 1. Install
npm install

# 2. Start the backend (in another terminal)
cd ../auth_service && npm run dev   # listens on :3001

# 3. Start the frontend dev server
npm run dev                         # http://localhost:5173
```

The Vite dev server proxies `/api/*` → `http://localhost:3001`, so the
browser sees a same-origin API and the trust-device cookie works without
CORS headaches.

## Scripts

| Script             | Purpose                              |
| ------------------ | ------------------------------------ |
| `npm run dev`      | Start Vite with HMR on `:5173`       |
| `npm run build`    | Type-check (`tsc -b`) + production build |
| `npm run preview`  | Serve the production build locally   |
| `npm run typecheck`| Type-check only, no build artifacts  |

## Folder layout

```
src/
├── App.tsx                  # Router (public + protected branches)
├── main.tsx                 # ReactDOM + providers
├── index.css                # Tailwind + tiny component layer
├── lib/
│   ├── api.ts               # apiFetch — single HTTP entrypoint, single-flight refresh
│   ├── errors.ts            # ApiError, ErrorCode table, describeError()
│   ├── jwt.ts               # decodeJwt, secondsUntilExpiry, isHighAuth
│   ├── fingerprint.ts       # X-Device-Fingerprint helper
│   └── types.ts             # Shared response/request types
├── store/
│   └── auth.ts              # Zustand store: accessToken, refreshToken, sessionId
├── hooks/
│   ├── useAuthApi.ts        # register, login, refresh, logout, change password
│   ├── useMfaApi.ts         # enroll, verify-enroll, disable, regen, step-up
│   ├── useAccountApi.ts     # sessions, devices, mfa status, audit
│   ├── useAutoRefresh.ts    # background token refresh (60s before exp)
│   └── useStepUpGate.ts     # guard pattern for HIGH-auth operations
├── components/
│   ├── AppShell.tsx         # Header + nav for authenticated pages
│   ├── AuthShell.tsx        # Centered card layout for login/register/mfa
│   ├── FormField.tsx        # Label + input + error pattern
│   ├── Modal.tsx            # Generic dialog
│   ├── ConfirmDialog.tsx    # Destructive-action confirmation
│   ├── StepUpModal.tsx      # Modal that POSTs /auth/step-up
│   ├── Toast.tsx            # Provider + useToast()
│   └── Spinner.tsx          # 16px loading spinner
├── pages/
│   ├── LoginPage.tsx
│   ├── RegisterPage.tsx
│   ├── MfaVerifyPage.tsx    # login step 2 (challenge → tokens)
│   ├── DashboardPage.tsx    # MFA status + quick links
│   ├── SessionsPage.tsx     # GET /account/sessions + logout-all
│   ├── DevicesPage.tsx      # GET /account/devices + revoke
│   ├── MfaPage.tsx          # enroll/disable/regenerate recovery codes
│   ├── PasswordPage.tsx     # change password (with step-up)
│   ├── AuditPage.tsx        # activity log
│   └── NotFoundPage.tsx
└── routes/
    └── ProtectedRoute.tsx   # ProtectedRoute + PublicOnlyRoute guards
```

## Architectural decisions

### 1. One HTTP entrypoint (`lib/api.ts`)

All requests go through `apiFetch()`. Centralizing the request pipeline
gives us:

- **Single-flight refresh.** When a 401 `AUTH_TOKEN_EXPIRED` arrives, the
  first failure triggers `/auth/refresh`; concurrent requests await the
  same promise. The retry then runs with the new token.
- **Reuse-detection handling.** `AUTH_SESSION_COMPROMISED` /
  `AUTH_TOKEN_REVOKED` → wipe store and hard-redirect to `/login`.
- **Cookie handling.** `credentials: 'include'` is set once so the trust-
  device cookie is always sent/received.
- **Typed errors.** Every non-2xx becomes a thrown `ApiError` carrying
  `{ status, code, message, context, requestId }`. UI switches on `code`,
  never on `message`.

### 2. Step-up gating (`useStepUpGate`)

HIGH-auth operations (password change, MFA disable, recovery regen) are
wrapped by `stepUp.request(reason, action)`. The hook:

1. Checks the access token's `auth_level` claim.
2. If HIGH and not about to expire → run the action immediately.
3. Otherwise open `<StepUpModal>` to collect a fresh MFA code.
4. On `/auth/step-up` success the new HIGH token replaces the LOW one in
   the store and the action runs.
5. If the server still returns `STEP_UP_REQUIRED` (clock skew), reopen
   the modal.

### 3. Token storage

Tokens live in `localStorage` via Zustand's `persist` middleware. The
threat is XSS — we pay it down with:

- Rotating refresh tokens with family reuse-detection (server-side).
- 10-minute access TTL.
- HttpOnly trust-device cookie (JS can't read it).
- No `innerHTML` from untrusted sources anywhere in the app.

If you move to a same-origin Backend-For-Frontend, switch both tokens to
HttpOnly cookies and drop the localStorage path.

### 4. Background refresh

`useAutoRefresh` (mounted once in `App.tsx`) schedules a refresh 60 seconds
before the access token's `exp`. The user never sees the next API call
pay the refresh round-trip — UI stays snappy.

### 5. Validation handling

The server uses express-validator. On `VALIDATION_FAILED` (400) the
context carries `errors: Array<{ path, msg }>`. Each form flattens that
into a `field → message` map and renders inline via `<FormField error>`.

## Routes

| Path                | Auth          | Component         |
| ------------------- | ------------- | ----------------- |
| `/`                 | redirect      | → `/app`          |
| `/login`            | public only   | LoginPage         |
| `/register`         | public only   | RegisterPage      |
| `/mfa`              | challenge     | MfaVerifyPage     |
| `/app`              | protected     | DashboardPage     |
| `/app/sessions`     | protected     | SessionsPage      |
| `/app/devices`      | protected     | DevicesPage       |
| `/app/mfa`          | protected     | MfaPage           |
| `/app/password`     | protected     | PasswordPage (+ step-up) |
| `/app/audit`        | protected     | AuditPage         |
| `*`                 | —             | NotFoundPage      |

## Production checklist (when you deploy)

- [ ] Serve over HTTPS — `Secure` cookies require it.
- [ ] Set `VITE_API_BASE` (or change `vite.config.ts` proxy) to point at
      the real backend and ensure they share a registrable domain so the
      trust-device cookie is first-party.
- [ ] Replace the random `localStorage` fingerprint in `lib/fingerprint.ts`
      with FingerprintJS or equivalent.
- [ ] Enable CSP via your CDN / reverse proxy (the backend already sends
      Helmet defaults; the frontend just needs strict `script-src`).
- [ ] If your CSP forbids inline event handlers (it should), audit for any
      `dangerouslySetInnerHTML` (currently: none).
- [ ] Consider migrating tokens to HttpOnly cookies behind a BFF.
- [ ] Add Sentry / OTel for error reporting (`ApiError.requestId` is
      already attached to every thrown error).
