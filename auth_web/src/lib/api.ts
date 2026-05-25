/**
 * apiFetch — the single HTTP entrypoint for the entire app.
 *
 * Responsibilities:
 *   1) Prefix all calls with the API base URL (Vite proxy in dev).
 *   2) JSON-encode bodies and set Content-Type.
 *   3) Attach Authorization: Bearer <accessToken> when present.
 *   4) Optionally attach X-Device-Fingerprint.
 *   5) credentials:'include' so the trust-device cookie flows.
 *   6) Translate non-2xx into a thrown ApiError preserving { code, message,
 *      context, requestId } from the server response.
 *   7) Single-flight token refresh on 401 AUTH_TOKEN_EXPIRED → retry once.
 *   8) On AUTH_SESSION_COMPROMISED / AUTH_TOKEN_REVOKED → wipe + redirect.
 *
 * Why a custom client instead of axios?
 *   We want exactly one place to enforce these rules, and fetch is enough.
 *   No interceptor surprises, no global mutation of axios defaults.
 */

import { ApiError, ErrorCode } from './errors';
import { getAccessToken, getRefreshToken, useAuth } from '@/store/auth';
import { getDeviceFingerprint } from './fingerprint';

// Where API calls go.
//   - In dev (default): '/api', which Vite proxies to http://localhost:3001.
//     Same-origin from the browser's POV → trust-device cookie just works.
//   - In a prod build: set VITE_API_BASE (e.g. https://api.example.com) at
//     build time so the bundle calls the real backend directly. CORS +
//     SameSite must be configured server-side in that case.
const BASE = (import.meta.env.VITE_API_BASE as string | undefined)?.replace(/\/$/, '') || '/api';

interface ApiOptions extends Omit<RequestInit, 'body' | 'headers'> {
  body?: unknown;
  /** Skip Authorization header even if a token is present. */
  skipAuth?: boolean;
  /** Attach X-Device-Fingerprint header. */
  withFingerprint?: boolean;
  /** Skip the auto-refresh-on-401 loop (used by /auth/refresh itself). */
  skipRefresh?: boolean;
  /** Override default JSON Content-Type (rare). */
  headers?: Record<string, string>;
}

let refreshPromise: Promise<void> | null = null;

async function performRefresh(): Promise<void> {
  if (refreshPromise) return refreshPromise;
  refreshPromise = (async () => {
    const refreshToken = getRefreshToken();
    if (!refreshToken) throw new ApiError({
      status: 401,
      code: ErrorCode.TOKEN_INVALID,
      message: 'No refresh token',
    });
    const res = await apiFetch<{
      accessToken: string;
      refreshToken: string;
      sessionId: string;
    }>('/auth/refresh', {
      method: 'POST',
      body: { refreshToken },
      skipAuth: true,
      skipRefresh: true,
    });
    useAuth.getState().setTokens(res);
  })().finally(() => {
    refreshPromise = null;
  });
  return refreshPromise;
}

function forceLogout() {
  useAuth.getState().clear();
  // Hard redirect so all in-memory state (queries, modals, timers) resets.
  if (typeof window !== 'undefined' && window.location.pathname !== '/login') {
    window.location.href = '/login';
  }
}

export async function apiFetch<T = unknown>(
  path: string,
  opts: ApiOptions = {},
): Promise<T> {
  const {
    body,
    skipAuth,
    withFingerprint,
    skipRefresh,
    headers: extraHeaders,
    ...init
  } = opts;

  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    ...(extraHeaders ?? {}),
  };

  if (!skipAuth) {
    const t = getAccessToken();
    if (t) headers['Authorization'] = `Bearer ${t}`;
  }
  if (withFingerprint) {
    headers['X-Device-Fingerprint'] = getDeviceFingerprint();
  }

  const res = await fetch(`${BASE}${path}`, {
    ...init,
    headers,
    credentials: 'include',
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  // 204 → no body.
  if (res.status === 204) return undefined as T;

  const text = await res.text();
  const data = text ? safeJson(text) : null;

  if (!res.ok) {
    const errPayload = (data as { error?: { code: string; message: string; context?: Record<string, unknown> }; requestId?: string } | null) ?? null;
    const code = errPayload?.error?.code ?? ErrorCode.INTERNAL;
    const message = errPayload?.error?.message ?? res.statusText ?? 'Request failed';
    const context = errPayload?.error?.context ?? {};
    const requestId = errPayload?.requestId;

    // ---- handle session-killing codes BEFORE returning to the caller ----
    if (code === ErrorCode.SESSION_COMPROMISED || code === ErrorCode.TOKEN_REVOKED) {
      forceLogout();
    }

    // ---- single-flight refresh on expired access token ----
    if (
      res.status === 401 &&
      code === ErrorCode.TOKEN_EXPIRED &&
      !skipAuth &&
      !skipRefresh &&
      getRefreshToken()
    ) {
      try {
        await performRefresh();
      } catch {
        forceLogout();
        throw new ApiError({ status: 401, code: ErrorCode.TOKEN_EXPIRED, message: 'Session expired' });
      }
      // Retry the original request ONCE with the new token.
      return apiFetch<T>(path, { ...opts, skipRefresh: true });
    }

    throw new ApiError({
      status: res.status,
      code,
      message,
      context,
      requestId,
    });
  }

  return data as T;
}

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}
