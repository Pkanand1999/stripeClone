import { create } from 'zustand';
import { persist, createJSONStorage } from 'zustand/middleware';
import { decodeJwt, type AccessClaims } from '@/lib/jwt';

/**
 * Token storage strategy
 * ----------------------
 * For a SPA talking to a separate API host, we keep tokens in localStorage.
 * The XSS risk is real, but the auth_service mitigates it:
 *   - Refresh tokens ROTATE on every refresh (single-use).
 *   - Reuse triggers a family-revoke (AUTH_SESSION_COMPROMISED).
 *   - Access tokens live only 10 minutes.
 *   - The trust-device cookie is HttpOnly so JS can't read it.
 *
 * If you adopt a same-origin BFF, prefer HttpOnly cookies for both tokens
 * instead. With a separate API origin and Authorization headers, localStorage
 * is the pragmatic choice — just don't paste user-supplied HTML into the DOM.
 */

interface AuthState {
  accessToken: string | null;
  refreshToken: string | null;
  sessionId: string | null;
  setTokens: (t: {
    accessToken: string;
    refreshToken: string;
    sessionId: string;
  }) => void;
  setAccessToken: (token: string) => void;
  clear: () => void;
  claims: () => AccessClaims | null;
}

export const useAuth = create<AuthState>()(
  persist(
    (set, get) => ({
      accessToken: null,
      refreshToken: null,
      sessionId: null,
      setTokens: ({ accessToken, refreshToken, sessionId }) =>
        set({ accessToken, refreshToken, sessionId }),
      setAccessToken: (accessToken) => set({ accessToken }),
      clear: () => set({ accessToken: null, refreshToken: null, sessionId: null }),
      claims: () => {
        const t = get().accessToken;
        return t ? decodeJwt<AccessClaims>(t) : null;
      },
    }),
    {
      name: 'sc.auth',
      storage: createJSONStorage(() => localStorage),
      partialize: (s) => ({
        accessToken: s.accessToken,
        refreshToken: s.refreshToken,
        sessionId: s.sessionId,
      }),
    },
  ),
);

// Plain getters used by the non-React API client (modules don't have hooks).
export function getAccessToken(): string | null {
  return useAuth.getState().accessToken;
}
export function getRefreshToken(): string | null {
  return useAuth.getState().refreshToken;
}
