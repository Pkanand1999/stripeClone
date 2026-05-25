/**
 * Mutations for the public + authenticated auth endpoints.
 * Queries live in `useAccountApi` to keep this file focused on writes.
 */

import { useMutation, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import { useAuth } from '@/store/auth';
import type { LoginResponse, TokenBundle } from '@/lib/types';

// ----------------------- /auth/register -----------------------
export function useRegister() {
  return useMutation({
    mutationFn: (body: { email: string; password: string }) =>
      apiFetch<{ userId: string }>('/auth/register', {
        method: 'POST',
        body,
        skipAuth: true,
      }),
  });
}

// ----------------------- /auth/login --------------------------
export function useLogin() {
  return useMutation({
    mutationFn: (body: { email: string; password: string }) =>
      apiFetch<LoginResponse>('/auth/login', {
        method: 'POST',
        body,
        skipAuth: true,
        withFingerprint: true,
      }),
  });
}

// ----------------------- /auth/mfa/verify ---------------------
export function useMfaVerify() {
  return useMutation({
    mutationFn: (body: {
      challengeToken: string;
      factor: 'TOTP' | 'RECOVERY';
      code: string;
      trustDevice?: boolean;
    }) =>
      apiFetch<TokenBundle>('/auth/mfa/verify', {
        method: 'POST',
        body,
        skipAuth: true,
        withFingerprint: true,
      }),
  });
}

// ----------------------- /auth/refresh ------------------------
// Manual refresh is handled inside apiFetch's single-flight; the only
// callers who need a hook are debug screens. We still expose it.
export function useRefresh() {
  const setTokens = useAuth((s) => s.setTokens);
  return useMutation({
    mutationFn: async () => {
      const refreshToken = useAuth.getState().refreshToken;
      if (!refreshToken) throw new Error('No refresh token');
      const res = await apiFetch<TokenBundle>('/auth/refresh', {
        method: 'POST',
        body: { refreshToken },
        skipAuth: true,
        skipRefresh: true,
      });
      setTokens(res);
      return res;
    },
  });
}

// ----------------------- /auth/logout -------------------------
export function useLogout() {
  const clear = useAuth((s) => s.clear);
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => apiFetch<void>('/auth/logout', { method: 'POST' }),
    onSettled: () => {
      clear();
      qc.clear();
    },
  });
}

// ----------------------- /auth/logout-all ---------------------
export function useLogoutAll() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => apiFetch<void>('/auth/logout-all', { method: 'POST' }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['sessions'] });
    },
  });
}

// ----------------------- /auth/password -----------------------
export function useChangePassword() {
  return useMutation({
    mutationFn: (body: { currentPassword: string; newPassword: string }) =>
      apiFetch<void>('/auth/password', { method: 'POST', body }),
  });
}
