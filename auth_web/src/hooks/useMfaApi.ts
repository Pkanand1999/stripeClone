import { useMutation, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import { useAuth } from '@/store/auth';
import type {
  MfaEnrollStartResponse,
  MfaEnrollVerifyResponse,
  StepUpResponse,
  StepUpReason,
} from '@/lib/types';

// ----------------------- /mfa/totp/enroll ---------------------
export function useStartEnroll() {
  return useMutation({
    mutationFn: () =>
      apiFetch<MfaEnrollStartResponse>('/mfa/totp/enroll', { method: 'POST' }),
  });
}

// ----------------------- /mfa/totp/enroll/verify --------------
export function useVerifyEnroll() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { code: string }) =>
      apiFetch<MfaEnrollVerifyResponse>('/mfa/totp/enroll/verify', {
        method: 'POST',
        body,
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['mfa', 'status'] }),
  });
}

// ----------------------- DELETE /mfa --------------------------
export function useDisableMfa() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => apiFetch<void>('/mfa', { method: 'DELETE' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['mfa', 'status'] }),
  });
}

// ----------------------- /mfa/recovery-codes/regenerate -------
export function useRegenerateRecovery() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      apiFetch<MfaEnrollVerifyResponse>('/mfa/recovery-codes/regenerate', {
        method: 'POST',
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['mfa', 'status'] }),
  });
}

// ----------------------- /auth/step-up ------------------------
export function useStepUp() {
  const setAccessToken = useAuth((s) => s.setAccessToken);
  return useMutation({
    mutationFn: async (body: {
      factor: 'TOTP' | 'RECOVERY';
      code: string;
      stepUpFor?: StepUpReason;
    }) => {
      const res = await apiFetch<StepUpResponse>('/auth/step-up', {
        method: 'POST',
        body,
      });
      // Replace the LOW access token with the HIGH one we just received.
      setAccessToken(res.accessToken);
      return res;
    },
  });
}
