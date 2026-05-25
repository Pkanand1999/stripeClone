/**
 * useStepUpGate — single-callsite pattern for "do X, but first make sure
 * the session is HIGH".
 *
 *   const stepUp = useStepUpGate();
 *   <StepUpModal {...stepUp.modalProps} />
 *
 *   const onChangePassword = () =>
 *     stepUp.request('PASSWORD_CHANGE', () => mutation.mutate(form));
 *
 * Behavior:
 *   - If current token is HIGH and the auth_level claim hasn't expired,
 *     run the action immediately.
 *   - Otherwise open the step-up modal; on success, run the action.
 *   - Also catches STEP_UP_REQUIRED / STEP_UP_EXPIRED if the server still
 *     rejects (clock skew, race).
 */

import { useCallback, useState } from 'react';
import { useAuth } from '@/store/auth';
import { isHighAuth, decodeJwt } from '@/lib/jwt';
import { ApiError, ErrorCode } from '@/lib/errors';
import type { StepUpReason } from '@/lib/types';

interface Pending {
  reason: StepUpReason;
  action: () => Promise<unknown> | void;
}

export function useStepUpGate() {
  const [pending, setPending] = useState<Pending | null>(null);

  const isHighStillValid = useCallback(() => {
    const t = useAuth.getState().accessToken;
    if (!isHighAuth(t)) return false;
    const exp = decodeJwt(t!)?.exp ?? 0;
    // Treat <5s remaining as expired to avoid losing the race.
    return exp - Math.floor(Date.now() / 1000) > 5;
  }, []);

  const request = useCallback(
    async (reason: StepUpReason, action: () => Promise<unknown> | void) => {
      if (isHighStillValid()) {
        try {
          await action();
        } catch (e) {
          // Server says "still need step-up" → open modal.
          if (
            e instanceof ApiError &&
            (e.code === ErrorCode.STEP_UP_REQUIRED || e.code === ErrorCode.STEP_UP_EXPIRED)
          ) {
            setPending({ reason, action });
            return;
          }
          throw e;
        }
        return;
      }
      setPending({ reason, action });
    },
    [isHighStillValid],
  );

  const onSuccess = useCallback(() => {
    const p = pending;
    setPending(null);
    if (p) void p.action();
  }, [pending]);

  const onCancel = useCallback(() => setPending(null), []);

  return {
    request,
    modalProps: {
      open: !!pending,
      reason: pending?.reason ?? null,
      onSuccess,
      onCancel,
    },
  };
}
