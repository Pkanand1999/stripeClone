/**
 * Step-up modal — used before any HIGH-auth operation.
 *
 * Usage pattern (see useStepUpGate):
 *   const stepUp = useStepUpGate();
 *   ...
 *   stepUp.request('PASSWORD_CHANGE', () => changePassword.mutate(form));
 *
 * The modal POSTs /auth/step-up; on success the access token in the store
 * is replaced with a HIGH one (5-min window) and the original action is
 * invoked.
 */

import { useState } from 'react';
import { Modal } from './Modal';
import { FormField } from './FormField';
import { useStepUp } from '@/hooks/useMfaApi';
import { describeError } from '@/lib/errors';
import type { StepUpReason } from '@/lib/types';

interface Props {
  open: boolean;
  reason: StepUpReason | null;
  onSuccess: () => void;
  onCancel: () => void;
}

export function StepUpModal({ open, reason, onSuccess, onCancel }: Props) {
  const [factor, setFactor] = useState<'TOTP' | 'RECOVERY'>('TOTP');
  const [code, setCode] = useState('');
  const stepUp = useStepUp();

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    stepUp.mutate(
      { factor, code: code.trim(), stepUpFor: reason ?? undefined },
      {
        onSuccess: () => {
          setCode('');
          onSuccess();
        },
      },
    );
  };

  return (
    <Modal
      open={open}
      title="Verify it's you"
      onClose={() => {
        if (!stepUp.isPending) {
          setCode('');
          stepUp.reset();
          onCancel();
        }
      }}
      dismissable={!stepUp.isPending}
    >
      <p className="text-sm text-gray-600 mb-4">
        For your security, enter your authenticator code (or a recovery code) to continue.
      </p>

      <form onSubmit={submit} className="space-y-4">
        <div className="flex gap-2 text-sm">
          <button
            type="button"
            className={
              'rounded-md px-3 py-1.5 border ' +
              (factor === 'TOTP'
                ? 'bg-brand-50 border-brand-500 text-brand-700'
                : 'bg-white border-gray-300 text-gray-700')
            }
            onClick={() => setFactor('TOTP')}
          >
            Authenticator code
          </button>
          <button
            type="button"
            className={
              'rounded-md px-3 py-1.5 border ' +
              (factor === 'RECOVERY'
                ? 'bg-brand-50 border-brand-500 text-brand-700'
                : 'bg-white border-gray-300 text-gray-700')
            }
            onClick={() => setFactor('RECOVERY')}
          >
            Recovery code
          </button>
        </div>

        <FormField
          label={factor === 'TOTP' ? '6-digit code' : 'Recovery code'}
          value={code}
          onChange={(e) => setCode(e.target.value)}
          autoFocus
          autoComplete="one-time-code"
          inputMode={factor === 'TOTP' ? 'numeric' : 'text'}
          pattern={factor === 'TOTP' ? '[0-9]{6}' : undefined}
          maxLength={factor === 'TOTP' ? 6 : 32}
          required
        />

        {stepUp.isError && (
          <p className="field-error">{describeError(stepUp.error)}</p>
        )}

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            className="btn-secondary"
            onClick={() => {
              if (!stepUp.isPending) {
                setCode('');
                stepUp.reset();
                onCancel();
              }
            }}
            disabled={stepUp.isPending}
          >
            Cancel
          </button>
          <button type="submit" className="btn-primary" disabled={stepUp.isPending}>
            {stepUp.isPending ? 'Verifying…' : 'Verify'}
          </button>
        </div>
      </form>
    </Modal>
  );
}
