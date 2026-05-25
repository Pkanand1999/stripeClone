import { useState } from 'react';
import { FormField } from '@/components/FormField';
import { StepUpModal } from '@/components/StepUpModal';
import { useChangePassword } from '@/hooks/useAuthApi';
import { useStepUpGate } from '@/hooks/useStepUpGate';
import { useToast } from '@/components/Toast';
import { ApiError, ErrorCode, describeError } from '@/lib/errors';

export function PasswordPage() {
  const [currentPassword, setCurrent] = useState('');
  const [newPassword, setNew] = useState('');
  const [confirm, setConfirm] = useState('');
  const [confirmError, setConfirmError] = useState<string | null>(null);

  const change = useChangePassword();
  const stepUp = useStepUpGate();
  const toast = useToast();

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    setConfirmError(null);
    if (newPassword !== confirm) {
      setConfirmError('Passwords do not match.');
      return;
    }
    void stepUp.request('PASSWORD_CHANGE', () => {
      change.mutate(
        { currentPassword, newPassword },
        {
          onSuccess: () => {
            toast.success('Password updated.');
            setCurrent('');
            setNew('');
            setConfirm('');
            change.reset();
          },
        },
      );
    });
  };

  const fieldErrors = extractFieldErrors(change.error);

  return (
    <div className="space-y-6 max-w-xl">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight">Change password</h1>
        <p className="text-sm text-gray-500 mt-1">
          You&apos;ll be asked to verify with your authenticator before the change takes effect.
        </p>
      </header>

      <form onSubmit={submit} noValidate className="card p-6 space-y-4">
        <FormField
          label="Current password"
          type="password"
          autoComplete="current-password"
          required
          value={currentPassword}
          onChange={(e) => setCurrent(e.target.value)}
          error={fieldErrors.currentPassword}
        />
        <FormField
          label="New password"
          type="password"
          autoComplete="new-password"
          minLength={12}
          required
          value={newPassword}
          onChange={(e) => setNew(e.target.value)}
          hint="At least 12 characters. Don't reuse a recent password."
          error={fieldErrors.newPassword}
        />
        <FormField
          label="Confirm new password"
          type="password"
          autoComplete="new-password"
          required
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          error={confirmError}
        />

        {change.isError && !Object.keys(fieldErrors).length && (
          <p className="field-error">{describeError(change.error)}</p>
        )}

        <div className="flex justify-end">
          <button type="submit" className="btn-primary" disabled={change.isPending}>
            {change.isPending ? 'Updating…' : 'Update password'}
          </button>
        </div>
      </form>

      <StepUpModal {...stepUp.modalProps} />
    </div>
  );
}

function extractFieldErrors(err: unknown): Record<string, string> {
  if (!(err instanceof ApiError)) return {};
  if (err.code !== ErrorCode.VALIDATION) return {};
  const list = (err.context.errors as Array<{ path?: string; msg?: string }>) ?? [];
  const out: Record<string, string> = {};
  for (const e of list) {
    if (e.path && !out[e.path]) out[e.path] = e.msg ?? 'Invalid';
  }
  return out;
}
