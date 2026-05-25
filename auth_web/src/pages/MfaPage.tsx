/**
 * Two-factor authentication management screen.
 *
 * State machine:
 *   IDLE       — show current MFA status; offer enroll OR (disable + regenerate)
 *   ENROLL_QR  — server returned QR + secret; user scans
 *   ENROLL_OK  — first verify succeeded; show one-time recovery codes
 *
 * Disable and regenerate-recovery-codes both go through the step-up gate.
 */

import { useMemo, useState } from 'react';
import { useMfaStatus } from '@/hooks/useAccountApi';
import {
  useStartEnroll,
  useVerifyEnroll,
  useDisableMfa,
  useRegenerateRecovery,
} from '@/hooks/useMfaApi';
import { useStepUpGate } from '@/hooks/useStepUpGate';
import { StepUpModal } from '@/components/StepUpModal';
import { FormField } from '@/components/FormField';
import { ConfirmDialog } from '@/components/ConfirmDialog';
import { Spinner } from '@/components/Spinner';
import { useToast } from '@/components/Toast';
import { describeError } from '@/lib/errors';
import type { MfaEnrollStartResponse } from '@/lib/types';

type EnrollState =
  | { phase: 'IDLE' }
  | { phase: 'ENROLL_QR'; data: MfaEnrollStartResponse }
  | { phase: 'ENROLL_OK'; recoveryCodes: string[] };

export function MfaPage() {
  const status = useMfaStatus();
  const start = useStartEnroll();
  const verify = useVerifyEnroll();
  const disable = useDisableMfa();
  const regen = useRegenerateRecovery();
  const stepUp = useStepUpGate();
  const toast = useToast();

  const [state, setState] = useState<EnrollState>({ phase: 'IDLE' });
  const [code, setCode] = useState('');
  const [confirmingDisable, setConfirmingDisable] = useState(false);
  const [confirmingRegen, setConfirmingRegen] = useState(false);

  const isEnabled = status.data?.enabled ?? false;

  const beginEnroll = () => {
    start.mutate(undefined, {
      onSuccess: (data) => setState({ phase: 'ENROLL_QR', data }),
      onError: (e) => toast.error(describeError(e)),
    });
  };

  const submitEnrollCode = (e: React.FormEvent) => {
    e.preventDefault();
    verify.mutate(
      { code: code.trim() },
      {
        onSuccess: (res) => {
          setState({ phase: 'ENROLL_OK', recoveryCodes: res.recoveryCodes });
          setCode('');
          verify.reset();
          toast.success('Two-factor authentication enabled.');
        },
      },
    );
  };

  const onDisableConfirm = () => {
    setConfirmingDisable(false);
    void stepUp.request('MFA_DISABLE', () => {
      disable.mutate(undefined, {
        onSuccess: () => toast.success('Two-factor authentication disabled.'),
        onError: (e) => toast.error(describeError(e)),
      });
    });
  };

  const onRegenConfirm = () => {
    setConfirmingRegen(false);
    void stepUp.request('RECOVERY_REGEN', () => {
      regen.mutate(undefined, {
        onSuccess: (res) => {
          setState({ phase: 'ENROLL_OK', recoveryCodes: res.recoveryCodes });
          toast.success('Recovery codes regenerated.');
        },
        onError: (e) => toast.error(describeError(e)),
      });
    });
  };

  return (
    <div className="space-y-6 max-w-2xl">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight">Two-factor authentication</h1>
        <p className="text-sm text-gray-500 mt-1">
          Add a second layer of security using an authenticator app.
        </p>
      </header>

      {status.isLoading && (
        <div className="card p-6 flex items-center gap-3 text-sm text-gray-500">
          <Spinner /> Loading…
        </div>
      )}

      {status.isError && (
        <div className="card p-6 text-sm text-red-600">{describeError(status.error)}</div>
      )}

      {/* IDLE: show status + actions */}
      {status.data && state.phase === 'IDLE' && (
        <div className="card p-6 space-y-5">
          <div className="flex items-center justify-between">
            <div>
              <p className="font-medium">Status</p>
              <p className="text-sm text-gray-500">
                {isEnabled ? 'Enabled' : 'Not enabled'}
                {isEnabled && status.data.factors[0] && (
                  <span> · {status.data.factors[0].label}</span>
                )}
              </p>
            </div>
            {!isEnabled ? (
              <button className="btn-primary" onClick={beginEnroll} disabled={start.isPending}>
                {start.isPending ? 'Preparing…' : 'Enable 2FA'}
              </button>
            ) : (
              <button
                className="btn-danger"
                onClick={() => setConfirmingDisable(true)}
                disabled={disable.isPending}
              >
                Disable 2FA
              </button>
            )}
          </div>

          {isEnabled && (
            <div className="border-t border-gray-100 pt-5">
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-medium">Recovery codes</p>
                  <p className="text-sm text-gray-500">
                    {status.data.recoveryCodesRemaining} remaining
                  </p>
                </div>
                <button
                  className="btn-secondary"
                  onClick={() => setConfirmingRegen(true)}
                  disabled={regen.isPending}
                >
                  Regenerate
                </button>
              </div>
              {status.data.recoveryCodesRemaining <= 3 && (
                <p className="mt-3 text-sm text-amber-700">
                  You&apos;re running low on recovery codes. Regenerate now so you don&apos;t get
                  locked out if you lose your authenticator.
                </p>
              )}
            </div>
          )}
        </div>
      )}

      {/* ENROLL_QR: show QR + verify form */}
      {state.phase === 'ENROLL_QR' && (
        <div className="card p-6 space-y-5">
          <h2 className="font-medium">Scan with your authenticator app</h2>
          <div className="flex flex-col sm:flex-row items-start gap-6">
            <img
              src={state.data.qrPngDataUrl}
              alt="TOTP QR code"
              className="rounded-md border border-gray-200 w-44 h-44"
            />
            <div className="text-sm text-gray-600 space-y-3 flex-1">
              <p>
                Open Google Authenticator, 1Password, Authy or similar and scan the code.
              </p>
              <ManualKey value={state.data.manualEntryKey} />
            </div>
          </div>

          <form onSubmit={submitEnrollCode} className="space-y-3 border-t border-gray-100 pt-5">
            <FormField
              label="Enter the 6-digit code shown in your app"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              inputMode="numeric"
              pattern="[0-9]{6}"
              maxLength={6}
              autoFocus
              required
            />
            {verify.isError && (
              <p className="field-error">{describeError(verify.error)}</p>
            )}
            <div className="flex justify-end gap-2">
              <button
                type="button"
                className="btn-secondary"
                onClick={() => {
                  setState({ phase: 'IDLE' });
                  setCode('');
                  verify.reset();
                }}
                disabled={verify.isPending}
              >
                Cancel
              </button>
              <button type="submit" className="btn-primary" disabled={verify.isPending}>
                {verify.isPending ? 'Verifying…' : 'Verify and enable'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* ENROLL_OK: one-time recovery codes display */}
      {state.phase === 'ENROLL_OK' && (
        <RecoveryCodesPanel
          codes={state.recoveryCodes}
          onDone={() => setState({ phase: 'IDLE' })}
        />
      )}

      <ConfirmDialog
        open={confirmingDisable}
        title="Disable two-factor authentication?"
        message="Your account will be protected by password only. We strongly recommend keeping 2FA enabled."
        confirmLabel="Disable"
        destructive
        onConfirm={onDisableConfirm}
        onCancel={() => setConfirmingDisable(false)}
      />

      <ConfirmDialog
        open={confirmingRegen}
        title="Regenerate recovery codes?"
        message="Your existing recovery codes will stop working. Make sure you can save the new ones immediately."
        confirmLabel="Regenerate"
        onConfirm={onRegenConfirm}
        onCancel={() => setConfirmingRegen(false)}
      />

      <StepUpModal {...stepUp.modalProps} />
    </div>
  );
}

function ManualKey({ value }: { value: string }) {
  const toast = useToast();
  return (
    <div>
      <p className="text-xs text-gray-500 mb-1">Or enter this key manually:</p>
      <div className="flex items-center gap-2">
        <code className="flex-1 truncate rounded bg-gray-100 px-2 py-1 text-xs">{value}</code>
        <button
          type="button"
          className="btn-secondary text-xs px-2 py-1"
          onClick={async () => {
            await navigator.clipboard.writeText(value);
            toast.success('Key copied.');
          }}
        >
          Copy
        </button>
      </div>
    </div>
  );
}

function RecoveryCodesPanel({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const [acknowledged, setAcknowledged] = useState(false);
  const toast = useToast();

  const text = useMemo(
    () => ['StripeClone — recovery codes', '', ...codes].join('\n'),
    [codes],
  );

  const copyAll = async () => {
    await navigator.clipboard.writeText(text);
    toast.success('Codes copied.');
  };

  const download = () => {
    const blob = new Blob([text + '\n'], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'stripeclone-recovery-codes.txt';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="card p-6 space-y-4 border-amber-300 bg-amber-50">
      <div>
        <h2 className="font-medium text-amber-900">Save your recovery codes</h2>
        <p className="text-sm text-amber-800 mt-1">
          You&apos;ll only see these once. Use one to sign in if you lose access to your
          authenticator. Each code works only one time.
        </p>
      </div>

      <ul className="grid grid-cols-2 gap-2 font-mono text-sm bg-white rounded-md p-4 border border-amber-200">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>

      <div className="flex gap-2">
        <button className="btn-secondary" onClick={copyAll}>
          Copy all
        </button>
        <button className="btn-secondary" onClick={download}>
          Download .txt
        </button>
      </div>

      <label className="flex items-start gap-2 text-sm text-amber-900">
        <input
          type="checkbox"
          className="mt-0.5 rounded border-amber-400 text-brand-500 focus:ring-brand-500"
          checked={acknowledged}
          onChange={(e) => setAcknowledged(e.target.checked)}
        />
        I&apos;ve saved my recovery codes somewhere safe.
      </label>

      <div className="flex justify-end">
        <button className="btn-primary" disabled={!acknowledged} onClick={onDone}>
          Done
        </button>
      </div>
    </div>
  );
}
