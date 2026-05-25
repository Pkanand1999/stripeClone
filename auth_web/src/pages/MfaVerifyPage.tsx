import { useEffect, useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { AuthShell } from '@/components/AuthShell';
import { FormField } from '@/components/FormField';
import { useMfaVerify } from '@/hooks/useAuthApi';
import { useAuth } from '@/store/auth';
import { describeError, ApiError, ErrorCode } from '@/lib/errors';
import type { ChallengeFactor } from '@/lib/types';

interface LocState {
  challengeToken?: string;
  factors?: ChallengeFactor[];
}

export function MfaVerifyPage() {
  const loc = useLocation();
  const navigate = useNavigate();
  const state = (loc.state ?? {}) as LocState;

  const [factor, setFactor] = useState<'TOTP' | 'RECOVERY'>('TOTP');
  const [code, setCode] = useState('');
  const [trustDevice, setTrustDevice] = useState(false);

  const verify = useMfaVerify();
  const setTokens = useAuth((s) => s.setTokens);

  // If challenge expired or user invalidates session, bounce back to login.
  useEffect(() => {
    if (
      verify.error instanceof ApiError &&
      (verify.error.code === ErrorCode.MFA_CHALLENGE_EXPIRED ||
        verify.error.code === ErrorCode.MFA_TOO_MANY_ATTEMPTS)
    ) {
      const t = window.setTimeout(() => navigate('/login', { replace: true }), 1500);
      return () => window.clearTimeout(t);
    }
  }, [verify.error, navigate]);

  if (!state.challengeToken) {
    return <Navigate to="/login" replace />;
  }

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    verify.mutate(
      {
        challengeToken: state.challengeToken!,
        factor,
        code: code.trim(),
        trustDevice,
      },
      {
        onSuccess: (res) => {
          setTokens({
            accessToken: res.accessToken,
            refreshToken: res.refreshToken,
            sessionId: res.sessionId,
          });
          navigate('/app', { replace: true });
        },
      },
    );
  };

  return (
    <AuthShell
      title="Two-factor verification"
      subtitle={
        factor === 'TOTP'
          ? 'Enter the 6-digit code from your authenticator app.'
          : 'Enter one of your one-time recovery codes.'
      }
    >
      <form onSubmit={submit} noValidate className="space-y-4">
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
            Authenticator app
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

        <label className="flex items-center gap-2 text-sm text-gray-700">
          <input
            type="checkbox"
            className="rounded border-gray-300 text-brand-500 focus:ring-brand-500"
            checked={trustDevice}
            onChange={(e) => setTrustDevice(e.target.checked)}
          />
          Trust this device for 30 days
        </label>

        {verify.isError && (
          <p className="field-error">{describeError(verify.error)}</p>
        )}

        <button type="submit" className="btn-primary w-full" disabled={verify.isPending}>
          {verify.isPending ? 'Verifying…' : 'Verify and sign in'}
        </button>
      </form>
    </AuthShell>
  );
}
