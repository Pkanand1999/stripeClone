import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AuthShell } from '@/components/AuthShell';
import { FormField } from '@/components/FormField';
import { PasswordChecklist } from '@/components/PasswordChecklist';
import { useRegister, useLogin } from '@/hooks/useAuthApi';
import { useAuth } from '@/store/auth';
import { ApiError, ErrorCode, describeError } from '@/lib/errors';
import { isPasswordValid } from '@/lib/password';
import { useToast } from '@/components/Toast';

export function RegisterPage() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [confirmError, setConfirmError] = useState<string | null>(null);

  const register = useRegister();
  const login = useLogin();
  const setTokens = useAuth((s) => s.setTokens);
  const navigate = useNavigate();
  const toast = useToast();

  const pwOk = isPasswordValid(password);
  const confirmOk = confirm.length > 0 && confirm === password;
  const emailOk = /\S+@\S+\.\S+/.test(email);
  const canSubmit = emailOk && pwOk && confirmOk && !register.isPending && !login.isPending;

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    setConfirmError(null);
    if (!pwOk) return;
    if (password !== confirm) {
      setConfirmError('Passwords do not match.');
      return;
    }

    register.mutate(
      { email: email.trim(), password },
      {
        onSuccess: () => {
          login.mutate(
            { email: email.trim(), password },
            {
              onSuccess: (res) => {
                if (!res.mfaRequired) {
                  setTokens({
                    accessToken: res.accessToken,
                    refreshToken: res.refreshToken,
                    sessionId: res.sessionId,
                  });
                  toast.success('Welcome to StripeClone.');
                  navigate('/app', { replace: true });
                } else {
                  navigate('/login', { replace: true });
                }
              },
              onError: () => navigate('/login', { replace: true }),
            },
          );
        },
      },
    );
  };

  const fieldErrors = extractFieldErrors(register.error);

  return (
    <AuthShell
      title="Create your account"
      footer={
        <>
          Already have an account?{' '}
          <Link to="/login" className="text-brand-600 hover:underline">
            Sign in
          </Link>
        </>
      }
    >
      <form onSubmit={submit} noValidate className="space-y-4">
        <FormField
          label="Email"
          type="email"
          required
          autoComplete="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          error={fieldErrors.email}
        />

        <div>
          <FormField
            label="Password"
            type="password"
            required
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            error={fieldErrors.password}
          />
          <PasswordChecklist password={password} />
        </div>

        <FormField
          label="Confirm password"
          type="password"
          required
          autoComplete="new-password"
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          error={confirmError}
        />

        {register.isError && !Object.keys(fieldErrors).length && (
          <p className="field-error">{describeError(register.error)}</p>
        )}

        <button type="submit" className="btn-primary w-full" disabled={!canSubmit}>
          {register.isPending || login.isPending ? 'Creating account…' : 'Create account'}
        </button>
      </form>
    </AuthShell>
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
