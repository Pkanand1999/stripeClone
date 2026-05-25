import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AuthShell } from '@/components/AuthShell';
import { FormField } from '@/components/FormField';
import { useLogin } from '@/hooks/useAuthApi';
import { useAuth } from '@/store/auth';
import { describeError, ApiError, ErrorCode } from '@/lib/errors';

export function LoginPage() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const login = useLogin();
  const setTokens = useAuth((s) => s.setTokens);
  const navigate = useNavigate();

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    login.mutate(
      { email: email.trim(), password },
      {
        onSuccess: (res) => {
          if (res.mfaRequired) {
            navigate('/mfa', {
              state: {
                challengeToken: res.challengeToken,
                factors: res.factors,
              },
            });
            return;
          }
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

  const fieldErrors = extractFieldErrors(login.error);

  return (
    <AuthShell
      title="Sign in to your account"
      footer={
        <>
          Don&apos;t have an account?{' '}
          <Link to="/register" className="text-brand-600 hover:underline">
            Create one
          </Link>
        </>
      }
    >
      <form onSubmit={submit} noValidate className="space-y-4">
        <FormField
          label="Email"
          type="email"
          autoComplete="email"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          error={fieldErrors.email}
        />
        <FormField
          label="Password"
          type="password"
          autoComplete="current-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          error={fieldErrors.password}
        />

        {login.isError && !Object.keys(fieldErrors).length && (
          <p className="field-error">{describeError(login.error)}</p>
        )}

        <button type="submit" className="btn-primary w-full" disabled={login.isPending}>
          {login.isPending ? 'Signing in…' : 'Sign in'}
        </button>
      </form>
    </AuthShell>
  );
}

/**
 * The server's VALIDATION_FAILED context carries express-validator's
 * `errors[]` array: each entry has `path` and `msg`. Flatten to field→msg.
 */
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
