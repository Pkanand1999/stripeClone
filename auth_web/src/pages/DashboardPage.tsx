import { Link } from 'react-router-dom';
import { useMfaStatus } from '@/hooks/useAccountApi';
import { useAuth } from '@/store/auth';

export function DashboardPage() {
  const { data: mfa, isLoading } = useMfaStatus();
  const claims = useAuth((s) => s.claims());

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Welcome back</h1>
        <p className="text-sm text-gray-500 mt-1">
          Signed in {claims?.iat ? `since ${new Date(claims.iat * 1000).toLocaleString()}` : ''}.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <Stat
          label="MFA"
          value={isLoading ? '—' : mfa?.enabled ? 'Enabled' : 'Disabled'}
          tone={mfa?.enabled ? 'good' : 'warn'}
          link={{ to: '/app/mfa', label: 'Manage' }}
        />
        <Stat
          label="Recovery codes left"
          value={isLoading ? '—' : String(mfa?.recoveryCodesRemaining ?? 0)}
          tone={(mfa?.recoveryCodesRemaining ?? 10) <= 3 ? 'warn' : 'good'}
          link={{ to: '/app/mfa', label: 'Regenerate' }}
        />
        <Stat
          label="Sessions"
          value="View"
          tone="neutral"
          link={{ to: '/app/sessions', label: 'Open' }}
        />
      </div>

      {mfa && !mfa.enabled && (
        <div className="card p-5 border-amber-300 bg-amber-50">
          <h2 className="font-medium text-amber-900">Add two-factor authentication</h2>
          <p className="text-sm text-amber-800 mt-1">
            Protect your account from password leaks. Setup takes about a minute.
          </p>
          <Link to="/app/mfa" className="btn-primary mt-3 inline-flex">
            Set up 2FA
          </Link>
        </div>
      )}
    </div>
  );
}

function Stat({
  label,
  value,
  tone,
  link,
}: {
  label: string;
  value: string;
  tone: 'good' | 'warn' | 'neutral';
  link: { to: string; label: string };
}) {
  const toneClass =
    tone === 'good'
      ? 'text-emerald-700'
      : tone === 'warn'
        ? 'text-amber-700'
        : 'text-gray-900';
  return (
    <div className="card p-5">
      <p className="text-xs uppercase tracking-wide text-gray-500">{label}</p>
      <p className={'mt-2 text-2xl font-semibold ' + toneClass}>{value}</p>
      <Link
        to={link.to}
        className="mt-3 inline-block text-sm text-brand-600 hover:underline"
      >
        {link.label} →
      </Link>
    </div>
  );
}
