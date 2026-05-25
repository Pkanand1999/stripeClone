import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom';
import { useAuth } from '@/store/auth';
import { useLogout } from '@/hooks/useAuthApi';
import { useToast } from './Toast';
import { describeError } from '@/lib/errors';

const navItems = [
  { to: '/app', label: 'Dashboard', end: true },
  { to: '/app/sessions', label: 'Sessions' },
  { to: '/app/mfa', label: 'Two-factor' },
  { to: '/app/devices', label: 'Devices' },
  { to: '/app/password', label: 'Password' },
  { to: '/app/audit', label: 'Activity' },
];

export function AppShell() {
  const claims = useAuth((s) => s.claims());
  const logout = useLogout();
  const navigate = useNavigate();
  const toast = useToast();

  const onLogout = () => {
    logout.mutate(undefined, {
      onSettled: () => navigate('/login', { replace: true }),
      onError: (e) => toast.error(describeError(e)),
    });
  };

  return (
    <div className="min-h-full">
      <header className="bg-white border-b border-gray-200">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 h-14 flex items-center justify-between">
          <Link to="/app" className="font-semibold text-brand-600">
            StripeClone
          </Link>
          <div className="flex items-center gap-4 text-sm">
            <span className="text-gray-500 hidden sm:inline">
              {claims?.sub ? `User ${claims.sub.slice(0, 8)}…` : 'Signed in'}
              {claims?.auth_level === 'HIGH' && (
                <span className="ml-2 inline-flex items-center rounded-full bg-emerald-100 px-2 py-0.5 text-xs font-medium text-emerald-700">
                  HIGH
                </span>
              )}
            </span>
            <button className="btn-secondary" onClick={onLogout} disabled={logout.isPending}>
              Sign out
            </button>
          </div>
        </div>
        <nav className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8">
          <ul className="flex gap-6 text-sm">
            {navItems.map((item) => (
              <li key={item.to}>
                <NavLink
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) =>
                    'inline-block py-3 border-b-2 -mb-px transition ' +
                    (isActive
                      ? 'border-brand-500 text-brand-600 font-medium'
                      : 'border-transparent text-gray-500 hover:text-gray-900')
                  }
                >
                  {item.label}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>
      </header>

      <main className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-8">
        <Outlet />
      </main>
    </div>
  );
}
