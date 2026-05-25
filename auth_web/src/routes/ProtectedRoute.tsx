import { Navigate, useLocation } from 'react-router-dom';
import { type ReactNode } from 'react';
import { useAuth } from '@/store/auth';

/**
 * Gate authenticated routes. If there's no access token in the store, send
 * the user to /login while remembering where they were headed so we can
 * bounce back after sign-in.
 *
 * We DON'T verify the token here — it might already be expired. The API
 * client will refresh it on the first 401. If both access AND refresh are
 * gone, the call fails and apiFetch's forceLogout() takes over.
 */
export function ProtectedRoute({ children }: { children: ReactNode }) {
  const accessToken = useAuth((s) => s.accessToken);
  const refreshToken = useAuth((s) => s.refreshToken);
  const loc = useLocation();

  if (!accessToken && !refreshToken) {
    return <Navigate to="/login" replace state={{ from: loc.pathname }} />;
  }
  return <>{children}</>;
}

/** The opposite — if already signed in, skip login/register entirely. */
export function PublicOnlyRoute({ children }: { children: ReactNode }) {
  const accessToken = useAuth((s) => s.accessToken);
  if (accessToken) return <Navigate to="/app" replace />;
  return <>{children}</>;
}
