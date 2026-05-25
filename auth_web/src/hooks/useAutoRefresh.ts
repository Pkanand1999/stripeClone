/**
 * Proactively refreshes the access token ~60 seconds before it expires.
 * Without this, the user's NEXT API call would fail with TOKEN_EXPIRED and
 * incur a refresh round-trip. With it, the renewal is silent and ahead of
 * any user action.
 *
 * Mounted once in App.tsx. Safe to keep mounted permanently — it no-ops
 * when there is no token.
 */

import { useEffect, useRef } from 'react';
import { useAuth } from '@/store/auth';
import { secondsUntilExpiry } from '@/lib/jwt';
import { useRefresh } from './useAuthApi';

const SKEW_SECONDS = 60;

export function useAutoRefresh() {
  const accessToken = useAuth((s) => s.accessToken);
  const refresh = useRefresh();
  const timer = useRef<number | null>(null);

  useEffect(() => {
    if (timer.current) {
      window.clearTimeout(timer.current);
      timer.current = null;
    }
    if (!accessToken) return;

    const ttl = secondsUntilExpiry(accessToken);
    // If we're already inside the skew window, refresh immediately.
    const wait = Math.max(1, ttl - SKEW_SECONDS) * 1000;
    timer.current = window.setTimeout(() => {
      refresh.mutate();
    }, wait);

    return () => {
      if (timer.current) window.clearTimeout(timer.current);
    };
    // We intentionally don't depend on `refresh` (mutation object identity churns).
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [accessToken]);
}
