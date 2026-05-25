import { useState } from 'react';
import { useSessions } from '@/hooks/useAccountApi';
import { useLogoutAll } from '@/hooks/useAuthApi';
import { ConfirmDialog } from '@/components/ConfirmDialog';
import { Spinner } from '@/components/Spinner';
import { useToast } from '@/components/Toast';
import { describeError } from '@/lib/errors';

export function SessionsPage() {
  const { data, isLoading, isError, error } = useSessions();
  const logoutAll = useLogoutAll();
  const toast = useToast();
  const [confirmOpen, setConfirmOpen] = useState(false);

  const onConfirmLogoutAll = () => {
    logoutAll.mutate(undefined, {
      onSuccess: () => {
        toast.success('Other sessions signed out.');
        setConfirmOpen(false);
      },
      onError: (e) => toast.error(describeError(e)),
    });
  };

  return (
    <div className="space-y-6">
      <header className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Active sessions</h1>
          <p className="text-sm text-gray-500 mt-1">
            Devices currently signed in to your account.
          </p>
        </div>
        <button
          className="btn-danger"
          onClick={() => setConfirmOpen(true)}
          disabled={!data || data.length <= 1}
        >
          Sign out other sessions
        </button>
      </header>

      <div className="card divide-y divide-gray-100">
        {isLoading && (
          <div className="p-6 flex items-center gap-3 text-sm text-gray-500">
            <Spinner /> Loading…
          </div>
        )}
        {isError && (
          <div className="p-6 text-sm text-red-600">{describeError(error)}</div>
        )}
        {data?.map((s) => (
          <div key={s.id} className="p-5 flex items-start justify-between gap-4">
            <div className="min-w-0">
              <p className="font-medium truncate">
                {s.userAgent ?? 'Unknown device'}
                {s.current && (
                  <span className="ml-2 inline-flex items-center rounded-full bg-emerald-100 px-2 py-0.5 text-xs font-medium text-emerald-700">
                    This device
                  </span>
                )}
              </p>
              <p className="text-xs text-gray-500 mt-1">
                IP {s.ipCreated ?? '—'} · auth {s.authLevel} · started{' '}
                {new Date(s.createdAt).toLocaleString()}
              </p>
              {s.lastSeenAt && (
                <p className="text-xs text-gray-400">
                  Last seen {new Date(s.lastSeenAt).toLocaleString()}
                </p>
              )}
            </div>
          </div>
        ))}
        {data && data.length === 0 && (
          <div className="p-6 text-sm text-gray-500">No active sessions.</div>
        )}
      </div>

      <ConfirmDialog
        open={confirmOpen}
        title="Sign out other sessions?"
        message="This will end all sessions except this device. Anyone signed in elsewhere will need to log in again."
        confirmLabel="Sign them out"
        destructive
        busy={logoutAll.isPending}
        onConfirm={onConfirmLogoutAll}
        onCancel={() => setConfirmOpen(false)}
      />
    </div>
  );
}
