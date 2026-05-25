import { useState } from 'react';
import { useDevices, useRevokeDevice } from '@/hooks/useAccountApi';
import { Spinner } from '@/components/Spinner';
import { ConfirmDialog } from '@/components/ConfirmDialog';
import { useToast } from '@/components/Toast';
import { describeError } from '@/lib/errors';

export function DevicesPage() {
  const { data, isLoading, isError, error } = useDevices();
  const revoke = useRevokeDevice();
  const toast = useToast();
  const [revoking, setRevoking] = useState<string | null>(null);

  const onConfirmRevoke = () => {
    if (!revoking) return;
    revoke.mutate(revoking, {
      onSuccess: () => {
        toast.success('Device removed.');
        setRevoking(null);
      },
      onError: (e) => toast.error(describeError(e)),
    });
  };

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight">Trusted devices</h1>
        <p className="text-sm text-gray-500 mt-1">
          Devices that can skip two-factor for 30 days after sign-in.
        </p>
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
        {data?.map((d) => (
          <div key={d.id} className="p-5 flex items-start justify-between gap-4">
            <div className="min-w-0">
              <p className="font-medium">{d.label ?? 'Unnamed device'}</p>
              <p className="text-xs text-gray-500 mt-1">
                IP {d.ipCreated ?? '—'} · trusted{' '}
                {new Date(d.trustedAt).toLocaleDateString()} · expires{' '}
                {new Date(d.expiresAt).toLocaleDateString()}
              </p>
              {d.lastSeenAt && (
                <p className="text-xs text-gray-400">
                  Last seen {new Date(d.lastSeenAt).toLocaleString()}
                </p>
              )}
            </div>
            <button className="btn-secondary" onClick={() => setRevoking(d.id)}>
              Remove
            </button>
          </div>
        ))}
        {data && data.length === 0 && (
          <div className="p-6 text-sm text-gray-500">
            No trusted devices yet. Tick &quot;Trust this device&quot; on your next sign-in.
          </div>
        )}
      </div>

      <ConfirmDialog
        open={!!revoking}
        title="Remove trusted device?"
        message="This device will need to complete two-factor verification next time it signs in."
        confirmLabel="Remove device"
        destructive
        busy={revoke.isPending}
        onConfirm={onConfirmRevoke}
        onCancel={() => setRevoking(null)}
      />
    </div>
  );
}
