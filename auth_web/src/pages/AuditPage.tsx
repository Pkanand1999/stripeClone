import { useAuditLog } from '@/hooks/useAccountApi';
import { Spinner } from '@/components/Spinner';
import { describeError } from '@/lib/errors';

export function AuditPage() {
  const { data, isLoading, isError, error } = useAuditLog(100);

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight">Activity log</h1>
        <p className="text-sm text-gray-500 mt-1">
          Sign-ins, MFA changes, and other security events on your account.
        </p>
      </header>

      <div className="card overflow-hidden">
        {isLoading && (
          <div className="p-6 flex items-center gap-3 text-sm text-gray-500">
            <Spinner /> Loading…
          </div>
        )}
        {isError && (
          <div className="p-6 text-sm text-red-600">{describeError(error)}</div>
        )}
        {data && data.length === 0 && (
          <div className="p-6 text-sm text-gray-500">No activity recorded yet.</div>
        )}
        {data && data.length > 0 && (
          <table className="min-w-full text-sm">
            <thead className="bg-gray-50">
              <tr>
                <th className="text-left font-medium px-5 py-3 text-gray-600">Event</th>
                <th className="text-left font-medium px-5 py-3 text-gray-600">IP</th>
                <th className="text-left font-medium px-5 py-3 text-gray-600">When</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {data.map((e) => (
                <tr key={e.id}>
                  <td className="px-5 py-3">
                    <code className="text-xs bg-gray-100 rounded px-1.5 py-0.5">
                      {e.type}
                    </code>
                  </td>
                  <td className="px-5 py-3 text-gray-600">{e.ip ?? '—'}</td>
                  <td className="px-5 py-3 text-gray-600">
                    {new Date(e.createdAt).toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
