import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import type {
  AuditEvent,
  DeviceRow,
  MfaStatusResponse,
  SessionRow,
} from '@/lib/types';
import { useAuth } from '@/store/auth';

export function useSessions() {
  const enabled = !!useAuth((s) => s.accessToken);
  return useQuery({
    queryKey: ['sessions'],
    enabled,
    queryFn: () =>
      apiFetch<{ sessions: SessionRow[] }>('/account/sessions').then((r) => r.sessions),
  });
}

export function useDevices() {
  const enabled = !!useAuth((s) => s.accessToken);
  return useQuery({
    queryKey: ['devices'],
    enabled,
    queryFn: () =>
      apiFetch<{ devices: DeviceRow[] }>('/account/devices').then((r) => r.devices),
  });
}

export function useRevokeDevice() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`/account/devices/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['devices'] }),
  });
}

export function useMfaStatus() {
  const enabled = !!useAuth((s) => s.accessToken);
  return useQuery({
    queryKey: ['mfa', 'status'],
    enabled,
    queryFn: () => apiFetch<MfaStatusResponse>('/account/mfa'),
  });
}

export function useAuditLog(limit = 50) {
  const enabled = !!useAuth((s) => s.accessToken);
  return useQuery({
    queryKey: ['audit', limit],
    enabled,
    queryFn: () =>
      apiFetch<{ events: AuditEvent[] }>(
        `/account/audit?limit=${encodeURIComponent(String(limit))}`,
      ).then((r) => r.events),
  });
}
