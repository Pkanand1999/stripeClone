/**
 * Shared response/request types, matching the auth_service controllers.
 * All field names are camelCase — the server already translates from snake_case.
 */

export interface TokenBundle {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
  refreshExpiresIn: number;
  sessionId: string;
}

export interface ChallengeFactor {
  id: string;
  type: 'TOTP' | 'SMS' | 'EMAIL' | 'WEBAUTHN';
  label: string;
}

export type LoginResponse =
  | ({ mfaRequired: false } & TokenBundle)
  | {
      mfaRequired: true;
      challengeToken: string;
      factors: ChallengeFactor[];
      expiresIn: number;
    };

export interface MfaEnrollStartResponse {
  factorId: string;
  otpauthUri: string;
  qrPngDataUrl: string;
  manualEntryKey: string;
}

export interface MfaEnrollVerifyResponse {
  recoveryCodes: string[];
}

export interface StepUpResponse {
  accessToken: string;
  expiresIn: number;
  stepUpExpiresAt: string;
}

export interface SessionRow {
  id: string;
  current: boolean;
  deviceId: string | null;
  ipCreated: string | null;
  userAgent: string | null;
  authLevel: 'LOW' | 'HIGH';
  createdAt: string;
  lastSeenAt: string | null;
}

export interface DeviceRow {
  id: string;
  label: string | null;
  ipCreated: string | null;
  trustedAt: string;
  expiresAt: string;
  lastSeenAt: string | null;
}

export interface MfaFactorRow {
  id: string;
  type: string;
  label: string;
  isPrimary: boolean;
  lastUsedAt: string | null;
  createdAt: string;
}

export interface MfaStatusResponse {
  enabled: boolean;
  factors: MfaFactorRow[];
  recoveryCodesRemaining: number;
}

export interface AuditEvent {
  id: string;
  type: string;
  ip?: string | null;
  userAgent?: string | null;
  createdAt: string;
  context?: Record<string, unknown>;
}

export type StepUpReason = 'PASSWORD_CHANGE' | 'MFA_DISABLE' | 'RECOVERY_REGEN';
