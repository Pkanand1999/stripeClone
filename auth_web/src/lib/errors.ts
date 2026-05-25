/**
 * Error model that mirrors the auth_service contract:
 *   { error: { code, message, context }, requestId }
 *
 * Every fetch goes through apiFetch() and unsuccessful responses are
 * thrown as ApiError. UI code switches on `code`, never on `message`.
 */
export class ApiError extends Error {
  status: number;
  code: string;
  context: Record<string, unknown>;
  requestId?: string;

  constructor(opts: {
    status: number;
    code: string;
    message: string;
    context?: Record<string, unknown>;
    requestId?: string;
  }) {
    super(opts.message);
    this.name = 'ApiError';
    this.status = opts.status;
    this.code = opts.code;
    this.context = opts.context ?? {};
    this.requestId = opts.requestId;
  }
}

// Every code the auth_service can return. Keep in sync with utils/errors.js.
export const ErrorCode = {
  INTERNAL: 'INTERNAL_ERROR',
  VALIDATION: 'VALIDATION_FAILED',
  NOT_FOUND: 'NOT_FOUND',
  RATE_LIMITED: 'RATE_LIMITED',

  INVALID_CREDENTIALS: 'AUTH_INVALID_CREDENTIALS',
  ACCOUNT_LOCKED: 'AUTH_ACCOUNT_LOCKED',
  ACCOUNT_SUSPENDED: 'AUTH_ACCOUNT_SUSPENDED',
  EMAIL_TAKEN: 'AUTH_EMAIL_TAKEN',
  PASSWORD_REUSED: 'AUTH_PASSWORD_REUSED',
  PASSWORD_TOO_WEAK: 'AUTH_PASSWORD_TOO_WEAK',

  TOKEN_INVALID: 'AUTH_TOKEN_INVALID',
  TOKEN_EXPIRED: 'AUTH_TOKEN_EXPIRED',
  TOKEN_REVOKED: 'AUTH_TOKEN_REVOKED',
  SESSION_COMPROMISED: 'AUTH_SESSION_COMPROMISED',

  MFA_REQUIRED: 'MFA_REQUIRED',
  MFA_INVALID_CODE: 'MFA_INVALID_CODE',
  MFA_CHALLENGE_EXPIRED: 'MFA_CHALLENGE_EXPIRED',
  MFA_TOO_MANY_ATTEMPTS: 'MFA_TOO_MANY_ATTEMPTS',
  MFA_ALREADY_ENABLED: 'MFA_ALREADY_ENABLED',
  MFA_NOT_ENABLED: 'MFA_NOT_ENABLED',
  RECOVERY_CODE_INVALID: 'MFA_RECOVERY_CODE_INVALID',

  STEP_UP_REQUIRED: 'STEP_UP_REQUIRED',
  STEP_UP_EXPIRED: 'STEP_UP_EXPIRED',
} as const;

export type ErrorCodeValue = (typeof ErrorCode)[keyof typeof ErrorCode];

/**
 * Friendlier messages keyed by code. Falls back to the server message.
 * Centralized so we can ship i18n later without touching every screen.
 */
export function describeError(err: unknown): string {
  if (!(err instanceof ApiError)) {
    return err instanceof Error ? err.message : 'Something went wrong.';
  }
  switch (err.code) {
    case ErrorCode.INVALID_CREDENTIALS:
      return 'Invalid email or password.';
    case ErrorCode.ACCOUNT_LOCKED: {
      const until = err.context?.lockedUntil as string | undefined;
      return until
        ? `Account temporarily locked. Try again after ${new Date(until).toLocaleTimeString()}.`
        : 'Account temporarily locked. Try again later.';
    }
    case ErrorCode.ACCOUNT_SUSPENDED:
      return 'Account suspended. Contact support.';
    case ErrorCode.EMAIL_TAKEN:
      return 'An account with this email already exists.';
    case ErrorCode.PASSWORD_TOO_WEAK:
      return 'Password does not meet strength requirements.';
    case ErrorCode.PASSWORD_REUSED:
      return 'You have used this password recently. Choose a different one.';
    case ErrorCode.MFA_INVALID_CODE:
      return 'Invalid verification code.';
    case ErrorCode.MFA_CHALLENGE_EXPIRED:
      return 'Verification timed out. Please sign in again.';
    case ErrorCode.MFA_TOO_MANY_ATTEMPTS:
      return 'Too many incorrect codes. Please sign in again.';
    case ErrorCode.MFA_ALREADY_ENABLED:
      return 'Multi-factor authentication is already enabled.';
    case ErrorCode.MFA_NOT_ENABLED:
      return 'Multi-factor authentication is not enabled on this account.';
    case ErrorCode.RECOVERY_CODE_INVALID:
      return 'Recovery code is invalid or already used.';
    case ErrorCode.STEP_UP_REQUIRED:
    case ErrorCode.STEP_UP_EXPIRED:
      return 'Additional verification required.';
    case ErrorCode.RATE_LIMITED: {
      const retry = err.context?.retryAfterSeconds as number | undefined;
      return retry
        ? `Too many requests. Try again in ${retry}s.`
        : 'Too many requests. Try again shortly.';
    }
    case ErrorCode.VALIDATION:
      return 'Please correct the highlighted fields.';
    default:
      return err.message || 'Something went wrong.';
  }
}
