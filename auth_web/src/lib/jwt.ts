/**
 * Tiny JWT helpers. We DO NOT verify signatures here — the server is the
 * authority on validity. The client just reads the payload to read the
 * exp/auth_level claims so the UI can preemptively refresh and decide
 * when to show the step-up modal.
 */

export interface AccessClaims {
  sub: string;
  sid: string;
  mfa_verified?: boolean;
  auth_level?: 'LOW' | 'HIGH';
  exp: number;
  iat: number;
  iss?: string;
  aud?: string;
}

function base64UrlDecode(input: string): string {
  const pad = input.length % 4;
  const padded = pad ? input + '='.repeat(4 - pad) : input;
  const b64 = padded.replace(/-/g, '+').replace(/_/g, '/');
  // atob → binary string → decodeURIComponent for UTF-8 safety.
  return decodeURIComponent(
    atob(b64)
      .split('')
      .map((c) => '%' + c.charCodeAt(0).toString(16).padStart(2, '0'))
      .join(''),
  );
}

export function decodeJwt<T = AccessClaims>(token: string): T | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    return JSON.parse(base64UrlDecode(parts[1])) as T;
  } catch {
    return null;
  }
}

/** Returns seconds until `exp`. Negative if already expired. */
export function secondsUntilExpiry(token: string): number {
  const claims = decodeJwt<AccessClaims>(token);
  if (!claims?.exp) return -1;
  return claims.exp - Math.floor(Date.now() / 1000);
}

export function isHighAuth(token: string | null | undefined): boolean {
  if (!token) return false;
  return decodeJwt<AccessClaims>(token)?.auth_level === 'HIGH';
}
