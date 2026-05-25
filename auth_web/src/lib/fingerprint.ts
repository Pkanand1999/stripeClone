/**
 * A *lightweight* device-fingerprint hash for the X-Device-Fingerprint header.
 *
 * For production, swap this for FingerprintJS (open-source) or the commercial
 * FPJS Pro. The auth_service does NOT trust this value on its own — it's
 * combined with a server-issued trust cookie. So a weak FP is acceptable; a
 * missing one just disables the "remember this device" skip-MFA optimization.
 */

const KEY = 'sc.fp';

function randomHex(bytes: number): string {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function getDeviceFingerprint(): string {
  const existing = localStorage.getItem(KEY);
  if (existing) return existing;
  // 32-byte hex (~256 bits) random tag stored once per browser profile.
  const fp = randomHex(32);
  localStorage.setItem(KEY, fp);
  return fp;
}
