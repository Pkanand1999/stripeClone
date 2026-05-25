/**
 * Password strength checks used by signup / password-change screens.
 *
 * Note on layering: the BACKEND's policy is "12-256 chars" (see
 * auth.controller.js validators). These extra rules (upper/lower/digit/
 * special) are a FRONTEND-only stricter gate to nudge users toward strong
 * passwords. The server stays authoritative — if you weaken these rules
 * the server still rejects bad inputs. The reverse would not be safe.
 */

export interface PasswordChecks {
  length: boolean;
  upper: boolean;
  lower: boolean;
  number: boolean;
  special: boolean;
}

export function checkPassword(pw: string): PasswordChecks {
  return {
    length: pw.length >= 12,
    upper: /[A-Z]/.test(pw),
    lower: /[a-z]/.test(pw),
    number: /[0-9]/.test(pw),
    special: /[^A-Za-z0-9]/.test(pw),
  };
}

export function isPasswordValid(pw: string): boolean {
  const c = checkPassword(pw);
  return c.length && c.upper && c.lower && c.number && c.special;
}
