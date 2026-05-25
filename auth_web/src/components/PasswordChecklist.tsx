import { checkPassword } from '@/lib/password';

interface Props {
  password: string;
}

/**
 * Live password-rule checklist. Each rule turns green with a check the
 * moment its condition is met. Stays neutral (gray dot) before that —
 * we don't show red X's because nobody likes being yelled at while typing.
 */
export function PasswordChecklist({ password }: Props) {
  const c = checkPassword(password);
  const rules: Array<{ ok: boolean; label: string }> = [
    { ok: c.length, label: 'At least 12 characters' },
    { ok: c.upper, label: 'One uppercase letter (A–Z)' },
    { ok: c.lower, label: 'One lowercase letter (a–z)' },
    { ok: c.number, label: 'One number (0–9)' },
    { ok: c.special, label: 'One special character (!@#…)' },
  ];

  return (
    <ul className="mt-2 space-y-1 text-xs" aria-label="Password requirements">
      {rules.map((r) => (
        <li
          key={r.label}
          className={
            'flex items-center gap-2 transition-colors ' +
            (r.ok ? 'text-emerald-600' : 'text-gray-500')
          }
        >
          <span
            className={
              'inline-flex h-4 w-4 items-center justify-center rounded-full text-[10px] font-bold ' +
              (r.ok
                ? 'bg-emerald-100 text-emerald-700'
                : 'bg-gray-100 text-gray-400')
            }
            aria-hidden="true"
          >
            {r.ok ? '✓' : '•'}
          </span>
          <span>{r.label}</span>
        </li>
      ))}
    </ul>
  );
}
