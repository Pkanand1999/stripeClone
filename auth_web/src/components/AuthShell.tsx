import { type ReactNode } from 'react';
import { Link } from 'react-router-dom';

interface Props {
  title: string;
  subtitle?: string;
  footer?: ReactNode;
  children: ReactNode;
}

export function AuthShell({ title, subtitle, footer, children }: Props) {
  return (
    <div className="min-h-full flex flex-col">
      <header className="px-6 py-4">
        <Link to="/" className="font-semibold text-brand-600">
          StripeClone
        </Link>
      </header>
      <main className="flex-1 flex items-start justify-center px-4 pt-12 pb-16">
        <div className="w-full max-w-md">
          <div className="card p-8">
            <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
            {subtitle && <p className="mt-2 text-sm text-gray-500">{subtitle}</p>}
            <div className="mt-6">{children}</div>
          </div>
          {footer && (
            <div className="mt-4 text-center text-sm text-gray-500">{footer}</div>
          )}
        </div>
      </main>
    </div>
  );
}
