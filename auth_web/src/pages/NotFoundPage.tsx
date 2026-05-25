import { Link } from 'react-router-dom';

export function NotFoundPage() {
  return (
    <div className="min-h-full flex flex-col items-center justify-center text-center p-8">
      <p className="text-sm font-semibold text-brand-600">404</p>
      <h1 className="mt-2 text-3xl font-semibold">Page not found</h1>
      <p className="mt-2 text-sm text-gray-500">The page you were looking for doesn&apos;t exist.</p>
      <Link to="/" className="btn-primary mt-6">
        Go home
      </Link>
    </div>
  );
}
