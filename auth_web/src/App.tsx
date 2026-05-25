import { Navigate, Route, Routes } from 'react-router-dom';
import { AppShell } from './components/AppShell';
import { ProtectedRoute, PublicOnlyRoute } from './routes/ProtectedRoute';
import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';
import { MfaVerifyPage } from './pages/MfaVerifyPage';
import { DashboardPage } from './pages/DashboardPage';
import { SessionsPage } from './pages/SessionsPage';
import { DevicesPage } from './pages/DevicesPage';
import { MfaPage } from './pages/MfaPage';
import { PasswordPage } from './pages/PasswordPage';
import { AuditPage } from './pages/AuditPage';
import { NotFoundPage } from './pages/NotFoundPage';
import { useAutoRefresh } from './hooks/useAutoRefresh';

export default function App() {
  // Mounted once at app root — keeps the access token from going stale
  // while the user is reading a screen and not making API calls.
  useAutoRefresh();

  return (
    <Routes>
      <Route path="/" element={<Navigate to="/app" replace />} />

      <Route
        path="/login"
        element={
          <PublicOnlyRoute>
            <LoginPage />
          </PublicOnlyRoute>
        }
      />
      <Route
        path="/register"
        element={
          <PublicOnlyRoute>
            <RegisterPage />
          </PublicOnlyRoute>
        }
      />
      <Route path="/mfa" element={<MfaVerifyPage />} />

      <Route
        path="/app"
        element={
          <ProtectedRoute>
            <AppShell />
          </ProtectedRoute>
        }
      >
        <Route index element={<DashboardPage />} />
        <Route path="sessions" element={<SessionsPage />} />
        <Route path="devices" element={<DevicesPage />} />
        <Route path="mfa" element={<MfaPage />} />
        <Route path="password" element={<PasswordPage />} />
        <Route path="audit" element={<AuditPage />} />
      </Route>

      <Route path="*" element={<NotFoundPage />} />
    </Routes>
  );
}
