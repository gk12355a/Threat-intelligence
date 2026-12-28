import React from 'react';
import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { ErrorBoundary } from './components/ErrorBoundary';
import { ToastProvider } from './components/Toast';
import { AuthProvider } from './context/AuthContext';
import { Layout } from './components/Layout';
import { RequireAuth, RequireRole } from './components/RouteGuards';

import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';
import { DashboardPage } from './pages/DashboardPage';
import { LookupPage } from './pages/LookupPage';
import { IocListPage } from './pages/IocListPage';
import { IocDetailPage } from './pages/IocDetailPage';
import { ExtractorPage } from './pages/ExtractorPage';
import { BulkLookupPage } from './pages/BulkLookupPage';
import { BulkJobDetailPage } from './pages/BulkJobDetailPage';
import { HistoryPage } from './pages/HistoryPage';
import { EntitiesPage } from './pages/EntitiesPage';
import { CasesPage } from './pages/CasesPage';
import { CaseDetailPage } from './pages/CaseDetailPage';
import { WatchlistPage } from './pages/WatchlistPage';
import { NotificationsPage } from './pages/NotificationsPage';
import { ProfilePage } from './pages/ProfilePage';
import { ApiKeysPage } from './pages/ApiKeysPage';
import { AdminUsersPage } from './pages/AdminUsersPage';
import { AdminSourcesPage } from './pages/AdminSourcesPage';
import { AdminFeedsPage } from './pages/AdminFeedsPage';
import { AdminAlertsPage } from './pages/AdminAlertsPage';
import { AdminAuditLogsPage } from './pages/AdminAuditLogsPage';
import { NotFoundPage } from './pages/NotFoundPage';

export const App: React.FC = () => {
  return (
    <ErrorBoundary>
      <ToastProvider>
        <AuthProvider>
          <BrowserRouter>
            <Routes>
              <Route path="/login" element={<LoginPage />} />
              <Route path="/register" element={<RegisterPage />} />

              <Route
                element={
                  <RequireAuth>
                    <Layout />
                  </RequireAuth>
                }
              >
                <Route path="/" element={<DashboardPage />} />
                <Route path="/lookup" element={<LookupPage />} />
                <Route path="/iocs" element={<IocListPage />} />
                <Route path="/iocs/:id" element={<IocDetailPage />} />
                <Route path="/extractor" element={<ExtractorPage />} />
                <Route path="/bulk" element={<BulkLookupPage />} />
                <Route path="/bulk/:id" element={<BulkJobDetailPage />} />
                <Route path="/history" element={<HistoryPage />} />
                <Route path="/entities" element={<EntitiesPage />} />
                <Route path="/watchlist" element={<WatchlistPage />} />
                <Route path="/notifications" element={<NotificationsPage />} />
                <Route path="/profile" element={<ProfilePage />} />

                <Route
                  path="/api-keys"
                  element={
                    <RequireRole roles={['ANALYST', 'ADMIN']}>
                      <ApiKeysPage />
                    </RequireRole>
                  }
                />
                <Route
                  path="/cases"
                  element={
                    <RequireRole roles={['ANALYST', 'ADMIN']}>
                      <CasesPage />
                    </RequireRole>
                  }
                />
                <Route
                  path="/cases/:id"
                  element={
                    <RequireRole roles={['ANALYST', 'ADMIN']}>
                      <CaseDetailPage />
                    </RequireRole>
                  }
                />

                <Route
                  path="/admin/users"
                  element={
                    <RequireRole roles={['ADMIN']}>
                      <AdminUsersPage />
                    </RequireRole>
                  }
                />
                <Route
                  path="/admin/sources"
                  element={
                    <RequireRole roles={['ADMIN']}>
                      <AdminSourcesPage />
                    </RequireRole>
                  }
                />
                <Route
                  path="/admin/feeds"
                  element={
                    <RequireRole roles={['ADMIN']}>
                      <AdminFeedsPage />
                    </RequireRole>
                  }
                />
                <Route
                  path="/admin/alerts"
                  element={
                    <RequireRole roles={['ADMIN']}>
                      <AdminAlertsPage />
                    </RequireRole>
                  }
                />
                <Route
                  path="/admin/audit-logs"
                  element={
                    <RequireRole roles={['ADMIN']}>
                      <AdminAuditLogsPage />
                    </RequireRole>
                  }
                />

                <Route path="*" element={<NotFoundPage />} />
              </Route>
            </Routes>
          </BrowserRouter>
        </AuthProvider>
      </ToastProvider>
    </ErrorBoundary>
  );
};

export default App;
