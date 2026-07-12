import { useState, useEffect, useRef, useMemo, lazy, Suspense } from 'react';
import { BrowserRouter, Routes, Route, Navigate, useLocation } from 'react-router-dom';
import './index.css';
import './design/editorial.css';
import './design/dashboard.css';
import './design/primitives.css';

// Eagerly loaded (auth shell + landing).
import Sidebar from './components/Sidebar';
import LandingPage from './pages/LandingPage';
import LoginPage from './pages/LoginPage';
import RegisterPage from './pages/RegisterPage';
import ResetPasswordPage from './pages/ResetPasswordPage';

// Public marketing/legal pages — lazy so first paint stays small.
const PrivacyPage    = lazy(() => import('./pages/public/PrivacyPage'));
const TermsPage      = lazy(() => import('./pages/public/TermsPage'));
const SecurityPage   = lazy(() => import('./pages/public/SecurityPage'));
const DisclosurePage = lazy(() => import('./pages/public/DisclosurePage'));
const DocsPage       = lazy(() => import('./pages/public/DocsPage'));
const BenchmarksPage = lazy(() => import('./pages/public/BenchmarksPage'));
const StatusPage     = lazy(() => import('./pages/public/StatusPage'));
const RoadmapPage    = lazy(() => import('./pages/public/RoadmapPage'));

// Authenticated dashboard pages — lazy so anonymous landing visitors
// don't pull in recharts / d3 / three.js / framer for pages they can't reach.
const DashboardPage         = lazy(() => import('./pages/DashboardPage'));
const IncidentsPage         = lazy(() => import('./pages/IncidentsPage'));
const InvestigationPage     = lazy(() => import('./pages/InvestigationPage'));
const AttackGraphPage       = lazy(() => import('./pages/AttackGraphPage'));
const ThreatIntelPage       = lazy(() => import('./pages/ThreatIntelPage'));
const ResponsePage          = lazy(() => import('./pages/ResponsePage'));
const PlaybooksPage         = lazy(() => import('./pages/PlaybooksPage'));
const ApiKeysPage           = lazy(() => import('./pages/ApiKeysPage'));
const IntegrationGuidePage  = lazy(() => import('./pages/IntegrationGuidePage'));
const ApplicationsPage      = lazy(() => import('./pages/ApplicationsPage'));
const ApplicationDetailPage = lazy(() => import('./pages/ApplicationDetailPage'));
const AdminUsersPage        = lazy(() => import('./pages/AdminUsersPage'));
const NotificationsPage     = lazy(() => import('./pages/NotificationsPage'));
const AnomalyLabPage        = lazy(() => import('./pages/AnomalyLabPage'));
const CompliancePage        = lazy(() => import('./pages/CompliancePage'));
const PlaybookBuilderPage   = lazy(() => import('./pages/PlaybookBuilderPage'));
const ThreatHuntingPage     = lazy(() => import('./pages/ThreatHuntingPage'));
const EDRPage               = lazy(() => import('./pages/EDRPage'));
const AssetsPage            = lazy(() => import('./pages/AssetsPage'));
const CasesPage             = lazy(() => import('./pages/CasesPage'));
const CopilotPage           = lazy(() => import('./pages/CopilotPage'));
const DetectionLabPage      = lazy(() => import('./pages/DetectionLabPage'));
const AttackSurfacePage     = lazy(() => import('./pages/AttackSurfacePage'));
const SecurityTimelinePage  = lazy(() => import('./pages/SecurityTimelinePage'));

import { authMe, authLogout } from './api/client';

/* ─────────────────────────────────────────────────────────────────────
   Editorial top bar — live pulse pill, section-title breadcrumb, byline
   ───────────────────────────────────────────────────────────────────── */
const ROUTE_TITLES = {
  '/':                { section: 'Operations', title: 'Command Deck' },
  '/applications':    { section: 'Operations', title: 'Applications' },
  '/incidents':       { section: 'Operations', title: 'Incidents' },
  '/cases':           { section: 'Operations', title: 'Cases' },
  '/edr':             { section: 'Operations', title: 'Endpoint Detection' },
  '/assets':          { section: 'Operations', title: 'Assets' },
  '/attack-graph':    { section: 'Operations', title: 'Kill Chain' },
  '/threat-intel':    { section: 'Operations', title: 'Threat Intel' },
  '/hunting':         { section: 'Operations', title: 'Threat Hunt' },
  '/copilot':         { section: 'Operations', title: 'Security Copilot' },
  '/attack-surface':  { section: 'Operations', title: 'Attack Surface' },
  '/timeline':        { section: 'Operations', title: 'Timeline' },
  '/api-keys':        { section: 'Developer',  title: 'API Keys' },
  '/integration':     { section: 'Developer',  title: 'Integration' },
  '/notifications':   { section: 'Developer',  title: 'Notifications' },
  '/playbook-builder':{ section: 'Developer',  title: 'Playbook Builder' },
  '/response':        { section: 'Developer',  title: 'SOAR Response' },
  '/playbooks':       { section: 'Developer',  title: 'Playbooks' },
  '/detection-lab':   { section: 'Admin',      title: 'Detection Lab' },
  '/anomaly-lab':     { section: 'Admin',      title: 'Anomaly Lab' },
  '/compliance':      { section: 'Admin',      title: 'Compliance' },
  '/admin/users':     { section: 'Admin',      title: 'Users' },
};

function EditorialTopBar({ user, onLogout }) {
  const location = useLocation();
  const crumb = useMemo(() => {
    const exact = ROUTE_TITLES[location.pathname];
    if (exact) return exact;
    // Prefix matches for /:id-style routes.
    const match = Object.keys(ROUTE_TITLES)
      .filter(k => k !== '/' && location.pathname.startsWith(k))
      .sort((a, b) => b.length - a.length)[0];
    return match ? ROUTE_TITLES[match] : { section: 'TrustFlow', title: 'Dashboard' };
  }, [location.pathname]);

  const name = (user?.display_name || user?.email || 'Operator').toUpperCase();

  return (
    <div className="ed-topbar">
      <div className="ed-topbar-left">
        <span className="ed-topbar-live"><span className="dot" />LIVE</span>
        <div className="ed-topbar-crumb">
          <span className="ed-topbar-crumb-section">§ {crumb.section}</span>
          <span className="ed-topbar-crumb-sep">/</span>
          <span className="ed-topbar-crumb-current">{crumb.title}</span>
        </div>
      </div>
      <div className="ed-topbar-right">
        <span className="ed-topbar-byline">
          Filed by
          <span className="name">{name}</span>
          {user?.role === 'admin' && <span className="admin">ADMIN</span>}
        </span>
        <button className="ed-topbar-logout" onClick={onLogout}>Disconnect</button>
      </div>
    </div>
  );
}

function AdminOnly({ user, children }) {
  if (user?.role !== 'admin') {
    return (
      <div className="access-denied">
        <div className="access-denied-icon">🔒</div>
        <div className="access-denied-title">Access Denied</div>
        <div className="access-denied-text">
          This section requires administrator privileges. If you were just promoted,
          your session needs to refresh — try navigating away and back, or log out and back in.
        </div>
      </div>
    );
  }
  return children;
}

function UserRefresher({ onUser }) {
  const location = useLocation();
  const lastPathRef = useRef(null);
  useEffect(() => {
    if (!localStorage.getItem('tp_tokens')) return;
    if (lastPathRef.current === location.pathname) return;
    lastPathRef.current = location.pathname;
    authMe()
      .then((data) => { if (data?.user) onUser(data.user); })
      .catch(() => { /* ignore */ });
  }, [location.pathname, onUser]);
  return null;
}

// Fallback shown while a lazy chunk is loading.
function RouteFallback() {
  return (
    <div style={{
      minHeight: '60vh', display: 'flex', alignItems: 'center', justifyContent: 'center',
      flexDirection: 'column', gap: 16,
      color: 'var(--text-primary)',
    }}>
      <div className="spinner" />
      <div className="loading-text" style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
        Loading…
      </div>
    </div>
  );
}

function App() {
  const [authenticated, setAuthenticated] = useState(false);
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const tokens = localStorage.getItem('tp_tokens');
    if (tokens) {
      authMe()
        .then((data) => {
          setUser(data.user);
          setAuthenticated(true);
        })
        .catch(() => {
          localStorage.removeItem('tp_tokens');
          localStorage.removeItem('tp_user');
        })
        .finally(() => setLoading(false));
    } else {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const handler = () => {
      if (!localStorage.getItem('tp_tokens')) return;
      authMe().then((data) => { if (data?.user) setUser(data.user); }).catch(() => { /* ignore */ });
    };
    window.addEventListener('tp:role-may-have-changed', handler);
    return () => window.removeEventListener('tp:role-may-have-changed', handler);
  }, []);

  const handleLogin = (userData) => {
    setAuthenticated(true);
    setUser(userData);
  };

  const handleLogout = () => {
    const tokens = JSON.parse(localStorage.getItem('tp_tokens') || '{}');
    if (tokens.refresh_token) {
      authLogout(tokens.refresh_token).catch(() => { /* ignore */ });
    }
    localStorage.removeItem('tp_tokens');
    localStorage.removeItem('tp_user');
    setAuthenticated(false);
    setUser(null);
  };

  if (loading) {
    return (
      <div style={{
        height: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center',
        flexDirection: 'column', gap: 16,
        background: 'var(--bg-base)', color: 'var(--text-primary)',
      }}>
        <div className="spinner" />
        <div className="loading-text">Initializing TrustFlow...</div>
      </div>
    );
  }

  return (
    <BrowserRouter>
      {!authenticated ? (
        <Suspense fallback={<RouteFallback />}>
          <Routes>
            {/* Auth */}
            <Route path="/login" element={<LoginPage onLogin={handleLogin} />} />
            <Route path="/register" element={<RegisterPage onRegister={handleLogin} />} />
            <Route path="/reset-password" element={<ResetPasswordPage />} />

            {/* Public marketing/legal/docs pages */}
            <Route path="/privacy" element={<PrivacyPage />} />
            <Route path="/terms" element={<TermsPage />} />
            <Route path="/security" element={<SecurityPage />} />
            <Route path="/security/disclosure" element={<DisclosurePage />} />
            <Route path="/docs" element={<DocsPage />} />
            <Route path="/benchmarks" element={<BenchmarksPage />} />
            <Route path="/status" element={<StatusPage />} />
            <Route path="/roadmap" element={<RoadmapPage />} />

            {/* Landing (fallback for unknown) */}
            <Route path="/" element={<LandingPage />} />
            <Route path="*" element={<LandingPage />} />
          </Routes>
        </Suspense>
      ) : (
        <div className="app-layout">
        <UserRefresher onUser={setUser} />
        <Sidebar role={user?.role} />
        <main className="main-content">
          <EditorialTopBar user={user} onLogout={handleLogout} />

          <Suspense fallback={<RouteFallback />}>
            <Routes>
              <Route path="/" element={<DashboardPage />} />
              <Route path="/applications" element={<ApplicationsPage />} />
              <Route path="/applications/:id" element={<ApplicationDetailPage />} />
              <Route path="/incidents" element={<IncidentsPage />} />
              <Route path="/incidents/:id" element={<InvestigationPage />} />
              <Route path="/attack-graph" element={<AttackGraphPage />} />
              <Route path="/api-keys" element={<ApiKeysPage />} />
              <Route path="/integration" element={<IntegrationGuidePage />} />
              <Route path="/threat-intel" element={<ThreatIntelPage />} />
              <Route path="/hunting" element={<ThreatHuntingPage />} />
              <Route path="/notifications" element={<NotificationsPage />} />
              <Route path="/playbook-builder" element={<PlaybookBuilderPage />} />

              <Route path="/response"     element={<ResponsePage user={user} />} />
              <Route path="/playbooks"    element={<PlaybooksPage user={user} />} />

              <Route path="/anomaly-lab"  element={<AdminOnly user={user}><AnomalyLabPage /></AdminOnly>} />
              <Route path="/compliance"   element={<AdminOnly user={user}><CompliancePage /></AdminOnly>} />
              <Route path="/admin/users"  element={<AdminOnly user={user}><AdminUsersPage /></AdminOnly>} />

              <Route path="/edr"           element={<EDRPage />} />
              <Route path="/assets"        element={<AssetsPage />} />
              <Route path="/cases"         element={<CasesPage />} />
              <Route path="/copilot"       element={<CopilotPage />} />
              <Route path="/detection-lab" element={<AdminOnly user={user}><DetectionLabPage /></AdminOnly>} />
              <Route path="/attack-surface" element={<AttackSurfacePage />} />
              <Route path="/timeline"       element={<SecurityTimelinePage />} />

              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </Suspense>
        </main>
      </div>
      )}
    </BrowserRouter>
  );
}

export default App;
