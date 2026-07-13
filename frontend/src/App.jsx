import { useState, useEffect, useRef, useMemo, lazy, Suspense } from 'react';
import { BrowserRouter, Routes, Route, Navigate, useLocation } from 'react-router-dom';
import { Search, Bell, LogOut, ChevronRight } from 'lucide-react';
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
   TopBar — compact dark SOC bar with breadcrumb, search, notifications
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

const topBarStyles = {
  bar: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    padding: '0 24px',
    height: 52,
    background: 'var(--bg-surface, #0D1117)',
    borderBottom: '1px solid var(--border-dim, rgba(48,54,61,0.6))',
    fontFamily: "var(--font-body, 'Inter', system-ui, sans-serif)",
    flexShrink: 0,
  },
  left: {
    display: 'flex',
    alignItems: 'center',
    gap: 6,
  },
  section: {
    fontSize: '0.78rem',
    fontWeight: 500,
    color: 'var(--text-muted, #6E7681)',
  },
  sep: {
    color: 'var(--text-muted, #6E7681)',
    opacity: 0.4,
  },
  title: {
    fontSize: '0.82rem',
    fontWeight: 600,
    color: 'var(--text-primary, #E6EDF3)',
  },
  right: {
    display: 'flex',
    alignItems: 'center',
    gap: 8,
  },
  searchBtn: {
    display: 'flex',
    alignItems: 'center',
    gap: 8,
    padding: '5px 12px',
    background: 'var(--bg-hover, #1C2333)',
    border: '1px solid var(--border-dim, rgba(48,54,61,0.6))',
    borderRadius: 6,
    color: 'var(--text-muted, #6E7681)',
    fontSize: '0.75rem',
    cursor: 'pointer',
    fontFamily: 'inherit',
    transition: 'border-color 0.15s',
  },
  kbd: {
    fontSize: '0.65rem',
    padding: '1px 5px',
    borderRadius: 3,
    background: 'var(--bg-elevated, #161B22)',
    border: '1px solid var(--border-dim, rgba(48,54,61,0.6))',
    color: 'var(--text-muted, #6E7681)',
    fontFamily: "var(--font-mono, 'JetBrains Mono', monospace)",
  },
  iconBtn: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    width: 34,
    height: 34,
    borderRadius: 6,
    background: 'transparent',
    border: 'none',
    color: 'var(--text-secondary, #8B949E)',
    cursor: 'pointer',
    transition: 'background 0.15s, color 0.15s',
    position: 'relative',
  },
  notifDot: {
    position: 'absolute',
    top: 6,
    right: 6,
    width: 7,
    height: 7,
    borderRadius: '50%',
    background: 'var(--accent, #00D4FF)',
    border: '1.5px solid var(--bg-surface, #0D1117)',
  },
  avatar: {
    width: 30,
    height: 30,
    borderRadius: 6,
    background: 'linear-gradient(135deg, rgba(0,212,255,0.2), rgba(0,212,255,0.05))',
    border: '1px solid rgba(0,212,255,0.2)',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    fontSize: '0.7rem',
    fontWeight: 600,
    color: 'var(--accent, #00D4FF)',
    flexShrink: 0,
  },
  userName: {
    fontSize: '0.78rem',
    fontWeight: 500,
    color: 'var(--text-primary, #E6EDF3)',
    maxWidth: 120,
    overflow: 'hidden',
    textOverflow: 'ellipsis',
    whiteSpace: 'nowrap',
  },
  adminBadge: {
    fontSize: '0.6rem',
    fontWeight: 600,
    letterSpacing: '0.06em',
    padding: '1px 5px',
    borderRadius: 3,
    background: 'rgba(0,212,255,0.12)',
    color: 'var(--accent, #00D4FF)',
    border: '1px solid rgba(0,212,255,0.2)',
  },
  logoutBtn: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    width: 34,
    height: 34,
    borderRadius: 6,
    background: 'transparent',
    border: 'none',
    color: 'var(--text-muted, #6E7681)',
    cursor: 'pointer',
    transition: 'background 0.15s, color 0.15s',
  },
  divider: {
    width: 1,
    height: 24,
    background: 'var(--border-dim, rgba(48,54,61,0.6))',
    margin: '0 4px',
  },
};

function TopBar({ user, onLogout }) {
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

  const name = user?.display_name || user?.email || 'Operator';
  const initials = name.split(/[\s@]+/).slice(0, 2).map(s => s[0]?.toUpperCase() || '').join('');

  return (
    <div style={topBarStyles.bar} className="ed-topbar-wrapper">
      {/* Left — breadcrumb */}
      <div style={topBarStyles.left}>
        <span style={topBarStyles.section} className="ed-mono">{crumb.section}</span>
        <ChevronRight size={12} style={topBarStyles.sep} />
        <span style={{ ...topBarStyles.title, fontFamily: 'var(--ed-serif)', fontSize: '1.05rem', fontWeight: 650 }}>{crumb.title}</span>
      </div>

      {/* Center - Current Security Status indicator */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, background: 'rgba(74,93,79,0.06)', padding: '4px 12px', borderRadius: 100, border: '1px solid var(--border-accent)' }}>
        <span style={{ width: 6, height: 6, borderRadius: '50%', background: 'var(--accent-green, #059669)', display: 'inline-block' }} />
        <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--text-secondary)' }}>
          SECURE · 88 (A-)
        </span>
      </div>

      {/* Right — search, notifications, user, logout */}
      <div style={topBarStyles.right}>
        <button style={topBarStyles.searchBtn} title="Search (⌘K)">
          <Search size={13} />
          Search
          <kbd style={topBarStyles.kbd}>⌘K</kbd>
        </button>

        <button
          style={topBarStyles.iconBtn}
          title="Notifications"
          onMouseEnter={e => { e.currentTarget.style.background = 'var(--bg-hover, #1C2333)'; }}
          onMouseLeave={e => { e.currentTarget.style.background = 'transparent'; }}
        >
          <Bell size={16} />
          <span style={topBarStyles.notifDot} />
        </button>

        <div style={topBarStyles.divider} />

        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <div style={{
            ...topBarStyles.avatar,
            width: 30, height: 30, borderRadius: 6,
            background: 'var(--accent)', color: 'var(--bg-base)',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            fontSize: '0.75rem', fontWeight: 650
          }}>{initials}</div>
          <span style={topBarStyles.userName}>{name}</span>
          {user?.role === 'admin' && <span style={topBarStyles.adminBadge}>ADMIN</span>}
        </div>

        <button
          style={topBarStyles.logoutBtn}
          onClick={onLogout}
          title="Log out"
          onMouseEnter={e => { e.currentTarget.style.background = 'var(--bg-hover, #1C2333)'; e.currentTarget.style.color = '#f85149'; }}
          onMouseLeave={e => { e.currentTarget.style.background = 'transparent'; e.currentTarget.style.color = 'var(--text-muted, #6E7681)'; }}
        >
          <LogOut size={16} />
        </button>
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

/* Skeleton loader fallback shown while a lazy chunk is loading */
function RouteFallback() {
  const skeletonLine = (width, delay = 0) => ({
    height: 14,
    width,
    borderRadius: 6,
    background: 'var(--bg-hover, #1C2333)',
    animation: `skeleton-pulse 1.5s ease-in-out ${delay}s infinite`,
  });

  return (
    <div style={{
      minHeight: '60vh', display: 'flex', alignItems: 'center', justifyContent: 'center',
      flexDirection: 'column', padding: 40,
    }}>
      <style>{`
        @keyframes skeleton-pulse {
          0%, 100% { opacity: 0.4; }
          50% { opacity: 1; }
        }
      `}</style>
      <div style={{ width: '100%', maxWidth: 600, display: 'flex', flexDirection: 'column', gap: 16 }}>
        <div style={skeletonLine('40%', 0)} />
        <div style={skeletonLine('70%', 0.1)} />
        <div style={skeletonLine('55%', 0.2)} />
        <div style={{ height: 8 }} />
        <div style={{ display: 'flex', gap: 12 }}>
          <div style={{ ...skeletonLine('100%', 0.3), height: 100, borderRadius: 8 }} />
          <div style={{ ...skeletonLine('100%', 0.4), height: 100, borderRadius: 8 }} />
          <div style={{ ...skeletonLine('100%', 0.5), height: 100, borderRadius: 8 }} />
        </div>
        <div style={skeletonLine('60%', 0.6)} />
        <div style={skeletonLine('45%', 0.7)} />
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
          <TopBar user={user} onLogout={handleLogout} />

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
