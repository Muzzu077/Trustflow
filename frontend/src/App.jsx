import { useState, useEffect, useRef, useMemo, lazy, Suspense } from 'react';
import { createPortal } from 'react-dom';
import { BrowserRouter, Routes, Route, useLocation, useNavigate } from 'react-router-dom';
import { Search, Bell, LogOut, ChevronRight, Settings, Users, Sun, Moon, AlertTriangle } from 'lucide-react';
import './index.css';
import './design/editorial.css';
import './design/dashboard.css';
import './design/primitives.css';

import Sidebar from './components/Sidebar';
import ErrorBoundary from './components/ErrorBoundary';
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

// Authenticated dashboard pages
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
const SettingsPage          = lazy(() => import('./pages/SettingsPage'));
const EDRPage               = lazy(() => import('./pages/EDRPage'));
const AssetsPage            = lazy(() => import('./pages/AssetsPage'));
const CasesPage             = lazy(() => import('./pages/CasesPage'));
const CopilotPage           = lazy(() => import('./pages/CopilotPage'));
const DetectionLabPage      = lazy(() => import('./pages/DetectionLabPage'));
const AttackSurfacePage     = lazy(() => import('./pages/AttackSurfacePage'));
const SecurityTimelinePage  = lazy(() => import('./pages/SecurityTimelinePage'));

import { authMe, authLogout, fetchStats, fetchIncidents } from './api/client';

const ROUTE_TITLES = {
  '/':                 { section: 'Operations', title: 'Command Deck' },
  '/applications':     { section: 'Operations', title: 'Applications' },
  '/incidents':        { section: 'Operations', title: 'Incidents' },
  '/cases':            { section: 'Operations', title: 'Cases' },
  '/edr':              { section: 'Operations', title: 'Endpoint Detection' },
  '/assets':           { section: 'Operations', title: 'Assets' },
  '/attack-graph':     { section: 'Operations', title: 'Kill Chain' },
  '/threat-intel':     { section: 'Operations', title: 'Threat Intel' },
  '/hunting':          { section: 'Operations', title: 'Threat Hunt' },
  '/copilot':          { section: 'Operations', title: 'Security Copilot' },
  '/attack-surface':   { section: 'Operations', title: 'Attack Surface' },
  '/timeline':         { section: 'Operations', title: 'Timeline' },
  '/api-keys':         { section: 'Developer',  title: 'API Keys' },
  '/integration':      { section: 'Developer',  title: 'Integration' },
  '/notifications':    { section: 'Developer',  title: 'Notifications' },
  '/playbook-builder': { section: 'Developer',  title: 'Playbook Builder' },
  '/response':         { section: 'Developer',  title: 'SOAR Response' },
  '/playbooks':        { section: 'Developer',  title: 'Playbooks' },
  '/detection-lab':    { section: 'Admin',      title: 'Detection Lab' },
  '/anomaly-lab':      { section: 'Admin',      title: 'Anomaly Lab' },
  '/compliance':       { section: 'Admin',      title: 'Compliance' },
  '/admin/users':      { section: 'Admin',      title: 'Users' },
  '/settings':         { section: 'System',     title: 'Settings' },
};

function TopBar({ user, onLogout, theme, onToggleTheme }) {
  const location = useLocation();
  const navigate = useNavigate();
  const [securityScore, setSecurityScore] = useState(null);
  const [openIncidents, setOpenIncidents] = useState([]);

  const [profileOpen, setProfileOpen] = useState(false);
  const [dropdownPos, setDropdownPos] = useState({ top: 0, left: 0 });
  const [notifOpen, setNotifOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');

  const profileRef = useRef();
  const notifRef = useRef();

  const commandItems = useMemo(() => [
    { label: 'Go to Command Deck', path: '/', cat: 'Navigation' },
    { label: 'Go to Incidents List', path: '/incidents', cat: 'Navigation' },
    { label: 'Go to Attack Surface Scan', path: '/attack-surface', cat: 'Navigation' },
    { label: 'Go to Unified Timeline', path: '/timeline', cat: 'Navigation' },
    { label: 'Go to Threat Intelligence', path: '/threat-intel', cat: 'Navigation' },
    { label: 'Go to Security Copilot', path: '/copilot', cat: 'Navigation' },
    { label: 'Open Account Settings', path: '/settings', cat: 'System' },
    { label: 'Open Notification Preferences', path: '/notifications', cat: 'System' },
  ], []);

  // Poll summary stats & open incidents every 30s (never on every route click; paused when hidden)
  useEffect(() => {
    let mounted = true;
    const loadSummary = () => {
      if (document.hidden) return;
      fetchStats()
        .then(res => {
          if (!mounted || !res) return;
          if (typeof res.avg_risk === 'number') {
            setSecurityScore(Math.max(0, Math.min(100, 100 - Math.round(res.avg_risk))));
          } else {
            setSecurityScore(null);
          }
        })
        .catch(() => {});

      fetchIncidents('OPEN')
        .then(res => {
          if (!mounted) return;
          setOpenIncidents(Array.isArray(res?.data) ? res.data.slice(0, 5) : []);
        })
        .catch(() => {});
    };

    loadSummary();
    const timer = setInterval(loadSummary, 30000);
    return () => {
      mounted = false;
      clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    const clickHandler = (e) => {
      if (profileRef.current && !profileRef.current.contains(e.target) && !e.target.closest?.('[data-profile-dropdown]')) {
        setProfileOpen(false);
      }
      if (notifRef.current && !notifRef.current.contains(e.target)) {
        setNotifOpen(false);
      }
    };
    document.addEventListener('mousedown', clickHandler);
    return () => document.removeEventListener('mousedown', clickHandler);
  }, []);

  useEffect(() => {
    const handleKeyDown = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        setSearchOpen(prev => !prev);
      }
      if (e.key === 'Escape') setSearchOpen(false);
    };
    const handleOpenSearch = () => setSearchOpen(true);
    window.addEventListener('keydown', handleKeyDown);
    window.addEventListener('tf:open-search', handleOpenSearch);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('tf:open-search', handleOpenSearch);
    };
  }, []);

  const crumb = useMemo(() => {
    const exact = ROUTE_TITLES[location.pathname];
    if (exact) return exact;
    const match = Object.keys(ROUTE_TITLES)
      .filter(k => k !== '/' && location.pathname.startsWith(k))
      .sort((a, b) => b.length - a.length)[0];
    return match ? ROUTE_TITLES[match] : { section: 'TrustFlow', title: 'Console' };
  }, [location.pathname]);

  const securityGrade = useMemo(() => {
    if (securityScore === null) return null;
    if (securityScore >= 97) return 'A+';
    if (securityScore >= 93) return 'A';
    if (securityScore >= 88) return 'A-';
    if (securityScore >= 82) return 'B+';
    if (securityScore >= 75) return 'B';
    if (securityScore >= 60) return 'C';
    return 'D';
  }, [securityScore]);

  const name = user?.display_name || user?.email || 'Operator';
  const initials = name.split(/[\s@]+/).filter(Boolean).slice(0, 2).map(s => s[0]?.toUpperCase() || '').join('') || 'OP';
  const filteredCommands = commandItems.filter(item =>
    item.label.toLowerCase().includes(searchQuery.toLowerCase())
  );

  return (
    <div
      className="ed-topbar-wrapper"
      style={{
        position: 'sticky',
        top: 0,
        zIndex: 50,
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        padding: '0 24px',
        height: 56,
        background: 'var(--topbar-bg, var(--bg-surface))',
        backdropFilter: 'blur(16px)',
        borderBottom: '1px solid var(--border-dim)',
        marginBottom: 24,
      }}
    >
      {/* Left — breadcrumb */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.62rem', letterSpacing: '0.2em', color: 'var(--text-faint)', textTransform: 'uppercase' }}>
            {crumb.section}
          </span>
          <ChevronRight size={12} style={{ color: 'var(--text-faint)' }} />
          <span style={{ fontFamily: 'var(--font-display)', fontSize: '1.05rem', fontWeight: 600, color: 'var(--text-primary)' }}>
            {crumb.title}
          </span>
        </div>

        <span style={{
          padding: '3px 10px',
          borderRadius: 100,
          background: 'var(--bg-elevated)',
          border: '1px solid var(--border-dim)',
          fontSize: '0.66rem',
          fontFamily: 'var(--font-mono)',
          color: 'var(--text-muted)',
          textTransform: 'uppercase',
          letterSpacing: '0.08em',
        }}>
          {user?.role || 'user'}
        </span>
      </div>

      {/* Center — real security score only when data exists */}
      {securityScore !== null && (
        <div style={{
          display: 'flex',
          alignItems: 'center',
          gap: 8,
          background: 'var(--bg-elevated)',
          padding: '5px 12px',
          borderRadius: 100,
          border: '1px solid var(--border-dim)',
        }}>
          <span style={{
            width: 6,
            height: 6,
            borderRadius: '50%',
            background: securityScore >= 80 ? 'var(--accent-green)' : securityScore >= 60 ? 'var(--accent-amber)' : 'var(--accent-red)',
            display: 'inline-block',
          }} />
          <span style={{ fontSize: '0.68rem', fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--text-secondary)', letterSpacing: '0.06em' }}>
            POSTURE: {securityScore} ({securityGrade})
          </span>
        </div>
      )}

      {/* Right — search, theme toggle, open-incident bell, profile */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
        <button
          type="button"
          onClick={() => setSearchOpen(true)}
          title="Search (⌘K)"
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 6,
            padding: '5px 10px',
            background: 'var(--bg-elevated)',
            border: '1px solid var(--border-mid)',
            borderRadius: 6,
            fontSize: '0.76rem',
            color: 'var(--text-muted)',
            cursor: 'pointer',
          }}
        >
          <Search size={13} />
          <span>Search</span>
          <kbd style={{
            fontSize: '0.6rem',
            padding: '1px 5px',
            background: 'var(--bg-hover)',
            border: '1px solid var(--border-dim)',
            borderRadius: 4,
            marginLeft: 4,
          }}>⌘K</kbd>
        </button>

        <button
          type="button"
          onClick={onToggleTheme}
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          title={theme === 'dark' ? 'Light Mode' : 'Dark Mode'}
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            width: 32,
            height: 32,
            borderRadius: 6,
            background: 'var(--bg-elevated)',
            border: '1px solid var(--border-dim)',
            color: 'var(--text-secondary)',
            cursor: 'pointer',
          }}
        >
          {theme === 'dark' ? <Sun size={14} /> : <Moon size={14} />}
        </button>

        {/* Real Open-Incident Alerts */}
        <div ref={notifRef} style={{ position: 'relative' }}>
          <button
            type="button"
            onClick={() => setNotifOpen(!notifOpen)}
            title="Open Incidents"
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              width: 32,
              height: 32,
              borderRadius: 6,
              background: 'transparent',
              border: '1px solid transparent',
              cursor: 'pointer',
              color: 'var(--text-secondary)',
              position: 'relative',
            }}
          >
            <Bell size={16} />
            {openIncidents.length > 0 && (
              <span style={{
                position: 'absolute',
                top: 4,
                right: 4,
                width: 7,
                height: 7,
                borderRadius: '50%',
                background: 'var(--accent-red)',
              }} />
            )}
          </button>
          {notifOpen && (
            <div style={{
              position: 'absolute',
              top: '120%',
              right: 0,
              width: 320,
              background: 'var(--bg-elevated)',
              border: '1px solid var(--border-mid)',
              borderRadius: 'var(--radius-md)',
              boxShadow: 'var(--shadow-lg)',
              zIndex: 1000,
              padding: 12,
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid var(--border-dim)', paddingBottom: 6 }}>
                <span style={{ fontSize: '0.7rem', fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--text-secondary)' }}>
                  OPEN INCIDENTS ({openIncidents.length})
                </span>
                <button
                  type="button"
                  onClick={() => { setNotifOpen(false); navigate('/incidents'); }}
                  style={{ background: 'none', border: 'none', fontSize: '0.68rem', color: 'var(--accent)', cursor: 'pointer' }}
                >
                  View all →
                </button>
              </div>
              {openIncidents.length === 0 ? (
                <div style={{ padding: '16px 8px', textAlign: 'center', fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                  No open incidents right now.
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {openIncidents.map(inc => (
                    <button
                      type="button"
                      key={inc.id}
                      onClick={() => { setNotifOpen(false); navigate(`/incidents/${inc.id}`); }}
                      style={{
                        padding: '8px 10px',
                        borderRadius: 'var(--radius-sm)',
                        background: 'var(--bg-surface)',
                        border: '1px solid var(--border-dim)',
                        fontSize: '0.76rem',
                        textAlign: 'left',
                        cursor: 'pointer',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontWeight: 600, color: 'var(--text-primary)' }}>
                        <span style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                          <AlertTriangle size={12} style={{ color: 'var(--accent-red)' }} />
                          INC-{String(inc.id).padStart(4, '0')}
                        </span>
                        <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.66rem', color: 'var(--text-muted)' }}>
                          risk {Math.round(inc.risk_score || 0)}
                        </span>
                      </div>
                      <div style={{ color: 'var(--text-secondary)', fontSize: '0.72rem', marginTop: 2 }}>
                        {inc.attack_type || 'incident'} · {inc.user || 'unknown'}
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        <div style={{ width: 1, height: 18, background: 'var(--border-dim)' }} />

        {/* Profile Dropdown */}
        <div ref={profileRef} style={{ position: 'relative' }}>
          <button
            type="button"
            data-testid="profile-dropdown-btn"
            onClick={() => {
              if (profileRef.current) {
                const rect = profileRef.current.getBoundingClientRect();
                setDropdownPos({
                  top: rect.bottom + 8,
                  left: Math.max(12, rect.right - 220),
                });
              }
              setProfileOpen(!profileOpen);
            }}
            style={{
              background: 'transparent',
              border: 'none',
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: 8,
              padding: '4px 8px',
              borderRadius: 6,
            }}
          >
            <div style={{
              width: 28,
              height: 28,
              borderRadius: 6,
              background: 'var(--accent)',
              color: '#fff',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: '0.72rem',
              fontWeight: 650,
            }}>{initials}</div>
            <span style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', fontWeight: 500, maxWidth: 140, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {name}
            </span>
          </button>

          {profileOpen && createPortal(
            <div
              data-profile-dropdown="true"
              style={{
                position: 'fixed',
                top: dropdownPos.top || 60,
                left: dropdownPos.left || 1000,
                width: 220,
                background: 'var(--bg-elevated)',
                border: '1px solid var(--border-mid)',
                borderRadius: 'var(--radius-md)',
                boxShadow: 'var(--shadow-xl)',
                zIndex: 9999999,
                padding: 8,
                display: 'flex',
                flexDirection: 'column',
                gap: 4,
              }}
            >
              <div style={{ padding: '8px 10px', borderBottom: '1px solid var(--border-dim)' }}>
                <div style={{ fontSize: '0.84rem', fontWeight: 600, color: 'var(--text-primary)' }}>{name}</div>
                <div style={{ fontSize: '0.66rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                  ROLE: {(user?.role || 'user').toUpperCase()}
                </div>
              </div>
              <button
                type="button"
                data-testid="settings-btn"
                onClick={() => { setProfileOpen(false); navigate('/settings'); }}
                style={{
                  padding: '8px 10px',
                  textAlign: 'left',
                  background: 'transparent',
                  border: 'none',
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '0.78rem',
                  color: 'var(--text-secondary)',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                }}
              >
                <Settings size={12} /> Settings
              </button>
              {user?.role === 'admin' && (
                <button
                  type="button"
                  onClick={() => { setProfileOpen(false); navigate('/admin/users'); }}
                  style={{
                    padding: '8px 10px',
                    textAlign: 'left',
                    background: 'transparent',
                    border: 'none',
                    borderRadius: 'var(--radius-sm)',
                    fontSize: '0.78rem',
                    color: 'var(--text-secondary)',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: 8,
                  }}
                >
                  <Users size={12} /> Team Members
                </button>
              )}
              <div style={{ height: 1, background: 'var(--border-dim)', margin: '4px 0' }} />
              <button
                type="button"
                data-testid="logout-btn"
                onClick={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  setProfileOpen(false);
                  onLogout();
                }}
                style={{
                  padding: '8px 10px',
                  textAlign: 'left',
                  background: 'rgba(185,28,28,0.1)',
                  border: '1px solid rgba(185,28,28,0.25)',
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '0.8rem',
                  color: 'var(--accent-red)',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                  fontWeight: 600,
                }}
              >
                <LogOut size={13} /> Log Out
              </button>
            </div>,
            document.body
          )}
        </div>
      </div>

      {/* Command Palette */}
      {searchOpen && createPortal(
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(0, 0, 0, 0.55)',
            backdropFilter: 'blur(8px)',
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'center',
            paddingTop: 120,
            zIndex: 999999,
          }}
          onClick={() => setSearchOpen(false)}
        >
          <div
            style={{
              width: 540,
              maxWidth: '92vw',
              background: 'var(--bg-elevated)',
              border: '1px solid var(--border-mid)',
              borderRadius: 'var(--radius-lg)',
              boxShadow: 'var(--shadow-xl)',
              overflow: 'hidden',
            }}
            onClick={e => e.stopPropagation()}
          >
            <div style={{ display: 'flex', alignItems: 'center', padding: '12px 16px', borderBottom: '1px solid var(--border-dim)' }}>
              <Search size={16} style={{ color: 'var(--text-muted)', marginRight: 10 }} />
              <input
                type="text"
                placeholder="Jump to page... (Esc to close)"
                value={searchQuery}
                onChange={e => setSearchQuery(e.target.value)}
                style={{
                  flex: 1,
                  background: 'transparent',
                  border: 'none',
                  fontSize: '0.9rem',
                  color: 'var(--text-primary)',
                  outline: 'none',
                }}
                autoFocus
              />
              <button
                type="button"
                onClick={() => setSearchOpen(false)}
                style={{
                  background: 'var(--bg-hover)',
                  border: '1px solid var(--border-mid)',
                  borderRadius: 4,
                  fontSize: '0.62rem',
                  padding: '2px 6px',
                  color: 'var(--text-muted)',
                  cursor: 'pointer',
                }}
              >
                ESC
              </button>
            </div>
            <div style={{ maxHeight: 300, overflowY: 'auto', padding: 8 }}>
              {filteredCommands.length === 0 ? (
                <div style={{ padding: '24px 16px', textAlign: 'center', fontSize: '0.84rem', color: 'var(--text-muted)' }}>
                  No matching commands found.
                </div>
              ) : (
                filteredCommands.map((item, idx) => (
                  <button
                    type="button"
                    key={idx}
                    onClick={() => {
                      setSearchOpen(false);
                      setSearchQuery('');
                      navigate(item.path);
                    }}
                    style={{
                      width: '100%',
                      padding: '10px 12px',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      background: 'transparent',
                      border: 'none',
                      borderRadius: 'var(--radius-sm)',
                      cursor: 'pointer',
                      textAlign: 'left',
                    }}
                  >
                    <span style={{ fontSize: '0.85rem', fontWeight: 500, color: 'var(--text-primary)' }}>{item.label}</span>
                    <span style={{
                      fontSize: '0.62rem',
                      fontFamily: 'var(--font-mono)',
                      background: 'var(--bg-hover)',
                      padding: '2px 6px',
                      borderRadius: 4,
                      color: 'var(--text-muted)',
                    }}>{item.cat}</span>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>,
        document.body
      )}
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
          This section requires administrator privileges. If your role was recently updated,
          log out and sign back in to refresh your session.
        </div>
      </div>
    );
  }
  return children;
}

function NotFoundPage({ isAuthenticated }) {
  const navigate = useNavigate();
  return (
    <div style={{
      minHeight: '60vh',
      display: 'flex',
      flexDirection: 'column',
      alignItems: 'center',
      justifyContent: 'center',
      padding: 40,
      textAlign: 'center',
    }}>
      <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem', letterSpacing: '0.2em', color: 'var(--accent)', marginBottom: 8 }}>
        HTTP 404
      </div>
      <h1 style={{ fontFamily: 'var(--font-display)', fontSize: '2.2rem', margin: '0 0 10px', color: 'var(--text-primary)' }}>
        Page not found
      </h1>
      <p style={{ color: 'var(--text-muted)', maxWidth: 420, marginBottom: 22, fontSize: '0.9rem' }}>
        The route you requested does not exist or has moved.
      </p>
      <button
        type="button"
        className="btn btn-primary"
        onClick={() => navigate(isAuthenticated ? '/' : '/')}
      >
        {isAuthenticated ? 'Back to Command Deck' : 'Back to Home'}
      </button>
    </div>
  );
}

function RouteFallback() {
  return (
    <div style={{ minHeight: '50vh', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 40 }}>
      <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 12 }}>
        <div className="spinner" />
        <div className="loading-text">Loading module...</div>
      </div>
    </div>
  );
}

const PUBLIC_PATHS = ['/privacy', '/terms', '/security', '/security/disclosure', '/docs', '/benchmarks', '/status', '/roadmap'];

function AppShell() {
  const location = useLocation();
  const [authenticated, setAuthenticated] = useState(false);
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(
    localStorage.getItem('tf_sidebar_collapsed') === 'true'
  );
  const [theme, setTheme] = useState(
    () => localStorage.getItem('tf_theme') || 'dark'
  );

  const isPublicRoute = PUBLIC_PATHS.includes(location.pathname);

  useEffect(() => {
    localStorage.setItem('tf_theme', theme);
    if (authenticated && !isPublicRoute) {
      document.documentElement.setAttribute('data-theme', theme);
    } else {
      document.documentElement.removeAttribute('data-theme');
    }
  }, [theme, authenticated, isPublicRoute]);

  const toggleSidebar = () => {
    setSidebarCollapsed(prev => {
      const next = !prev;
      localStorage.setItem('tf_sidebar_collapsed', String(next));
      return next;
    });
  };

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
    let lastRefresh = 0;
    const refreshUser = () => {
      if (!localStorage.getItem('tp_tokens')) return;
      const now = Date.now();
      if (now - lastRefresh < 30000) return;
      lastRefresh = now;
      authMe().then((data) => { if (data?.user) setUser(data.user); }).catch(() => {});
    };
    window.addEventListener('tp:role-may-have-changed', refreshUser);
    window.addEventListener('focus', refreshUser);
    return () => {
      window.removeEventListener('tp:role-may-have-changed', refreshUser);
      window.removeEventListener('focus', refreshUser);
    };
  }, []);

  const handleLogin = (userData) => {
    setAuthenticated(true);
    setUser(userData);
  };

  const handleLogout = async () => {
    try {
      const tokens = JSON.parse(localStorage.getItem('tp_tokens') || '{}');
      await authLogout(tokens.refresh_token || '');
    } catch { /* ignore */ }
    localStorage.removeItem('tp_tokens');
    localStorage.removeItem('tp_user');
    setAuthenticated(false);
    setUser(null);
    window.location.href = '/login';
  };

  if (loading) {
    return (
      <div style={{
        height: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        flexDirection: 'column',
        gap: 16,
        background: 'var(--bg-base)',
        color: 'var(--text-primary)',
      }}>
        <div className="spinner" />
        <div className="loading-text">Initializing TrustFlow...</div>
      </div>
    );
  }

  // Allow both anonymous and authenticated users to view public/legal/docs pages
  if (!authenticated || isPublicRoute) {
    return (
      <ErrorBoundary>
        <Suspense fallback={<RouteFallback />}>
          <Routes>
            <Route path="/login" element={<LoginPage onLogin={handleLogin} />} />
            <Route path="/register" element={<RegisterPage onRegister={handleLogin} />} />
            <Route path="/reset-password" element={<ResetPasswordPage />} />

            <Route path="/privacy" element={<PrivacyPage />} />
            <Route path="/terms" element={<TermsPage />} />
            <Route path="/security" element={<SecurityPage />} />
            <Route path="/security/disclosure" element={<DisclosurePage />} />
            <Route path="/docs" element={<DocsPage />} />
            <Route path="/benchmarks" element={<BenchmarksPage />} />
            <Route path="/status" element={<StatusPage />} />
            <Route path="/roadmap" element={<RoadmapPage />} />

            <Route path="/" element={<LandingPage />} />
            <Route path="*" element={<NotFoundPage isAuthenticated={authenticated} />} />
          </Routes>
        </Suspense>
      </ErrorBoundary>
    );
  }

  return (
    <div className={`app-layout ${sidebarCollapsed ? 'collapsed-sidebar' : ''}`}>
      <Sidebar role={user?.role} isCollapsed={sidebarCollapsed} onToggleCollapse={toggleSidebar} />
      <main className="main-content">
        <TopBar
          user={user}
          onLogout={handleLogout}
          theme={theme}
          onToggleTheme={() => setTheme(t => (t === 'dark' ? 'light' : 'dark'))}
        />

        <ErrorBoundary>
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

              <Route path="/response"     element={<AdminOnly user={user}><ResponsePage user={user} /></AdminOnly>} />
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
              <Route path="/settings"       element={<SettingsPage onUserUpdated={setUser} />} />

              <Route path="*" element={<NotFoundPage isAuthenticated />} />
            </Routes>
          </Suspense>
        </ErrorBoundary>
      </main>
    </div>
  );
}

function App() {
  return (
    <BrowserRouter>
      <AppShell />
    </BrowserRouter>
  );
}

export default App;
