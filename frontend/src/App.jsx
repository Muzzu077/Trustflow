import { useState, useEffect, useRef, useMemo, lazy, Suspense } from 'react';
import { createPortal } from 'react-dom';
import { BrowserRouter, Routes, Route, Navigate, useLocation, useNavigate } from 'react-router-dom';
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
const SettingsPage          = lazy(() => import('./pages/SettingsPage'));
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
  '/settings':        { section: 'System',     title: 'Settings' },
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

import { Globe, Shield, Settings, Trash, AlertCircle, CheckCircle, Sparkles, Sliders } from 'lucide-react';
import { fetchStats } from './api/client';

function TopBar({ user, onLogout }) {
  const location = useLocation();
  const navigate = useNavigate();
  const [securityScore, setSecurityScore] = useState(88);
  const [securityGrade, setSecurityGrade] = useState('A-');

  // Topbar Dropdowns
  const [profileOpen, setProfileOpen] = useState(false);
  const [dropdownPos, setDropdownPos] = useState({ top: 0, left: 0 });
  const [notifOpen, setNotifOpen] = useState(false);
  const [tenantOpen, setTenantOpen] = useState(false);
  const [activeTenant, setActiveTenant] = useState('Acme Corp (Default)');
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');

  // Refs for click outside
  const profileRef = useRef();
  const notifRef = useRef();
  const tenantRef = useRef();

  const mockNotifs = [
    { id: 1, title: 'Critical Alert', text: 'Credential stuffing attempt blocked.', time: '2m ago', type: 'critical' },
    { id: 2, title: 'ASM Scan Completed', text: 'Target example.com verified, 2 medium exposures.', time: '1h ago', type: 'info' },
    { id: 3, title: 'SOAR Policy Active', text: 'Rate limit applied to IP 192.168.1.45.', time: '3h ago', type: 'success' },
  ];

  const tenants = [
    'Acme Corp (Default)',
    'Global Retail Corp',
    'Beta Testing Sandbox'
  ];

  const commandItems = [
    { label: 'Go to Command Deck', path: '/', cat: 'Navigation' },
    { label: 'Go to Incidents List', path: '/incidents', cat: 'Navigation' },
    { label: 'Go to Attack Surface Scan', path: '/attack-surface', cat: 'Navigation' },
    { label: 'Go to Unified Timeline', path: '/timeline', cat: 'Navigation' },
    { label: 'Go to Threat Intelligence', path: '/threat-intel', cat: 'Navigation' },
    { label: 'Go to Security Copilot', path: '/copilot', cat: 'Navigation' },
    { label: 'Trigger SOAR Block', action: () => alert('SOAR block action triggered.'), cat: 'Quick Actions' },
    { label: 'Generate PDF Security Report', action: () => navigate('/attack-surface'), cat: 'Quick Actions' },
  ];

  // Fetch real security stats
  useEffect(() => {
    fetchStats()
      .then(res => {
        if (res && typeof res.avg_risk === 'number') {
          const score = Math.max(10, 100 - Math.round(res.avg_risk));
          setSecurityScore(score);
          if (score >= 97) setSecurityGrade('A+');
          else if (score >= 93) setSecurityGrade('A');
          else if (score >= 88) setSecurityGrade('A-');
          else if (score >= 82) setSecurityGrade('B+');
          else if (score >= 75) setSecurityGrade('B');
          else setSecurityGrade('C');
        }
      })
      .catch(() => {});
  }, [location.pathname]);

  // Click outside handlers
  useEffect(() => {
    const clickHandler = (e) => {
      if (profileRef.current && !profileRef.current.contains(e.target) && !e.target.closest?.('[data-profile-dropdown]')) setProfileOpen(false);
      if (notifRef.current && !notifRef.current.contains(e.target)) setNotifOpen(false);
      if (tenantRef.current && !tenantRef.current.contains(e.target)) setTenantOpen(false);
    };
    document.addEventListener('mousedown', clickHandler);
    return () => document.removeEventListener('mousedown', clickHandler);
  }, []);

  // Keyboard shortcut listener (⌘K / Ctrl+K) + custom event from QuickActionDock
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
    return match ? ROUTE_TITLES[match] : { section: 'TrustFlow', title: 'Dashboard' };
  }, [location.pathname]);

  const name = user?.display_name || user?.email || 'Operator';
  const initials = name.split(/[\s@]+/).slice(0, 2).map(s => s[0]?.toUpperCase() || '').join('');

  const filteredCommands = commandItems.filter(item =>
    item.label.toLowerCase().includes(searchQuery.toLowerCase())
  );

  return (
    <div className="ed-topbar-wrapper" style={{ position: 'sticky', top: 0, zIndex: 50, display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0 24px', height: 56, background: 'rgba(237, 231, 220, 0.85)', backdropFilter: 'blur(24px) saturate(180%)', borderBottom: '1px solid rgba(20, 17, 15, 0.10)', marginBottom: 28, boxShadow: '0 1px 0 rgba(20, 17, 15, 0.05)' }}>
      {/* Left — breadcrumb & tenant switcher */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
        <div style={topBarStyles.left}>
          <span style={{ fontFamily: 'var(--ed-mono)', fontSize: '0.62rem', letterSpacing: '0.2em', color: 'var(--text-faint)', textTransform: 'uppercase' }}>{crumb.section}</span>
          <ChevronRight size={12} style={topBarStyles.sep} />
          <span style={{ fontFamily: 'var(--ed-serif)', fontSize: '1.05rem', fontWeight: 650, color: 'var(--text-primary)' }}>{crumb.title}</span>
        </div>

        {/* Tenant Switcher */}
        <div ref={tenantRef} style={{ position: 'relative' }}>
          <button
            onClick={() => setTenantOpen(!tenantOpen)}
            style={{
              padding: '4px 12px',
              borderRadius: 100,
              background: 'var(--bg-elevated)',
              border: '1px solid var(--border-mid)',
              fontSize: '0.72rem',
              color: 'var(--text-secondary)',
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: 6
            }}
          >
            <Globe size={11} /> {activeTenant} ▾
          </button>
          {tenantOpen && (
            <div style={{
              position: 'absolute',
              top: '110%',
              left: 0,
              width: 200,
              background: 'var(--bg-elevated)',
              border: '1px solid var(--border-mid)',
              borderRadius: 'var(--radius-md)',
              boxShadow: 'var(--shadow-md)',
              zIndex: 1000,
              padding: 6,
              display: 'flex',
              flexDirection: 'column',
              gap: 4
            }}>
              {tenants.map(t => (
                <button
                  key={t}
                  onClick={() => {
                    setActiveTenant(t);
                    setTenantOpen(false);
                  }}
                  style={{
                    padding: '8px 10px',
                    textAlign: 'left',
                    background: activeTenant === t ? 'rgba(74,93,79,0.06)' : 'transparent',
                    border: 'none',
                    borderRadius: 'var(--radius-sm)',
                    fontSize: '0.78rem',
                    color: activeTenant === t ? 'var(--accent)' : 'var(--text-secondary)',
                    cursor: 'pointer',
                    fontWeight: activeTenant === t ? 600 : 500
                  }}
                  onMouseEnter={e => { if (activeTenant !== t) e.currentTarget.style.background = 'var(--bg-hover)'; }}
                  onMouseLeave={e => { if (activeTenant !== t) e.currentTarget.style.background = 'transparent'; }}
                >
                  {t}
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Center - Current Security Status indicator */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, background: 'rgba(74,93,79,0.06)', padding: '6px 14px', borderRadius: 100, border: '1px solid var(--border-dim)' }}>
        <span style={{ width: 6, height: 6, borderRadius: '50%', background: securityScore >= 80 ? 'var(--accent-green, #059669)' : 'var(--accent-amber, #D97706)', display: 'inline-block' }} />
        <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--text-secondary)', letterSpacing: '0.08em' }}>
          SECURITY SCORE: {securityScore} ({securityGrade})
        </span>
      </div>

      {/* Right — search, notifications, user profile */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
        <button style={{
          display: 'flex',
          alignItems: 'center',
          gap: 6,
          padding: '6px 12px',
          background: 'var(--bg-elevated)',
          border: '1px solid var(--border-mid)',
          borderRadius: 6,
          fontSize: '0.78rem',
          color: 'var(--text-muted)',
          cursor: 'pointer'
        }} onClick={() => setSearchOpen(true)} title="Search (⌘K)">
          <Search size={13} />
          Search
          <kbd style={{
            fontSize: '0.62rem',
            padding: '2px 4px',
            background: 'var(--bg-hover)',
            border: '1px solid var(--border-mid)',
            borderRadius: 4,
            marginLeft: 6
          }}>⌘K</kbd>
        </button>

        {/* Global Notifications Panel */}
        <div ref={notifRef} style={{ position: 'relative' }}>
          <button
            onClick={() => setNotifOpen(!notifOpen)}
            style={{
              padding: 6,
              background: 'transparent',
              border: 'none',
              cursor: 'pointer',
              color: 'var(--text-secondary)',
              position: 'relative'
            }}
            title="Notifications"
          >
            <Bell size={16} />
            <span style={{
              position: 'absolute',
              top: 2, right: 2,
              width: 6, height: 6,
              borderRadius: '50%',
              background: 'var(--accent-red, #B91C1C)'
            }} />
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
              boxShadow: 'var(--shadow-md)',
              zIndex: 1000,
              padding: 12,
              display: 'flex',
              flexDirection: 'column',
              gap: 8
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid var(--border-dim)', paddingBottom: 6 }}>
                <span style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)', fontWeight: 600 }}>NOTIFICATIONS</span>
                <span style={{ fontSize: '0.65rem', color: 'var(--accent)', cursor: 'pointer' }} onClick={() => setNotifOpen(false)}>Mark read</span>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {mockNotifs.map(n => (
                  <div key={n.id} style={{
                    padding: '8px 10px',
                    borderRadius: 'var(--radius-sm)',
                    background: 'var(--bg-glass)',
                    border: '1px solid var(--border-dim)',
                    fontSize: '0.78rem'
                  }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontWeight: 600, color: 'var(--text-primary)' }}>
                      <span style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                        {n.type === 'critical' ? '🚨' : n.type === 'success' ? '✅' : 'ℹ️'} {n.title}
                      </span>
                      <span style={{ color: 'var(--text-muted)', fontSize: '0.68rem', fontWeight: 400 }}>{n.time}</span>
                    </div>
                    <div style={{ color: 'var(--text-secondary)', fontSize: '0.72rem', marginTop: 2 }}>{n.text}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div style={{ width: 1, height: 16, background: 'var(--border-dim)' }} />

        {/* Direct Log Out Button in TopBar */}
        <button
          data-testid="topbar-logout-btn"
          onClick={(e) => {
            e.preventDefault();
            e.stopPropagation();
            onLogout();
          }}
          style={{
            padding: '6px 12px',
            background: 'rgba(185, 28, 28, 0.1)',
            border: '1px solid rgba(185, 28, 28, 0.25)',
            borderRadius: 6,
            color: '#B91C1C',
            fontSize: '0.78rem',
            fontWeight: 650,
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            gap: 6,
            transition: 'all 0.15s ease'
          }}
          onMouseEnter={e => e.currentTarget.style.background = 'rgba(185, 28, 28, 0.18)'}
          onMouseLeave={e => e.currentTarget.style.background = 'rgba(185, 28, 28, 0.1)'}
          title="Log Out of TrustFlow"
        >
          <LogOut size={13} />
          <span>Log Out</span>
        </button>

        {/* Profile Dropdown */}
        <div ref={profileRef} style={{ position: 'relative' }}>
          <button
            data-testid="profile-dropdown-btn"
            onClick={() => {
              if (profileRef.current) {
                const rect = profileRef.current.getBoundingClientRect();
                setDropdownPos({
                  top: rect.bottom + 8,
                  left: Math.max(12, rect.right - 220)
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
              borderRadius: 6
            }}
            onMouseEnter={e => e.currentTarget.style.background = 'var(--bg-hover)'}
            onMouseLeave={e => e.currentTarget.style.background = 'transparent'}
          >
            <div style={{
              width: 28, height: 28, borderRadius: 6,
              background: 'var(--accent)', color: 'var(--bg-base)',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              fontSize: '0.75rem', fontWeight: 650
            }}>{initials}</div>
            <span style={{ fontSize: '0.86rem', color: 'var(--text-secondary)', fontWeight: 500 }}>{name}</span>
          </button>
          {profileOpen && createPortal(
            <div
              data-profile-dropdown="true"
              style={{
                position: 'fixed',
                top: dropdownPos.top || 60,
                left: dropdownPos.left || 1000,
                width: 220,
                background: '#EDE7DC',
                border: '1px solid rgba(20, 17, 15, 0.15)',
                borderRadius: 'var(--radius-md)',
                boxShadow: '0 16px 40px rgba(20, 17, 15, 0.18), 0 4px 12px rgba(20, 17, 15, 0.1)',
                zIndex: 9999999,
                padding: 8,
                display: 'flex',
                flexDirection: 'column',
                gap: 4
              }}
            >
              <div style={{ padding: '8px 10px', borderBottom: '1px solid var(--border-dim)' }}>
                <div style={{ fontSize: '0.86rem', fontWeight: 600, color: 'var(--text-primary)' }}>{name}</div>
                <div style={{ fontSize: '0.68rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>ROLE: {user?.role?.toUpperCase()}</div>
              </div>
              <button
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
                  gap: 8
                }}
                onMouseEnter={e => e.currentTarget.style.background = 'var(--bg-hover)'}
                onMouseLeave={e => e.currentTarget.style.background = 'transparent'}
              >
                <Settings size={12} /> Settings
              </button>
              {user?.role === 'admin' && (
                <button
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
                    gap: 8
                  }}
                  onMouseEnter={e => e.currentTarget.style.background = 'var(--bg-hover)'}
                  onMouseLeave={e => e.currentTarget.style.background = 'transparent'}
                >
                  <Users size={12} /> Team Members
                </button>
              )}
              <div style={{ height: 1, background: 'var(--border-dim)', margin: '4px 0' }} />
              <button
                data-testid="logout-btn"
                onClick={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  setProfileOpen(false);
                  onLogout();
                }}
                style={{
                  padding: '10px 12px',
                  textAlign: 'left',
                  background: 'rgba(185,28,28,0.08)',
                  border: '1px solid rgba(185,28,28,0.2)',
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '0.82rem',
                  color: '#B91C1C',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                  fontWeight: 650
                }}
                onMouseEnter={e => e.currentTarget.style.background = 'rgba(185,28,28,0.15)'}
                onMouseLeave={e => e.currentTarget.style.background = 'rgba(185,28,28,0.08)'}
              >
                <LogOut size={14} /> Log Out
              </button>
            </div>,
            document.body
          )}
        </div>
      </div>

      {/* Global Command Palette / Search Dialog (Portalled to document.body) */}
      {searchOpen && createPortal(
        <div style={{
          position: 'fixed',
          inset: 0,
          background: 'rgba(20, 17, 15, 0.55)',
          backdropFilter: 'blur(10px)',
          WebkitBackdropFilter: 'blur(10px)',
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'center',
          paddingTop: 120,
          zIndex: 999999
        }} onClick={() => setSearchOpen(false)}>
          <div style={{
            width: 550,
            background: 'var(--bg-elevated)',
            border: '1px solid var(--border-mid)',
            borderRadius: 'var(--radius-lg)',
            boxShadow: 'var(--shadow-xl)',
            overflow: 'hidden'
          }} onClick={e => e.stopPropagation()}>
            <div style={{ display: 'flex', alignItems: 'center', padding: '12px 16px', borderBottom: '1px solid var(--border-mid)' }}>
              <Search size={16} style={{ color: 'var(--text-muted)', marginRight: 10 }} />
              <input
                type="text"
                placeholder="Search commands, tools, settings (Esc to exit)..."
                value={searchQuery}
                onChange={e => setSearchQuery(e.target.value)}
                style={{
                  flex: 1,
                  background: 'transparent',
                  border: 'none',
                  fontSize: '0.9rem',
                  color: 'var(--text-primary)',
                  outline: 'none'
                }}
                autoFocus
              />
              <button
                onClick={() => setSearchOpen(false)}
                style={{
                  background: 'var(--bg-hover)',
                  border: '1px solid var(--border-mid)',
                  borderRadius: 4,
                  fontSize: '0.62rem',
                  padding: '2px 6px',
                  color: 'var(--text-muted)'
                }}
              >
                ESC
              </button>
            </div>

            <div style={{ maxHeight: 300, overflowY: 'auto', padding: 8 }}>
              {filteredCommands.length === 0 ? (
                <div style={{ padding: '24px 16px', textAlign: 'center', fontSize: '0.86rem', color: 'var(--text-muted)' }}>
                  No matching commands found.
                </div>
              ) : (
                filteredCommands.map((item, idx) => (
                  <button
                    key={idx}
                    onClick={() => {
                      setSearchOpen(false);
                      if (item.path) navigate(item.path);
                      if (item.action) item.action();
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
                      textAlign: 'left'
                    }}
                    onMouseEnter={e => {
                      e.currentTarget.style.background = 'rgba(74,93,79,0.06)';
                      e.currentTarget.style.boxShadow = 'inset 2px 0 0 var(--accent)';
                    }}
                    onMouseLeave={e => {
                      e.currentTarget.style.background = 'transparent';
                      e.currentTarget.style.boxShadow = 'none';
                    }}
                  >
                    <span style={{ fontSize: '0.86rem', fontWeight: 500, color: 'var(--text-primary)' }}>{item.label}</span>
                    <span style={{
                      fontSize: '0.62rem',
                      fontFamily: 'var(--font-mono)',
                      background: 'var(--border-dim)',
                      padding: '2px 6px',
                      borderRadius: 4,
                      color: 'var(--text-muted)'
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
  const [sidebarCollapsed, setSidebarCollapsed] = useState(
    localStorage.getItem('tf_sidebar_collapsed') === 'true'
  );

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
    window.location.href = '/login';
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
        <div className={`app-layout ${sidebarCollapsed ? 'collapsed-sidebar' : ''}`}>
        <UserRefresher onUser={setUser} />
        <Sidebar role={user?.role} isCollapsed={sidebarCollapsed} onToggleCollapse={toggleSidebar} />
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
              <Route path="/settings"       element={<SettingsPage />} />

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
