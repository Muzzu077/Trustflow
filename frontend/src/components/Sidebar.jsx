import { useState, useEffect } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { motion, AnimatePresence } from 'framer-motion';
import {
  LayoutDashboard, AppWindow, AlertTriangle, Network, Globe, Search,
  Key, Code, Bell, Workflow, Zap, Play,
  BarChart3, FlaskConical, ShieldCheck, Users, Shield, Menu, X,
  Cpu, Laptop, Briefcase, Bot, Beaker, Clock, ChevronLeft, ChevronRight, LogOut, Settings
} from 'lucide-react';
import { fetchStats, authLogout } from '../api/client';

const NAV = [
  { path: '/',             label: 'Command Deck',    sub: 'Operations dashboard', icon: LayoutDashboard, group: 'operations' },
  { path: '/applications', label: 'Applications',    sub: 'Integrated services',  icon: AppWindow,       group: 'operations' },
  { path: '/incidents',    label: 'Incidents',       sub: 'Active threats',       icon: AlertTriangle,   group: 'operations', badgeKey: 'incidents' },
  { path: '/cases',        label: 'Cases',           sub: 'Investigations',       icon: Briefcase,       group: 'operations' },
  { path: '/edr',          label: 'EDR',             sub: 'Endpoint telemetry',   icon: Cpu,             group: 'operations' },
  { path: '/assets',       label: 'Assets',          sub: 'Inventory & risk',     icon: Laptop,          group: 'operations' },
  { path: '/attack-graph', label: 'Kill Chain',      sub: 'Attack graph',         icon: Network,         group: 'operations' },
  { path: '/threat-intel', label: 'Threat Intel',    sub: 'IP reputation',        icon: Globe,           group: 'operations' },
  { path: '/hunting',      label: 'Threat Hunt',     sub: 'Historical search',    icon: Search,          group: 'operations' },
  { path: '/attack-surface', label: 'Attack Surface', sub: 'Exposure & scans',     icon: Globe,          group: 'operations' },
  { path: '/timeline',     label: 'Timeline',        sub: 'Unified kill-chain',   icon: Clock,           group: 'operations' },
  { path: '/copilot',      label: 'Security Copilot',sub: 'AI assistant',         icon: Bot,             group: 'operations' },

  { path: '/api-keys',        label: 'API Keys',     sub: 'Key management',   icon: Key,       group: 'developer' },
  { path: '/integration',     label: 'Integration',  sub: 'SDK setup guide',  icon: Code,      group: 'developer' },
  { path: '/notifications',   label: 'Notifications',sub: 'Alert channels',   icon: Bell,      group: 'developer' },
  { path: '/playbook-builder',label: 'Builder',      sub: 'SOAR builder',     icon: Workflow,  group: 'developer' },
  { path: '/response',        label: 'SOAR',         sub: 'Auto response',    icon: Zap,       group: 'developer', adminOnly: true },
  { path: '/playbooks',       label: 'Playbooks',    sub: 'SOAR flows',       icon: Play,      group: 'developer' },

  { path: '/settings',        label: 'Settings',     sub: 'User & tenant config', icon: Settings,  group: 'admin' },
  { path: '/detection-lab',label: 'Detection Lab', sub: 'Validation lab',  icon: Beaker,       group: 'admin', adminOnly: true },
  { path: '/anomaly-lab',  label: 'Anomaly Lab',   sub: 'Behavioral models',icon: FlaskConical, group: 'admin', adminOnly: true },
  { path: '/compliance',   label: 'Compliance',    sub: 'SOC 2 · ISO',     icon: ShieldCheck,  group: 'admin', adminOnly: true },
  { path: '/admin/users',  label: 'Users',         sub: 'Tenant admin',    icon: Users,        group: 'admin', adminOnly: true },
];

const GROUP_META = {
  operations: { roman: 'I',   label: 'Operations' },
  developer:  { roman: 'II',  label: 'Developer'  },
  admin:      { roman: 'III', label: 'Admin'      },
};

function NavGroup({ groupKey, items, location, navigate, isCollapsed, badges }) {
  if (!items.length) return null;
  const meta = GROUP_META[groupKey];
  return (
    <div className="ed-sb-group">
      <div className="ed-sb-group-head" style={{ padding: isCollapsed ? '10px 0 6px' : '10px 24px 6px', justifyContent: isCollapsed ? 'center' : 'flex-start' }}>
        <span className="ed-sb-group-roman">{meta.roman}</span>
        {!isCollapsed && <span className="ed-sb-group-label" style={{ marginLeft: 8 }}>{meta.label}</span>}
        {!isCollapsed && <span className="ed-sb-group-rule" style={{ flex: 1, height: 1, background: 'var(--border-mid)', marginLeft: 8 }} />}
      </div>
      {items.map((item, idx) => {
        const isActive = location.pathname === item.path ||
          (item.path !== '/' && location.pathname.startsWith(item.path));
        const Icon = item.icon;
        const num = String(idx + 1).padStart(2, '0');
        const badgeCount = item.badgeKey ? badges[item.badgeKey] : null;

        return (
          <button
            key={item.path}
            className={`ed-sb-item ${isActive ? 'active' : ''}`}
            onClick={() => navigate(item.path)}
            style={{
              padding: isCollapsed ? '10px 0' : '8px 24px',
              justifyContent: isCollapsed ? 'center' : 'flex-start',
              position: 'relative'
            }}
            title={isCollapsed ? `${item.label} — ${item.sub}` : undefined}
          >
            {isActive && (
              <motion.span
                layoutId="ed-sb-active-bar"
                className="ed-sb-active-bar"
                style={{
                  position: 'absolute',
                  left: 0, top: 4, bottom: 4,
                  width: 3, background: 'var(--accent)',
                  borderRadius: '0 2px 2px 0'
                }}
                transition={{ type: 'spring', stiffness: 350, damping: 32 }}
              />
            )}
            {isCollapsed ? (
              <div style={{ position: 'relative' }}>
                <Icon size={16} className="ed-sb-icon" />
                {badgeCount > 0 && (
                  <span style={{
                    position: 'absolute',
                    top: -4, right: -4,
                    width: 6, height: 6,
                    borderRadius: '50%',
                    background: 'var(--accent-red, #B91C1C)',
                    boxShadow: '0 0 4px var(--accent-red)'
                  }} />
                )}
              </div>
            ) : (
              <>
                <span className="ed-sb-num" style={{ marginRight: 10 }}>{num}</span>
                <Icon size={15} className="ed-sb-icon" style={{ marginRight: 10 }} />
                <div className="ed-sb-labels" style={{ flex: 1, minWidth: 0 }}>
                  <span className="ed-sb-label" style={{ display: 'block', fontSize: '0.86rem', fontWeight: isActive ? 600 : 500 }}>
                    {item.label}
                  </span>
                  <span className="ed-sb-sub" style={{ display: 'block', fontSize: '0.56rem', color: 'var(--text-faint)' }}>
                    {item.sub}
                  </span>
                </div>
                {badgeCount > 0 && (
                  <span className="badge" style={{
                    background: 'var(--accent-red, #B91C1C)',
                    color: 'white',
                    fontSize: '0.62rem',
                    fontFamily: 'var(--font-mono)',
                    padding: '1px 6px',
                    borderRadius: '100px',
                    marginLeft: 6
                  }}>
                    {badgeCount}
                  </span>
                )}
              </>
            )}
          </button>
        );
      })}
    </div>
  );
}

export default function Sidebar({ role = 'user', isCollapsed = false, onToggleCollapse }) {
  const location = useLocation();
  const navigate = useNavigate();
  const [time, setTime] = useState(new Date());
  const [open, setOpen] = useState(false);
  const [badges, setBadges] = useState({ incidents: 0 });
  const [history, setHistory] = useState([]);

  // Fetch dynamic open-incident badge count (paused when tab hidden)
  useEffect(() => {
    const fetchBadgeData = async () => {
      if (document.hidden) return;
      try {
        const stats = await fetchStats();
        const openCount = Number(stats?.open_incidents ?? 0);
        setBadges({ incidents: Number.isFinite(openCount) ? openCount : 0 });
      } catch {
        // Ignore transient network errors
      }
    };
    fetchBadgeData();
    const interval = setInterval(fetchBadgeData, 20000);
    return () => clearInterval(interval);
  }, []);

  // Update Recently Visited Pages (storing only paths to avoid non-serializable Icon objects)
  useEffect(() => {
    const currentNav = NAV.find(n => n.path === location.pathname);
    if (currentNav) {
      setHistory(prev => {
        const filtered = prev.filter(p => p.path !== currentNav.path);
        const updated = [currentNav, ...filtered].slice(0, 3);
        localStorage.setItem('tf_recent_pages', JSON.stringify(updated.map(p => p.path)));
        return updated;
      });
    }
  }, [location.pathname]);

  // Load Recently Visited Pages on mount (resolving paths back to NAV objects containing active Icons)
  useEffect(() => {
    try {
      const stored = localStorage.getItem('tf_recent_pages');
      if (stored) {
        const paths = JSON.parse(stored);
        const resolved = paths
          .map(p => NAV.find(n => n.path === p))
          .filter(Boolean);
        setHistory(resolved);
      }
    } catch {}
  }, []);

  useEffect(() => {
    const t = setInterval(() => setTime(new Date()), 1000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => { setOpen(false); }, [location.pathname]);

  const timeStr = time.toLocaleTimeString('en-US', {
    hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit',
  });

  const visible = NAV.filter(n => !n.adminOnly || role === 'admin');
  const ops = visible.filter(n => n.group === 'operations');
  const dev = visible.filter(n => n.group === 'developer');
  const admin = visible.filter(n => n.group === 'admin');

  return (
    <>
      <button
        className="sidebar-toggle"
        aria-label={open ? 'Close navigation' : 'Open navigation'}
        onClick={() => setOpen(o => !o)}
      >
        {open ? <X size={18} /> : <Menu size={18} />}
      </button>
      <div className={`sidebar-overlay ${open ? 'visible' : ''}`} onClick={() => setOpen(false)} />

      <aside className={`sidebar ed-sb ${open ? 'open' : ''} ${isCollapsed ? 'collapsed' : ''}`} style={{
        transition: 'width var(--duration-normal, 0.3s) var(--ed-ease, cubic-bezier(0.22, 1, 0.36, 1))',
        width: isCollapsed ? '68px' : '260px'
      }}>
        {/* Masthead */}
        <div className="ed-sb-masthead" style={{ padding: isCollapsed ? '16px 0' : '24px 24px 20px', justifyContent: isCollapsed ? 'center' : 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <div className="ed-sb-mark" style={{ borderRadius: 6 }}><Shield size={16} /></div>
            {!isCollapsed && (
              <div>
                <div className="ed-sb-brand">TrustFlow</div>
                <div className="ed-sb-brand-sub">SOC · Vol. I · Issue 07</div>
              </div>
            )}
          </div>
          
          {/* Collapse/Expand Toggle Button */}
          {!open && onToggleCollapse && (
            <button
              onClick={onToggleCollapse}
              style={{
                background: 'transparent',
                border: 'none',
                cursor: 'pointer',
                color: 'var(--text-muted)',
                padding: 4,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                borderRadius: 4
              }}
              className="ed-sb-toggle-btn"
              title={isCollapsed ? "Expand Sidebar" : "Collapse Sidebar"}
            >
              {isCollapsed ? <ChevronRight size={14} /> : <ChevronLeft size={14} />}
            </button>
          )}
        </div>

        {/* Live pulse strip */}
        <div className="ed-sb-live" style={{ padding: isCollapsed ? '10px 0' : '10px 24px', justifyContent: 'center' }}>
          <div className="ed-sb-live-dot" />
          {!isCollapsed && (
            <>
              <span style={{ marginLeft: 6 }}>LIVE</span>
              <span className="ed-sb-live-spacer" style={{ margin: '0 8px' }} />
              <span className="ed-sb-live-time">{timeStr}</span>
            </>
          )}
        </div>

        {/* Nav */}
        <nav className="ed-sb-nav" style={{ overflowX: 'hidden' }}>
          <NavGroup groupKey="operations" items={ops}   location={location} navigate={navigate} isCollapsed={isCollapsed} badges={badges} />
          <NavGroup groupKey="developer"  items={dev}   location={location} navigate={navigate} isCollapsed={isCollapsed} badges={badges} />
          <NavGroup groupKey="admin"      items={admin} location={location} navigate={navigate} isCollapsed={isCollapsed} badges={badges} />

          {/* Recently Visited Pages Section */}
          {!isCollapsed && history.length > 0 && (
            <div style={{ marginTop: 24, padding: '0 24px' }}>
              <div style={{
                fontFamily: 'var(--ed-mono, monospace)',
                fontSize: '0.58rem',
                color: 'var(--text-muted)',
                letterSpacing: '0.15em',
                textTransform: 'uppercase',
                marginBottom: 8,
                display: 'flex',
                alignItems: 'center',
                gap: 6
              }}>
                <Clock size={10} /> RECENTLY VISITED
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                {history.map(item => {
                  const PageIcon = item.icon;
                  return (
                    <button
                      key={item.path}
                      onClick={() => navigate(item.path)}
                      style={{
                        background: 'transparent',
                        border: 'none',
                        textAlign: 'left',
                        padding: '4px 0',
                        fontSize: '0.78rem',
                        color: 'var(--text-secondary)',
                        cursor: 'pointer',
                        display: 'flex',
                        alignItems: 'center',
                        gap: 8,
                        fontFamily: 'var(--ed-sans, sans-serif)'
                      }}
                      onMouseEnter={e => e.currentTarget.style.color = 'var(--accent)'}
                      onMouseLeave={e => e.currentTarget.style.color = 'var(--text-secondary)'}
                    >
                      <PageIcon size={12} style={{ color: 'var(--text-faint)' }} />
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </nav>

        {/* Sidebar Log Out Button */}
        <div style={{ padding: isCollapsed ? '12px 8px' : '12px 24px', borderTop: '1px solid var(--border-dim)' }}>
          <button
            data-testid="sidebar-logout-btn"
            onClick={async (e) => {
              e.preventDefault();
              e.stopPropagation();
              try {
                const tokens = JSON.parse(localStorage.getItem('tp_tokens') || '{}');
                await authLogout(tokens.refresh_token || '');
              } catch { /* ignore */ }
              localStorage.removeItem('tp_tokens');
              localStorage.removeItem('tp_user');
              sessionStorage.clear();
              window.location.replace('/login');
            }}
            style={{
              width: '100%',
              display: 'flex',
              alignItems: 'center',
              justifyContent: isCollapsed ? 'center' : 'flex-start',
              gap: 8,
              padding: isCollapsed ? '10px 0' : '8px 12px',
              background: 'rgba(185, 28, 28, 0.08)',
              border: '1px solid rgba(185, 28, 28, 0.2)',
              borderRadius: 'var(--radius-sm)',
              color: '#B91C1C',
              fontSize: '0.78rem',
              fontWeight: 650,
              cursor: 'pointer',
              transition: 'background 0.15s ease'
            }}
            onMouseEnter={e => e.currentTarget.style.background = 'rgba(185, 28, 28, 0.16)'}
            onMouseLeave={e => e.currentTarget.style.background = 'rgba(185, 28, 28, 0.08)'}
            title="Log Out of TrustFlow"
          >
            <LogOut size={14} />
            {!isCollapsed && <span>Log Out</span>}
          </button>
        </div>

        {/* Colophon */}
        {!isCollapsed && (
          <div className="ed-sb-colophon">
            <div className="ed-sb-colophon-line">SOC PLATFORM</div>
            <div className="ed-sb-colophon-tag">// detection · active</div>
            <div className="ed-sb-colophon-ver">v1.0.0</div>
          </div>
        )}
      </aside>
    </>
  );
}
