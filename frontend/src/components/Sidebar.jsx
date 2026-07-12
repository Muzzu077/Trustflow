import { useState, useEffect } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { motion } from 'framer-motion';
import {
  LayoutDashboard, AppWindow, AlertTriangle, Network, Globe, Search,
  Key, Code, Bell, Workflow, Zap, Play,
  BarChart3, FlaskConical, ShieldCheck, Users, Shield, Menu, X,
  Cpu, Laptop, Briefcase, Bot, Beaker, Clock,
} from 'lucide-react';

/* ─────────────────────────────────────────────────────────────────────
   Editorial sidebar — numbered items grouped as "sections" like a
   magazine's table of contents. Same NAV array as before so every
   authenticated page continues to resolve.
   ───────────────────────────────────────────────────────────────────── */

const NAV = [
  { path: '/',             label: 'Command Deck',    sub: 'Operations dashboard', icon: LayoutDashboard, group: 'operations' },
  { path: '/applications', label: 'Applications',    sub: 'Integrated services',  icon: AppWindow,       group: 'operations' },
  { path: '/incidents',    label: 'Incidents',       sub: 'Active threats',       icon: AlertTriangle,   group: 'operations' },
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
  { path: '/response',        label: 'SOAR',         sub: 'Auto response',    icon: Zap,       group: 'developer' },
  { path: '/playbooks',       label: 'Playbooks',    sub: 'SOAR flows',       icon: Play,      group: 'developer' },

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

function NavGroup({ groupKey, items, location, navigate }) {
  if (!items.length) return null;
  const meta = GROUP_META[groupKey];
  return (
    <div className="ed-sb-group">
      <div className="ed-sb-group-head">
        <span className="ed-sb-group-roman">{meta.roman}</span>
        <span className="ed-sb-group-label">{meta.label}</span>
        <span className="ed-sb-group-rule" />
      </div>
      {items.map((item, idx) => {
        const isActive = location.pathname === item.path ||
          (item.path !== '/' && location.pathname.startsWith(item.path));
        const Icon = item.icon;
        const num = String(idx + 1).padStart(2, '0');
        return (
          <button
            key={item.path}
            className={`ed-sb-item ${isActive ? 'active' : ''}`}
            onClick={() => navigate(item.path)}
          >
            {isActive && (
              <motion.span
                layoutId="ed-sb-active-bar"
                className="ed-sb-active-bar"
                transition={{ type: 'spring', stiffness: 350, damping: 32 }}
              />
            )}
            <span className="ed-sb-num">{num}</span>
            <Icon size={15} className="ed-sb-icon" />
            <div className="ed-sb-labels">
              <span className="ed-sb-label">{item.label}</span>
              <span className="ed-sb-sub">{item.sub}</span>
            </div>
          </button>
        );
      })}
    </div>
  );
}

export default function Sidebar({ role = 'user' }) {
  const location = useLocation();
  const navigate = useNavigate();
  const [time, setTime] = useState(new Date());
  const [open, setOpen] = useState(false);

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

      <aside className={`sidebar ed-sb ${open ? 'open' : ''}`}>
        {/* Masthead */}
        <div className="ed-sb-masthead">
          <div className="ed-sb-mark"><Shield size={16} /></div>
          <div>
            <div className="ed-sb-brand">TrustFlow</div>
            <div className="ed-sb-brand-sub">SOC · Vol. I · Issue 07</div>
          </div>
        </div>

        {/* Live pulse strip */}
        <div className="ed-sb-live">
          <div className="ed-sb-live-dot" />
          <span>LIVE</span>
          <span className="ed-sb-live-spacer" />
          <span className="ed-sb-live-time">{timeStr}</span>
        </div>

        {/* Nav */}
        <nav className="ed-sb-nav">
          <NavGroup groupKey="operations" items={ops}   location={location} navigate={navigate} />
          <NavGroup groupKey="developer"  items={dev}   location={location} navigate={navigate} />
          <NavGroup groupKey="admin"      items={admin} location={location} navigate={navigate} />
        </nav>

        {/* Colophon */}
        <div className="ed-sb-colophon">
          <div className="ed-sb-colophon-line">AUTONOMOUS DEFENSE</div>
          <div className="ed-sb-colophon-tag">// detection · active</div>
          <div className="ed-sb-colophon-ver">v4.0.0 · MIT</div>
        </div>
      </aside>
    </>
  );
}
