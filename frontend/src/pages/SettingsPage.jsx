import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { User, Shield, Bell, Key, Globe, Check, Save, Lock, Smartphone, Server } from 'lucide-react';

function getStoredUser() {
  try { return JSON.parse(localStorage.getItem('tp_user') || 'null'); } catch { return null; }
}

export default function SettingsPage() {
  const user = getStoredUser() || { display_name: 'Gadwal Muzammil', email: 'admin@trustflow.local', role: 'admin' };
  const navigate = useNavigate();

  const [displayName, setDisplayName] = useState(user.display_name || user.email || 'Gadwal Muzammil');
  const [email] = useState(user.email || 'admin@trustflow.local');
  const [mfaEnabled, setMfaEnabled] = useState(true);
  const [notifyCritical, setNotifyCritical] = useState(true);
  const [notifyDigest, setNotifyDigest] = useState(false);
  const [sessionTimeout, setSessionTimeout] = useState('24h');
  const [saved, setSaved] = useState(false);

  const handleSave = (e) => {
    e.preventDefault();
    try {
      const updatedUser = { ...user, display_name: displayName };
      localStorage.setItem('tp_user', JSON.stringify(updatedUser));
    } catch {}
    setSaved(true);
    setTimeout(() => setSaved(false), 2500);
  };

  return (
    <div className="page-enter" style={{ minHeight: '100vh', paddingBottom: 60 }}>
      {/* ── Page Header ── */}
      <div className="ed-page-head">
        <div className="ed-page-head-top">
          <div className="ed-page-head-eyebrow">§ SYSTEM · USER & TENANT PREFERENCES</div>
          <div className="ed-page-head-meta">SETTINGS V4.2</div>
        </div>
        <h1 className="ed-page-head-title">
          Account <em>Settings.</em>
        </h1>
        <div className="ed-page-head-dek">
          Manage your personal profile, security options, tenant environment, and notification rules.
        </div>
      </div>

      <form onSubmit={handleSave} style={{ display: 'flex', flexDirection: 'column', gap: 32, maxWidth: 880 }}>
        
        {/* ── Section 1: Profile Information ── */}
        <div style={{
          background: 'var(--bg-elevated)',
          border: '1px solid var(--border-mid)',
          borderRadius: 'var(--radius-lg)',
          padding: '24px 28px',
          boxShadow: 'var(--shadow-sm)'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 20 }}>
            <User size={18} style={{ color: 'var(--accent)' }} />
            <h2 style={{ fontFamily: 'var(--font-display)', fontSize: '1.25rem', color: 'var(--text-primary)', margin: 0 }}>
              Profile Information
            </h2>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 20 }}>
            <div>
              <label style={{ display: 'block', fontFamily: 'var(--font-mono)', fontSize: '0.7rem', color: 'var(--text-muted)', letterSpacing: '0.1em', uppercase: 'true', marginBottom: 8 }}>
                DISPLAY NAME
              </label>
              <input
                type="text"
                className="input"
                value={displayName}
                onChange={e => setDisplayName(e.target.value)}
                style={{ width: '100%' }}
              />
            </div>

            <div>
              <label style={{ display: 'block', fontFamily: 'var(--font-mono)', fontSize: '0.7rem', color: 'var(--text-muted)', letterSpacing: '0.1em', uppercase: 'true', marginBottom: 8 }}>
                EMAIL ADDRESS
              </label>
              <input
                type="email"
                className="input"
                value={email}
                disabled
                style={{ width: '100%', opacity: 0.7, cursor: 'not-allowed', background: 'rgba(20,17,15,0.04)' }}
              />
            </div>
          </div>

          <div style={{ marginTop: 20, display: 'flex', alignItems: 'center', gap: 12 }}>
            <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.7rem', color: 'var(--text-muted)', letterSpacing: '0.1em' }}>ROLE:</span>
            <span style={{
              fontFamily: 'var(--font-mono)', fontSize: '0.7rem', padding: '3px 10px',
              borderRadius: 100, border: '1px solid var(--accent)', color: 'var(--accent)',
              fontWeight: 600, letterSpacing: '0.1em', textTransform: 'uppercase'
            }}>
              {user?.role || 'admin'}
            </span>
          </div>
        </div>

        {/* ── Section 2: Security & Authentication ── */}
        <div style={{
          background: 'var(--bg-elevated)',
          border: '1px solid var(--border-mid)',
          borderRadius: 'var(--radius-lg)',
          padding: '24px 28px',
          boxShadow: 'var(--shadow-sm)'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 20 }}>
            <Shield size={18} style={{ color: 'var(--accent)' }} />
            <h2 style={{ fontFamily: 'var(--font-display)', fontSize: '1.25rem', color: 'var(--text-primary)', margin: 0 }}>
              Security &amp; Authentication
            </h2>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
            {/* MFA Toggle */}
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '12px 16px', background: 'var(--bg-surface)', borderRadius: 'var(--radius-md)', border: '1px solid var(--border-dim)' }}>
              <div>
                <div style={{ fontFamily: 'var(--font-body)', fontSize: '0.92rem', fontWeight: 600, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Smartphone size={15} style={{ color: 'var(--accent)' }} /> Multi-Factor Authentication (MFA)
                </div>
                <div style={{ fontFamily: 'var(--font-body)', fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: 2 }}>
                  Require TOTP authenticator token for every dashboard login.
                </div>
              </div>
              <button
                type="button"
                onClick={() => setMfaEnabled(!mfaEnabled)}
                style={{
                  padding: '6px 14px', borderRadius: 100,
                  border: mfaEnabled ? '1px solid var(--accent-green)' : '1px solid var(--border-mid)',
                  background: mfaEnabled ? 'rgba(5, 150, 105, 0.1)' : 'transparent',
                  color: mfaEnabled ? 'var(--accent-green)' : 'var(--text-muted)',
                  fontFamily: 'var(--font-mono)', fontSize: '0.75rem', fontWeight: 600,
                  cursor: 'pointer', transition: 'all 0.2s'
                }}
              >
                {mfaEnabled ? '● ENABLED' : 'DISABLED'}
              </button>
            </div>

            {/* Session Timeout */}
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '12px 16px', background: 'var(--bg-surface)', borderRadius: 'var(--radius-md)', border: '1px solid var(--border-dim)' }}>
              <div>
                <div style={{ fontFamily: 'var(--font-body)', fontSize: '0.92rem', fontWeight: 600, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Lock size={15} style={{ color: 'var(--accent)' }} /> Session Inactivity Timeout
                </div>
                <div style={{ fontFamily: 'var(--font-body)', fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: 2 }}>
                  Automatically revoke JWT access token after period of inactivity.
                </div>
              </div>
              <select
                className="input"
                value={sessionTimeout}
                onChange={e => setSessionTimeout(e.target.value)}
                style={{ width: 140, padding: '6px 12px', fontSize: '0.82rem' }}
              >
                <option value="1h">1 Hour</option>
                <option value="8h">8 Hours</option>
                <option value="24h">24 Hours</option>
                <option value="7d">7 Days</option>
              </select>
            </div>

            {/* Quick Link to API Keys */}
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '12px 16px', background: 'var(--bg-surface)', borderRadius: 'var(--radius-md)', border: '1px solid var(--border-dim)' }}>
              <div>
                <div style={{ fontFamily: 'var(--font-body)', fontSize: '0.92rem', fontWeight: 600, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Key size={15} style={{ color: 'var(--accent)' }} /> Ingestion API Keys
                </div>
                <div style={{ fontFamily: 'var(--font-body)', fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: 2 }}>
                  Manage active SDK telemetry keys (<code style={{ fontFamily: 'var(--font-mono)' }}>tf_live_*</code>).
                </div>
              </div>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => navigate('/api-keys')}
                style={{ fontSize: '0.78rem', padding: '6px 14px' }}
              >
                Manage API Keys →
              </button>
            </div>
          </div>
        </div>

        {/* ── Section 3: Notification Rules ── */}
        <div style={{
          background: 'var(--bg-elevated)',
          border: '1px solid var(--border-mid)',
          borderRadius: 'var(--radius-lg)',
          padding: '24px 28px',
          boxShadow: 'var(--shadow-sm)'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 20 }}>
            <Bell size={18} style={{ color: 'var(--accent)' }} />
            <h2 style={{ fontFamily: 'var(--font-display)', fontSize: '1.25rem', color: 'var(--text-primary)', margin: 0 }}>
              Notification Alerts
            </h2>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: 12, cursor: 'pointer', fontFamily: 'var(--font-body)', fontSize: '0.9rem', color: 'var(--text-primary)' }}>
              <input
                type="checkbox"
                checked={notifyCritical}
                onChange={e => setNotifyCritical(e.target.checked)}
                style={{ width: 18, height: 18, accentColor: 'var(--accent)' }}
              />
              Instant alerts for Critical severity security threats (Risk Score &gt; 80)
            </label>

            <label style={{ display: 'flex', alignItems: 'center', gap: 12, cursor: 'pointer', fontFamily: 'var(--font-body)', fontSize: '0.9rem', color: 'var(--text-primary)' }}>
              <input
                type="checkbox"
                checked={notifyDigest}
                onChange={e => setNotifyDigest(e.target.checked)}
                style={{ width: 18, height: 18, accentColor: 'var(--accent)' }}
              />
              Daily executive SOC posture digest &amp; MTTR summary report
            </label>
          </div>
        </div>

        {/* ── Save Action Bar ── */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
          <button type="submit" className="btn btn-primary" style={{ padding: '10px 24px', fontSize: '0.9rem' }}>
            <Save size={16} /> Save Settings
          </button>
          {saved && (
            <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.82rem', color: 'var(--accent-green)', display: 'flex', alignItems: 'center', gap: 6 }}>
              <Check size={16} /> Preferences updated successfully!
            </span>
          )}
        </div>

      </form>
    </div>
  );
}
