import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { User, Shield, Bell, Key, Check, Lock, Smartphone, AlertTriangle } from 'lucide-react';
import { authMe, authMfaSetup, authMfaVerify, authMfaDisable } from '../api/client';

export default function SettingsPage({ onUserUpdated }) {
  const navigate = useNavigate();
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  // MFA flow state
  const [mfaSetupData, setMfaSetupData] = useState(null);
  const [mfaCode, setMfaCode] = useState('');
  const [currentPassword, setCurrentPassword] = useState('');
  const [disableMode, setDisableMode] = useState(false);
  const [mfaBusy, setMfaBusy] = useState(false);

  const loadUser = async () => {
    setError('');
    try {
      const data = await authMe();
      const u = data?.user || null;
      setUser(u);
      if (u && onUserUpdated) onUserUpdated(u);
      if (u) localStorage.setItem('tp_user', JSON.stringify(u));
    } catch (err) {
      setError(err?.response?.data?.detail || 'Unable to load account details.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadUser();
  }, []);

  const handleStartMfaSetup = async () => {
    setError('');
    setNotice('');
    setMfaBusy(true);
    try {
      const data = await authMfaSetup(user?.mfa_enabled ? currentPassword : '');
      setMfaSetupData(data);
      setMfaCode('');
      setDisableMode(false);
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to initiate MFA setup.');
    } finally {
      setMfaBusy(false);
    }
  };

  const handleVerifyMfa = async (e) => {
    e.preventDefault();
    setError('');
    setNotice('');
    setMfaBusy(true);
    try {
      await authMfaVerify(mfaCode.trim());
      setNotice('Two-factor authentication enabled successfully.');
      setMfaSetupData(null);
      setMfaCode('');
      setCurrentPassword('');
      await loadUser();
    } catch (err) {
      setError(err?.response?.data?.detail || 'Invalid verification code.');
    } finally {
      setMfaBusy(false);
    }
  };

  const handleDisableMfa = async (e) => {
    e.preventDefault();
    setError('');
    setNotice('');
    setMfaBusy(true);
    try {
      await authMfaDisable(currentPassword, mfaCode.trim());
      setNotice('Two-factor authentication disabled.');
      setDisableMode(false);
      setMfaCode('');
      setCurrentPassword('');
      await loadUser();
    } catch (err) {
      setError(err?.response?.data?.detail || 'Could not disable MFA. Verify your password and code.');
    } finally {
      setMfaBusy(false);
    }
  };

  if (loading) {
    return (
      <div className="page-enter" style={{ padding: 40, textAlign: 'center', color: 'var(--text-muted)' }}>
        Loading account settings...
      </div>
    );
  }

  return (
    <div className="page-enter" style={{ minHeight: '100vh', paddingBottom: 60 }}>
      <div className="ed-page-head">
        <div className="ed-page-head-top">
          <div className="ed-page-head-eyebrow">§ SYSTEM · ACCOUNT &amp; SECURITY</div>
          <div className="ed-page-head-meta">SETTINGS</div>
        </div>
        <h1 className="ed-page-head-title">
          Account <em>Settings.</em>
        </h1>
        <div className="ed-page-head-dek">
          Inspect your account profile, manage real TOTP multi-factor authentication, and jump to keys or notification rules.
        </div>
      </div>

      {error && (
        <div style={{
          maxWidth: 880,
          marginBottom: 16,
          padding: '10px 14px',
          borderRadius: 'var(--radius-sm)',
          background: 'rgba(185,28,28,0.1)',
          border: '1px solid rgba(185,28,28,0.3)',
          color: 'var(--accent-red)',
          fontSize: '0.84rem',
          display: 'flex',
          alignItems: 'center',
          gap: 8,
        }}>
          <AlertTriangle size={15} /> {error}
        </div>
      )}

      {notice && (
        <div style={{
          maxWidth: 880,
          marginBottom: 16,
          padding: '10px 14px',
          borderRadius: 'var(--radius-sm)',
          background: 'rgba(5,150,105,0.1)',
          border: '1px solid rgba(5,150,105,0.3)',
          color: 'var(--accent-green)',
          fontSize: '0.84rem',
          display: 'flex',
          alignItems: 'center',
          gap: 8,
        }}>
          <Check size={15} /> {notice}
        </div>
      )}

      <div style={{ display: 'flex', flexDirection: 'column', gap: 24, maxWidth: 880 }}>
        {/* Section 1: Profile */}
        <div style={{
          background: 'var(--bg-elevated)',
          border: '1px solid var(--border-mid)',
          borderRadius: 'var(--radius-lg)',
          padding: '24px 28px',
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 20 }}>
            <User size={18} style={{ color: 'var(--accent)' }} />
            <h2 style={{ fontFamily: 'var(--font-display)', fontSize: '1.2rem', color: 'var(--text-primary)', margin: 0 }}>
              Account Profile
            </h2>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 20 }}>
            <div>
              <label style={{ display: 'block', fontFamily: 'var(--font-mono)', fontSize: '0.7rem', color: 'var(--text-muted)', letterSpacing: '0.1em', textTransform: 'uppercase', marginBottom: 8 }}>
                Display Name
              </label>
              <input
                type="text"
                className="input"
                value={user?.display_name || ''}
                disabled
                style={{ width: '100%', opacity: 0.85, cursor: 'not-allowed' }}
              />
            </div>

            <div>
              <label style={{ display: 'block', fontFamily: 'var(--font-mono)', fontSize: '0.7rem', color: 'var(--text-muted)', letterSpacing: '0.1em', textTransform: 'uppercase', marginBottom: 8 }}>
                Email Address
              </label>
              <input
                type="email"
                className="input"
                value={user?.email || ''}
                disabled
                style={{ width: '100%', opacity: 0.85, cursor: 'not-allowed' }}
              />
            </div>
          </div>

          <div style={{ marginTop: 18, display: 'flex', alignItems: 'center', gap: 12 }}>
            <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.7rem', color: 'var(--text-muted)', letterSpacing: '0.1em' }}>ROLE:</span>
            <span style={{
              fontFamily: 'var(--font-mono)',
              fontSize: '0.7rem',
              padding: '3px 10px',
              borderRadius: 100,
              border: '1px solid var(--accent)',
              color: 'var(--accent)',
              fontWeight: 600,
              letterSpacing: '0.1em',
              textTransform: 'uppercase',
            }}>
              {user?.role || 'user'}
            </span>
          </div>
        </div>

        {/* Section 2: Security & MFA */}
        <div style={{
          background: 'var(--bg-elevated)',
          border: '1px solid var(--border-mid)',
          borderRadius: 'var(--radius-lg)',
          padding: '24px 28px',
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 20 }}>
            <Shield size={18} style={{ color: 'var(--accent)' }} />
            <h2 style={{ fontFamily: 'var(--font-display)', fontSize: '1.2rem', color: 'var(--text-primary)', margin: 0 }}>
              Security &amp; Authentication
            </h2>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div style={{
              padding: '16px 18px',
              background: 'var(--bg-surface)',
              borderRadius: 'var(--radius-md)',
              border: '1px solid var(--border-dim)',
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
                <div>
                  <div style={{ fontSize: '0.92rem', fontWeight: 600, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 8 }}>
                    <Smartphone size={15} style={{ color: 'var(--accent)' }} /> Multi-Factor Authentication (TOTP)
                  </div>
                  <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: 2 }}>
                    {user?.mfa_enabled
                      ? 'Enabled. An authenticator code is required on every login.'
                      : 'Disabled. Add an authenticator app (RFC 6238 TOTP) to protect your account.'}
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span style={{
                    padding: '4px 10px',
                    borderRadius: 100,
                    fontFamily: 'var(--font-mono)',
                    fontSize: '0.68rem',
                    fontWeight: 600,
                    border: `1px solid ${user?.mfa_enabled ? 'var(--accent-green)' : 'var(--border-mid)'}`,
                    color: user?.mfa_enabled ? 'var(--accent-green)' : 'var(--text-muted)',
                  }}>
                    {user?.mfa_enabled ? 'ENABLED' : 'DISABLED'}
                  </span>
                  {!user?.mfa_enabled && !mfaSetupData && (
                    <button type="button" className="btn btn-primary" onClick={handleStartMfaSetup} disabled={mfaBusy} style={{ fontSize: '0.78rem', padding: '6px 14px' }}>
                      {mfaBusy ? 'Starting...' : 'Set Up MFA'}
                    </button>
                  )}
                  {user?.mfa_enabled && !disableMode && (
                    <button type="button" className="btn btn-danger" onClick={() => { setDisableMode(true); setError(''); }} style={{ fontSize: '0.78rem', padding: '6px 14px' }}>
                      Disable MFA
                    </button>
                  )}
                </div>
              </div>

              {/* Enrollment flow */}
              {mfaSetupData && (
                <form onSubmit={handleVerifyMfa} style={{ marginTop: 18, paddingTop: 16, borderTop: '1px solid var(--border-dim)', display: 'grid', gridTemplateColumns: 'auto 1fr', gap: 20, alignItems: 'start' }}>
                  {mfaSetupData.qr_code && (
                    <img
                      src={mfaSetupData.qr_code}
                      alt="MFA QR Code"
                      style={{ width: 156, height: 156, borderRadius: 8, background: '#fff', padding: 6 }}
                    />
                  )}
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                    <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
                      Scan the QR code with your authenticator app, or enter this secret manually:
                      <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.82rem', color: 'var(--text-primary)', marginTop: 4, userSelect: 'all' }}>
                        {mfaSetupData.secret}
                      </div>
                    </div>
                    {Array.isArray(mfaSetupData.backup_codes) && mfaSetupData.backup_codes.length > 0 && (
                      <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                        Save these one-time backup codes in a secure password manager (shown once):
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, minmax(70px, 1fr))', gap: 6, marginTop: 6, fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>
                          {mfaSetupData.backup_codes.map(c => (
                            <span key={c} style={{ padding: '4px 6px', borderRadius: 4, background: 'var(--bg-elevated)', border: '1px solid var(--border-dim)', textAlign: 'center' }}>{c}</span>
                          ))}
                        </div>
                      </div>
                    )}
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                      <input
                        type="text"
                        className="input"
                        placeholder="6-digit TOTP code"
                        value={mfaCode}
                        onChange={e => setMfaCode(e.target.value)}
                        required
                        style={{ maxWidth: 180 }}
                      />
                      <button type="submit" className="btn btn-primary" disabled={mfaBusy} style={{ fontSize: '0.78rem', padding: '8px 16px' }}>
                        {mfaBusy ? 'Verifying...' : 'Verify & Enable'}
                      </button>
                      <button type="button" className="btn btn-ghost" onClick={() => setMfaSetupData(null)} style={{ fontSize: '0.78rem', padding: '8px 12px' }}>
                        Cancel
                      </button>
                    </div>
                  </div>
                </form>
              )}

              {/* Disable flow */}
              {disableMode && (
                <form onSubmit={handleDisableMfa} style={{ marginTop: 18, paddingTop: 16, borderTop: '1px solid var(--border-dim)', display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
                  <input
                    type="password"
                    className="input"
                    placeholder="Current password"
                    value={currentPassword}
                    onChange={e => setCurrentPassword(e.target.value)}
                    required
                    style={{ maxWidth: 220 }}
                  />
                  <input
                    type="text"
                    className="input"
                    placeholder="6-digit TOTP code"
                    value={mfaCode}
                    onChange={e => setMfaCode(e.target.value)}
                    required
                    style={{ maxWidth: 160 }}
                  />
                  <button type="submit" className="btn btn-danger" disabled={mfaBusy} style={{ fontSize: '0.78rem', padding: '8px 16px' }}>
                    {mfaBusy ? 'Disabling...' : 'Confirm Disable'}
                  </button>
                  <button type="button" className="btn btn-ghost" onClick={() => { setDisableMode(false); setCurrentPassword(''); setMfaCode(''); }} style={{ fontSize: '0.78rem', padding: '8px 12px' }}>
                    Cancel
                  </button>
                </form>
              )}
            </div>

            {/* Session Policy (read-only factual statement) */}
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '12px 18px', background: 'var(--bg-surface)', borderRadius: 'var(--radius-md)', border: '1px solid var(--border-dim)' }}>
              <div>
                <div style={{ fontSize: '0.92rem', fontWeight: 600, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Lock size={15} style={{ color: 'var(--accent)' }} /> Session Lifetime Policy
                </div>
                <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: 2 }}>
                  Access tokens expire in 30 minutes and rotate using 7-day refresh tokens. Signing out revokes your session server-side.
                </div>
              </div>
            </div>

            {/* Quick Links */}
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '12px 18px', background: 'var(--bg-surface)', borderRadius: 'var(--radius-md)', border: '1px solid var(--border-dim)' }}>
              <div>
                <div style={{ fontSize: '0.92rem', fontWeight: 600, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Key size={15} style={{ color: 'var(--accent)' }} /> Ingestion API Keys
                </div>
                <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: 2 }}>
                  Create or revoke application-scoped SDK telemetry keys.
                </div>
              </div>
              <button type="button" className="btn btn-ghost" onClick={() => navigate('/api-keys')} style={{ fontSize: '0.78rem', padding: '6px 14px' }}>
                Manage Keys →
              </button>
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '12px 18px', background: 'var(--bg-surface)', borderRadius: 'var(--radius-md)', border: '1px solid var(--border-dim)' }}>
              <div>
                <div style={{ fontSize: '0.92rem', fontWeight: 600, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Bell size={15} style={{ color: 'var(--accent)' }} /> Alert &amp; Notification Channels
                </div>
                <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: 2 }}>
                  Configure real Email, Slack, Telegram, Webhook, and SIEM forwarding rules.
                </div>
              </div>
              <button type="button" className="btn btn-ghost" onClick={() => navigate('/notifications')} style={{ fontSize: '0.78rem', padding: '6px 14px' }}>
                Configure Alerts →
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
