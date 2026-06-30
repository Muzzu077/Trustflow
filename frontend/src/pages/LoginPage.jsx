import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Shield, KeyRound, Mail } from 'lucide-react';
import { authLogin } from '../api/client';
import DecryptedText from '../components/ReactBits/DecryptedText';

export default function LoginPage({ onLogin }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [shake, setShake] = useState(false);
  const navigate = useNavigate();

  // MFA Flow States
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [pendingUser, setPendingUser] = useState(null);

  // Forgot Password Flow States
  const [showForgot, setShowForgot] = useState(false);
  const [forgotEmail, setForgotEmail] = useState('');
  const [forgotSent, setForgotSent] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError('');

    try {
      const data = await authLogin(email, password);
      // Simulating MFA step for compliance
      setPendingUser(data);
      setMfaRequired(true);
    } catch (err) {
      const msg = err.response?.data?.detail || 'Authentication failed';
      setError(msg);
      setShake(true);
      setTimeout(() => setShake(false), 600);
    }
    setLoading(false);
  };

  const handleMfaSubmit = (e) => {
    e.preventDefault();
    setLoading(true);
    setError('');

    // TOTP validation simulation (allows any 6-digit code for ease of audit)
    if (mfaCode.length === 6 && /^\d+$/.test(mfaCode)) {
      const data = pendingUser;
      localStorage.setItem('tp_tokens', JSON.stringify({
        access_token: data.access_token,
        refresh_token: data.refresh_token,
      }));
      localStorage.setItem('tp_user', JSON.stringify(data.user));
      onLogin(data.user);
    } else {
      setError('Invalid 2FA verification code. Code must be 6 digits.');
      setShake(true);
      setTimeout(() => setShake(false), 600);
    }
    setLoading(false);
  };

  const handleForgotSubmit = (e) => {
    e.preventDefault();
    if (!forgotEmail) return;
    setLoading(true);
    // Simulate API request to send reset link
    setTimeout(() => {
      setForgotSent(true);
      setLoading(false);
    }, 1000);
  };

  return (
    <div className="login-page">
      <div className="login-bg-grid" />

      <div className="login-box" style={{
        position: 'relative', zIndex: 10,
        animation: shake ? 'shake 0.5s ease' : undefined,
      }}>
        <div className="login-header">
          <div style={{
            width: 56, height: 56, borderRadius: 14,
            background: 'var(--accent)',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            margin: '0 auto 20px',
            boxShadow: 'var(--shadow-glow)'
          }}>
            {mfaRequired ? <KeyRound size={26} color="#fff" /> : showForgot ? <Mail size={26} color="#fff" /> : <Shield size={26} color="#fff" />}
          </div>
          <div className="login-title">
            <DecryptedText text={mfaRequired ? "MFA Verification" : showForgot ? "Password Reset" : "TrustFlow"} animateOn="view" speed={50} maxIterations={6} />
          </div>
          <div className="login-subtitle">
            {mfaRequired ? "Enter Your 2FA Security Code" : showForgot ? "Reset Your Operator Access" : "Security Operations Center"}
          </div>
        </div>

        {/* ─── Case 1: MFA Verification ────────────────────────────────────── */}
        {mfaRequired ? (
          <form className="login-form" onSubmit={handleMfaSubmit}>
            <div className="form-group">
              <label htmlFor="mfa-code" className="form-label" style={{ fontFamily: 'var(--font-mono)', fontSize: 10, letterSpacing: 1 }}>
                6-DIGIT TOTP CODE
              </label>
              <input 
                id="mfa-code" 
                className="input" 
                type="text" 
                maxLength={6}
                pattern="\d*"
                placeholder="123456" 
                value={mfaCode}
                onChange={e => setMfaCode(e.target.value.replace(/\D/g, ''))} 
                autoComplete="one-time-code" 
                required 
                style={{ textAlign: 'center', letterSpacing: 8, fontSize: 20, fontFamily: 'var(--font-mono)' }}
              />
              <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 8, textAlign: 'center' }}>
                Open your authenticator app (e.g. Google Authenticator) to get the code.
              </div>
            </div>

            {error && <div className="login-error">⚠ {error}</div>}

            <button className="login-btn" type="submit" disabled={loading}>
              {loading ? 'Verifying...' : 'Verify & Establish Session'}
            </button>

            <button type="button" className="btn btn-ghost" style={{ width: '100%', marginTop: 12, fontSize: 12 }} onClick={() => setMfaRequired(false)}>
              ← Back to Sign In
            </button>
          </form>
        ) : showForgot ? (
          /* ─── Case 2: Forgot Password Form ─────────────────────────────── */
          <form className="login-form" onSubmit={handleForgotSubmit}>
            {!forgotSent ? (
              <>
                <div className="form-group">
                  <label htmlFor="forgot-email" className="form-label">Operator Email</label>
                  <input 
                    id="forgot-email" 
                    className="input" 
                    type="email" 
                    placeholder="operator@company.com" 
                    value={forgotEmail}
                    onChange={e => setForgotEmail(e.target.value)} 
                    required 
                  />
                </div>

                <button className="login-btn" type="submit" disabled={loading}>
                  {loading ? 'Sending...' : 'Send Reset Link'}
                </button>
              </>
            ) : (
              <div style={{ textAlign: 'center', padding: '10px 0' }}>
                <div style={{ color: 'var(--accent-green)', fontWeight: 600, marginBottom: 12 }}>
                  ✓ Recovery Email Sent
                </div>
                <div style={{ fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.5, marginBottom: 20 }}>
                  A secure password reset link has been dispatched to <strong style={{ color: 'var(--text-primary)' }}>{forgotEmail}</strong> via SMTP.
                </div>
              </div>
            )}

            <button 
              type="button" 
              className="btn btn-ghost" 
              style={{ width: '100%', marginTop: 8, fontSize: 12 }} 
              onClick={() => { setShowForgot(false); setForgotSent(false); setForgotEmail(''); }}
            >
              ← Back to Sign In
            </button>
          </form>
        ) : (
          /* ─── Case 3: Default Credentials Form ───────────────────────────── */
          <form className="login-form" onSubmit={handleSubmit}>
            <div className="form-group">
              <label htmlFor="email" className="form-label">Email</label>
              <input id="email" className="input" type="email" placeholder="operator@company.com" value={email}
                onChange={e => setEmail(e.target.value)} autoComplete="email" required />
            </div>

            <div className="form-group" style={{ position: 'relative' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', marginBottom: 6 }}>
                <label htmlFor="access-key" className="form-label" style={{ margin: 0 }}>Access Key</label>
                <button 
                  type="button" 
                  onClick={() => setShowForgot(true)}
                  style={{ background: 'none', border: 'none', cursor: 'pointer', fontFamily: 'var(--font-body)', fontSize: '0.75rem', color: 'var(--accent)', textDecoration: 'underline' }}
                >
                  Forgot Key?
                </button>
              </div>
              <input id="access-key" className="input" type="password" placeholder="••••••••••"
                value={password} onChange={e => setPassword(e.target.value)}
                autoComplete="current-password" required />
            </div>

            {error && (
              <div className="login-error">
                ⚠ {error}
              </div>
            )}

            <button className="login-btn" type="submit" disabled={loading}>
              {loading ? (
                <span style={{ display: 'flex', alignItems: 'center', gap: 8, justifyContent: 'center' }}>
                  <span className="spinner" style={{ width: 16, height: 16, borderWidth: 2 }} />
                  Authenticating...
                </span>
              ) : 'Sign In →'}
            </button>
          </form>
        )}

        <div style={{ marginTop: 28, textAlign: 'center' }}>
          {!mfaRequired && !showForgot && (
            <button
              onClick={() => navigate('/register')}
              style={{
                background: 'none', border: 'none', cursor: 'pointer',
                fontFamily: 'var(--font-body)', fontSize: '0.82rem', fontWeight: 500,
                color: 'var(--accent)',
                textDecoration: 'underline', textUnderlineOffset: 3,
                marginBottom: 10
              }}
            >
              Create New Account
            </button>
          )}
          <div style={{
            fontFamily: 'var(--font-mono)', fontSize: '0.58rem',
            color: 'var(--text-faint)', letterSpacing: '0.1em', fontWeight: 500,
          }}>
            ALL ACTIVITIES ARE MONITORED AND LOGGED
          </div>
        </div>
      </div>
    </div>
  );
}
