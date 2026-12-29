import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { motion } from 'framer-motion';
import { Shield, KeyRound, Mail, ArrowRight, ArrowLeft } from 'lucide-react';
import { authLogin, authForgotPassword, authMfaLogin } from '../api/client';

import '../design/editorial.css';
import '../design/auth.css';
import CustomCursor from '../design/CustomCursor';
import AuthMasthead from '../design/AuthMasthead';
import AuthAside from '../design/AuthAside';

const EASE = [0.22, 1, 0.36, 1];

export default function LoginPage({ onLogin }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [shake, setShake] = useState(false);
  const navigate = useNavigate();

  // MFA + Forgot state
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [pendingUser, setPendingUser] = useState(null);
  const [mfaToken, setMfaToken] = useState('');  // server-issued mfa_pending JWT
  const [showForgot, setShowForgot] = useState(false);
  const [forgotEmail, setForgotEmail] = useState('');
  const [forgotSent, setForgotSent] = useState(false);

  useEffect(() => {
    document.body.classList.add('ed-theme');
    return () => document.body.classList.remove('ed-theme');
  }, []);

  const triggerShake = () => {
    setShake(true);
    setTimeout(() => setShake(false), 500);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError('');
    try {
      const data = await authLogin(email, password);
      if (data.mfa_required) {
        // Server returned an mfa_pending token — real MFA required
        setMfaToken(data.mfa_token || '');
        setPendingUser(null);
      } else {
        // No MFA configured — tokens returned directly, skip MFA step
        localStorage.setItem('tp_tokens', JSON.stringify({
          access_token: data.access_token,
          refresh_token: data.refresh_token,
        }));
        localStorage.setItem('tp_user', JSON.stringify(data.user));
        onLogin(data.user);
        return;
      }
      setMfaRequired(true);
    } catch (err) {
      setError(err.response?.data?.detail || 'Authentication failed');
      triggerShake();
    }
    setLoading(false);
  };

  const handleMfaSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError('');
    if (!mfaCode || mfaCode.length !== 6 || !/^\d+$/.test(mfaCode)) {
      setError('Verification code must be exactly 6 digits.');
      triggerShake();
      setLoading(false);
      return;
    }
    try {
      // Verify TOTP code server-side — never trust client-only validation
      const data = await authMfaLogin(mfaToken, mfaCode);
      localStorage.setItem('tp_tokens', JSON.stringify({
        access_token: data.access_token,
        refresh_token: data.refresh_token,
      }));
      localStorage.setItem('tp_user', JSON.stringify(data.user));
      onLogin(data.user);
    } catch (err) {
      setError(err.response?.data?.detail || 'Invalid verification code.');
      triggerShake();
    }
    setLoading(false);
  };

  const handleForgotSubmit = async (e) => {
    e.preventDefault();
    if (!forgotEmail) return;
    setLoading(true);
    setError('');
    try {
      // Endpoint is intentionally silent about whether the email exists —
      // we always show the same success state to prevent user enumeration.
      await authForgotPassword(forgotEmail);
      setForgotSent(true);
    } catch (err) {
      // Only surface real errors (rate limits, network); otherwise stay silent.
      const status = err.response?.status;
      if (status === 429) {
        setError('Too many attempts. Please wait a minute and try again.');
        triggerShake();
      } else if (status && status >= 500) {
        setError('Server error — please try again in a moment.');
        triggerShake();
      } else {
        // Treat non-500s as success to avoid leaking existence.
        setForgotSent(true);
      }
    }
    setLoading(false);
  };

  const mode = mfaRequired ? 'mfa' : showForgot ? 'forgot' : 'sign-in';
  const modeMeta = {
    'sign-in': {
      eyebrow: '§ ACCESS · SIGN IN',
      title: <>Return to <em>your</em> operations deck.</>,
      icon: Shield,
    },
    mfa: {
      eyebrow: '§ ACCESS · TWO-FACTOR',
      title: <>One more <em>proof</em> and you're in.</>,
      icon: KeyRound,
    },
    forgot: {
      eyebrow: '§ ACCESS · RECOVERY',
      title: <>Let's <em>reclaim</em> that key.</>,
      icon: Mail,
    },
  };
  const meta = modeMeta[mode];

  return (
    <div className="auth-root">
      <CustomCursor />
      <AuthMasthead />

      <div className="auth-shell">
        {/* Left column — editorial narrative */}
        <AuthAside
          eyebrow={meta.eyebrow}
          title={meta.title}
          copy="TrustFlow is a multi-tenant SOC platform. Ship logs, catch threats, and let SOAR playbooks close the loop before your analysts see the alert."
        />

        {/* Right column — form */}
        <motion.section
          className={`auth-card ${shake ? 'shake' : ''}`}
          initial={{ opacity: 0, y: 24 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.8, ease: EASE }}
        >
          <div className="auth-card-eyebrow ed-mono">STEP 01 · CREDENTIALS</div>
          <div className="auth-card-icon"><meta.icon size={20} /></div>
          <h1 className="auth-card-title ed-hed">
            {mode === 'sign-in' && 'Sign in'}
            {mode === 'mfa' && 'Verify your code'}
            {mode === 'forgot' && (forgotSent ? 'Check your inbox' : 'Reset access')}
          </h1>
          <p className="auth-card-sub">
            {mode === 'sign-in' && 'Use the email and access key you registered with.'}
            {mode === 'mfa' && 'Open your authenticator app and enter the 6-digit code.'}
            {mode === 'forgot' && !forgotSent && 'We\'ll send a signed reset link to your registered email.'}
            {mode === 'forgot' && forgotSent && <>A recovery link was dispatched to <strong>{forgotEmail}</strong> via SMTP.</>}
          </p>

          {/* ── Sign-in form ────────────────────────────────────────── */}
          {mode === 'sign-in' && (
            <form onSubmit={handleSubmit} className="auth-form">
              <div className="auth-field">
                <label htmlFor="email" className="auth-label">Email</label>
                <input
                  id="email"
                  className="auth-input"
                  type="email"
                  autoComplete="email"
                  placeholder="operator@company.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </div>

              <div className="auth-field">
                <div className="auth-label-row">
                  <label htmlFor="access-key" className="auth-label">Access Key</label>
                  <button type="button" className="auth-linkbtn" onClick={() => setShowForgot(true)} data-cursor="hover">
                    Forgot key?
                  </button>
                </div>
                <input
                  id="access-key"
                  className="auth-input"
                  type="password"
                  autoComplete="current-password"
                  placeholder="••••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </div>

              {error && <div className="auth-error">⚠ {error}</div>}

              <button className="ed-btn ed-btn-primary auth-cta" type="submit" disabled={loading}>
                {loading ? 'Authenticating…' : <>Sign in <ArrowRight size={14} /></>}
              </button>
            </form>
          )}

          {/* ── MFA form ────────────────────────────────────────────── */}
          {mode === 'mfa' && (
            <form onSubmit={handleMfaSubmit} className="auth-form">
              <div className="auth-field">
                <label htmlFor="mfa" className="auth-label">6-digit TOTP code</label>
                <input
                  id="mfa"
                  className="auth-input auth-input-code"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value.replace(/\D/g, ''))}
                  placeholder="123456"
                  required
                />
              </div>

              {error && <div className="auth-error">⚠ {error}</div>}

              <button className="ed-btn ed-btn-primary auth-cta" type="submit" disabled={loading}>
                {loading ? 'Verifying…' : <>Verify &amp; enter <ArrowRight size={14} /></>}
              </button>
              <button
                type="button"
                className="ed-btn ed-btn-ghost auth-back"
                onClick={() => { setMfaRequired(false); setMfaCode(''); setError(''); }}
                data-cursor="hover"
              >
                <ArrowLeft size={13} /> Back to sign-in
              </button>
            </form>
          )}

          {/* ── Forgot form ─────────────────────────────────────────── */}
          {mode === 'forgot' && (
            <form onSubmit={handleForgotSubmit} className="auth-form">
              {!forgotSent ? (
                <>
                  <div className="auth-field">
                    <label htmlFor="fmail" className="auth-label">Registered email</label>
                    <input
                      id="fmail"
                      className="auth-input"
                      type="email"
                      autoComplete="email"
                      placeholder="operator@company.com"
                      value={forgotEmail}
                      onChange={(e) => setForgotEmail(e.target.value)}
                      required
                    />
                  </div>
                  <button className="ed-btn ed-btn-primary auth-cta" type="submit" disabled={loading}>
                    {loading ? 'Sending…' : <>Send reset link <ArrowRight size={14} /></>}
                  </button>
                </>
              ) : (
                <div className="auth-forgot-sent ed-mono">✓ Sent</div>
              )}

              <button
                type="button"
                className="ed-btn ed-btn-ghost auth-back"
                onClick={() => { setShowForgot(false); setForgotSent(false); setForgotEmail(''); setError(''); }}
                data-cursor="hover"
              >
                <ArrowLeft size={13} /> Back to sign-in
              </button>
            </form>
          )}

          {mode === 'sign-in' && (
            <div className="auth-footer">
              <span>No account yet?</span>{' '}
              <button
                className="auth-linkbtn accent"
                onClick={() => navigate('/register')}
                data-cursor="hover"
              >
                Enlist here <ArrowRight size={11} />
              </button>
            </div>
          )}

          <hr className="ed-rule-hair" />
          <div className="auth-audit ed-mono">All activity is monitored &amp; logged · © 2026 TrustFlow</div>
        </motion.section>
      </div>
    </div>
  );
}
