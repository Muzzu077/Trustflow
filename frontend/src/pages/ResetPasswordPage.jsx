import React, { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { motion } from 'framer-motion';
import { KeyRound, ArrowRight, ArrowLeft, CheckCircle2 } from 'lucide-react';
import { authResetPassword } from '../api/client';

import '../design/editorial.css';
import '../design/auth.css';
import CustomCursor from '../design/CustomCursor';
import AuthMasthead from '../design/AuthMasthead';
import AuthAside from '../design/AuthAside';

const EASE = [0.22, 1, 0.36, 1];

export default function ResetPasswordPage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const token = params.get('token') || '';

  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [shake, setShake] = useState(false);
  const [done, setDone] = useState(false);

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
    setError('');

    if (!token) {
      setError('This link is missing its token. Request a new reset from the sign-in page.');
      triggerShake();
      return;
    }
    if (password !== confirmPassword) {
      setError('The two access keys don\'t match.');
      triggerShake();
      return;
    }
    if (password.length < 8 || !/[a-zA-Z]/.test(password) || !/\d/.test(password)) {
      setError('Access key must be at least 8 characters and include a letter and a digit.');
      triggerShake();
      return;
    }

    setLoading(true);
    try {
      await authResetPassword(token, password);
      setDone(true);
      setTimeout(() => navigate('/login'), 3200);
    } catch (err) {
      const msg = err.response?.data?.detail || 'Reset failed — this link may have expired.';
      setError(typeof msg === 'string' ? msg : 'Reset failed');
      triggerShake();
    }
    setLoading(false);
  };

  return (
    <div className="auth-root">
      <CustomCursor />
      <AuthMasthead />

      <div className="auth-shell">
        <AuthAside
          eyebrow="§ ACCESS · RECOVERY"
          title={<>Choose a <em>new</em> access key.</>}
          copy="This link is single-use and expires 30 minutes after it was sent. Once you save a new key, all existing sessions stay signed in — only the password changes."
        />

        <motion.section
          className={`auth-card ${shake ? 'shake' : ''}`}
          initial={{ opacity: 0, y: 24 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.8, ease: EASE }}
        >
          <div className="auth-card-eyebrow ed-mono">STEP 02 · SET NEW KEY</div>
          <div className="auth-card-icon">
            {done ? <CheckCircle2 size={20} /> : <KeyRound size={20} />}
          </div>
          <h1 className="auth-card-title ed-hed">
            {done ? 'Access restored' : 'Set your new key'}
          </h1>
          <p className="auth-card-sub">
            {done
              ? 'Your access key has been updated. You\'ll be redirected to the sign-in page in a moment.'
              : 'Choose something at least 8 characters long with at least one letter and one digit.'}
          </p>

          {!done ? (
            <form onSubmit={handleSubmit} className="auth-form">
              <div className="auth-field">
                <label htmlFor="pw" className="auth-label">New access key</label>
                <input
                  id="pw"
                  className="auth-input"
                  type="password"
                  autoComplete="new-password"
                  placeholder="••••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </div>

              <div className="auth-field">
                <label htmlFor="pw2" className="auth-label">Confirm new access key</label>
                <input
                  id="pw2"
                  className="auth-input"
                  type="password"
                  autoComplete="new-password"
                  placeholder="••••••••••"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                />
              </div>

              {error && <div className="auth-error">⚠ {error}</div>}

              <button className="ed-btn ed-btn-primary auth-cta" type="submit" disabled={loading}>
                {loading ? 'Saving…' : <>Save new access key <ArrowRight size={14} /></>}
              </button>

              <Link to="/login" className="ed-btn ed-btn-ghost auth-back" data-cursor="hover">
                <ArrowLeft size={13} /> Back to sign-in
              </Link>
            </form>
          ) : (
            <div className="auth-form">
              <div className="auth-forgot-sent ed-mono">
                ✓ ACCESS KEY UPDATED
              </div>
              <Link to="/login" className="ed-btn ed-btn-primary auth-cta" data-cursor="hover">
                Continue to sign-in <ArrowRight size={14} />
              </Link>
            </div>
          )}

          <hr className="ed-rule-hair" />
          <div className="auth-audit ed-mono">All activity is monitored &amp; logged · © 2026 TrustFlow</div>
        </motion.section>
      </div>
    </div>
  );
}
