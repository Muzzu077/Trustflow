import React, { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { motion } from 'framer-motion';
import { Shield, ArrowRight, ArrowLeft } from 'lucide-react';
import { api } from '../api/client';

import '../design/editorial.css';
import '../design/auth.css';
import CustomCursor from '../design/CustomCursor';
import AuthMasthead from '../design/AuthMasthead';
import AuthAside from '../design/AuthAside';

const EASE = [0.22, 1, 0.36, 1];

export default function RegisterPage({ onRegister }) {
  const navigate = useNavigate();
  const location = useLocation();
  const prefill = location.state?.email || '';

  const [email, setEmail] = useState(prefill);
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [shake, setShake] = useState(false);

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
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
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
      const res = await api.post('/auth/register', {
        email,
        password,
        display_name: displayName,
      });
      const { access_token, refresh_token, user } = res.data;
      localStorage.setItem('tp_tokens', JSON.stringify({ access_token, refresh_token }));
      localStorage.setItem('tp_user', JSON.stringify(user));
      if (onRegister) onRegister(user);
    } catch (err) {
      const msg = err.response?.data?.detail || err.response?.data?.message || 'Registration failed — try again';
      setError(typeof msg === 'string' ? msg : 'Registration failed');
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
          eyebrow="§ ACCESS · ENLIST"
          title={<>A new <em>operator</em> joins the deck.</>}
          copy="Every account is scoped to its own tenant. Applications, API keys, incidents, and playbooks stay isolated by tenant_id — always."
        />

        <motion.section
          className={`auth-card ${shake ? 'shake' : ''}`}
          initial={{ opacity: 0, y: 24 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.8, ease: EASE }}
        >
          <div className="auth-card-eyebrow ed-mono">STEP 01 · REGISTRATION</div>
          <div className="auth-card-icon"><Shield size={20} /></div>
          <h1 className="auth-card-title ed-hed">Create your account</h1>
          <p className="auth-card-sub">This creates a fresh tenant with you as its first administrator.</p>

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
              <label htmlFor="name" className="auth-label">Display name</label>
              <input
                id="name"
                className="auth-input"
                type="text"
                autoComplete="name"
                placeholder="What should we call you?"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                required
              />
            </div>

            <div className="auth-row">
              <div className="auth-field">
                <label htmlFor="pw" className="auth-label">Access key</label>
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
                <label htmlFor="pw2" className="auth-label">Confirm</label>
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
            </div>

            {error && <div className="auth-error">⚠ {error}</div>}

            <button className="ed-btn ed-btn-primary auth-cta" type="submit" disabled={loading}>
              {loading ? 'Creating account…' : <>Enlist <ArrowRight size={14} /></>}
            </button>

            <button
              type="button"
              className="ed-btn ed-btn-ghost auth-back"
              onClick={() => navigate('/login')}
              data-cursor="hover"
            >
              <ArrowLeft size={13} /> I already have an account
            </button>
          </form>

          <hr className="ed-rule-hair" />
          <div className="auth-audit ed-mono">All activity is monitored &amp; logged · © 2026 TrustFlow</div>
        </motion.section>
      </div>
    </div>
  );
}
