import React, { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Shield, ArrowRight, Github, Twitter, ExternalLink } from 'lucide-react';
import '../../design/editorial.css';
import '../LandingPage.css';
import './PublicPages.css';

const GITHUB_URL = 'https://github.com/Muzzu077/Threat-Detection-and-Risk-Scoring';

/**
 * PublicLayout wraps every non-authenticated public page (Security, Docs, Benchmarks, Status)
 * with the exact same Editorial masthead, navigation, and colophon footer as the landing page.
 */
export default function PublicLayout({ eyebrow, title, subtitle, children }) {
  const navigate = useNavigate();
  const [scrolled, setScrolled] = useState(false);

  useEffect(() => {
    document.body.classList.add('ed-theme');
    const onScroll = () => setScrolled(window.scrollY > 24);
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => {
      document.body.classList.remove('ed-theme');
      window.removeEventListener('scroll', onScroll);
    };
  }, []);

  return (
    <div className="ed-root pub-root">
      {/* ── Editorial Masthead Navigation ──────────────────────────── */}
      <header className={`ed-masthead ${scrolled ? 'compact' : ''}`}>
        <div className="ed-masthead-line ed-mono">
          <span>VOL. I</span>
          <span>ISSUE 07 · 2026</span>
          <span>MULTI-TENANT · MIT LICENSED</span>
          <span className="live-dot"><span />LIVE</span>
        </div>

        <nav className="ed-nav">
          <div
            className="ed-nav-brand"
            onClick={() => navigate('/')}
            role="button"
            tabIndex={0}
            style={{ cursor: 'pointer' }}
          >
            <div className="ed-nav-brand-mark"><Shield size={16} /></div>
            <div className="ed-nav-brand-name ed-hed">TrustFlow</div>
          </div>

          <ul className="ed-nav-links">
            <li><Link to="/#features">Features</Link></li>
            <li><Link to="/#pricing">Pricing</Link></li>
            <li><Link to="/docs">Docs</Link></li>
            <li><Link to="/benchmarks">Benchmarks</Link></li>
            <li><Link to="/status">Status</Link></li>
            <li><Link to="/security">Security</Link></li>
          </ul>

          <div className="ed-nav-actions">
            <button className="ed-btn ed-btn-ghost" onClick={() => navigate('/login')}>
              Log In
            </button>
            <button className="ed-btn ed-btn-primary" onClick={() => navigate('/register')}>
              Get Started <ArrowRight size={14} />
            </button>
          </div>
        </nav>
      </header>

      {/* ── Page Header ───────────────────────────────────────────── */}
      <header className="pub-header">
        {eyebrow && <div className="ed-eyebrow" style={{ textAlign: 'center', marginBottom: 12 }}>{eyebrow}</div>}
        <h1 className="pub-title">{title}</h1>
        {subtitle && <p className="pub-subtitle">{subtitle}</p>}
      </header>

      {/* ── Content Body ───────────────────────────────────────────── */}
      <main className="pub-content">{children}</main>

      {/* ── Editorial Colophon Footer ───────────────────────────────── */}
      <footer className="ed-colophon">
        <div className="ed-colophon-inner">
          <div className="ed-colophon-brand">
            <div className="ed-nav-brand" onClick={() => navigate('/')} style={{ cursor: 'pointer' }}>
              <div className="ed-nav-brand-mark"><Shield size={16} /></div>
              <div className="ed-nav-brand-name ed-hed">TrustFlow</div>
            </div>
            <p className="ed-body" style={{ marginTop: 12, fontSize: '0.9rem', lineHeight: 1.6 }}>
              Open-source multi-tenant SOC platform. Hybrid rule + statistical + ML
              detection, SOAR automation, and compliance evidence in one Docker stack.
            </p>
            <div className="ed-colophon-socials" style={{ marginTop: 16, display: 'flex', gap: 12 }}>
              <a href={GITHUB_URL} target="_blank" rel="noopener noreferrer" aria-label="GitHub"><Github size={16} /></a>
              <a href="https://twitter.com" target="_blank" rel="noopener noreferrer" aria-label="Twitter"><Twitter size={16} /></a>
            </div>
          </div>

          <div className="ed-colophon-cols">
            <div className="ed-colophon-col">
              <h5 className="ed-mono">PLATFORM</h5>
              <Link to="/#features">Features</Link>
              <Link to="/#pricing">Pricing</Link>
              <Link to="/benchmarks">Benchmarks</Link>
            </div>
            <div className="ed-colophon-col">
              <h5 className="ed-mono">RESOURCES</h5>
              <Link to="/docs">Documentation</Link>
              <a href="/api/v1/docs" target="_blank" rel="noopener noreferrer">
                API Reference <ExternalLink size={10} style={{ opacity: 0.5, marginLeft: 4 }} />
              </a>
              <Link to="/status">Status</Link>
              <a href={GITHUB_URL} target="_blank" rel="noopener noreferrer">
                GitHub <ExternalLink size={10} style={{ opacity: 0.5, marginLeft: 4 }} />
              </a>
            </div>
            <div className="ed-colophon-col">
              <h5 className="ed-mono">COMPANY &amp; LEGAL</h5>
              <Link to="/security">Security</Link>
              <Link to="/privacy">Privacy</Link>
              <Link to="/terms">Terms</Link>
              <Link to="/security/disclosure">Responsible Disclosure</Link>
            </div>
          </div>
        </div>

        <div className="ed-colophon-bottom ed-mono" style={{ marginTop: 32, paddingTop: 16, borderTop: '1px solid var(--ed-rule-hair)' }}>
          <span>© 2026 TRUSTFLOW · SET IN FRAUNCES &amp; INSTRUMENT SANS · MIT LICENSE</span>
        </div>
      </footer>
    </div>
  );
}
