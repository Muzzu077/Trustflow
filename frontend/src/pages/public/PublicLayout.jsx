import React, { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Shield, ArrowRight, Github, Twitter, ExternalLink } from 'lucide-react';
import '../LandingPage.css';
import './PublicPages.css';

const GITHUB_URL = 'https://github.com/Muzzu077/Threat-Detection-and-Risk-Scoring';

/**
 * PublicLayout wraps every non-authenticated marketing / legal / docs page
 * with the same nav + footer as the landing page so the design theme is
 * consistent across the whole public surface.
 */
export default function PublicLayout({ eyebrow, title, subtitle, children }) {
  const navigate = useNavigate();
  const [scrolled, setScrolled] = useState(false);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 30);
    window.addEventListener('scroll', onScroll);
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  return (
    <div className="landing-root pub-root">
      {/* ── Navigation ────────────────────────────────────────────── */}
      <nav className={`lp-nav ${scrolled ? 'scrolled' : ''}`}>
        <div className="lp-nav-logo" onClick={() => navigate('/')} role="button" tabIndex={0}>
          <div className="lp-nav-logo-icon"><Shield size={18} aria-hidden="true" /></div>
          <span>TrustFlow</span>
        </div>

        <ul className="lp-nav-links">
          <li><Link to="/#features">Features</Link></li>
          <li><Link to="/#pricing">Pricing</Link></li>
          <li><Link to="/docs">Docs</Link></li>
          <li><Link to="/benchmarks">Benchmarks</Link></li>
          <li><Link to="/status">Status</Link></li>
        </ul>

        <div className="lp-nav-actions">
          <button className="lp-btn lp-btn-ghost" onClick={() => navigate('/login')}>Log In</button>
          <button className="lp-btn lp-btn-primary" onClick={() => navigate('/register')}>
            Get Started <ArrowRight size={15} />
          </button>
        </div>
      </nav>

      {/* ── Page Header ───────────────────────────────────────────── */}
      <header className="pub-header">
        {eyebrow && <div className="lp-section-label">{eyebrow}</div>}
        <h1 className="pub-title">{title}</h1>
        {subtitle && <p className="pub-subtitle">{subtitle}</p>}
      </header>

      {/* ── Content ───────────────────────────────────────────────── */}
      <main className="pub-content">{children}</main>

      {/* ── Footer ────────────────────────────────────────────────── */}
      <footer className="lp-footer">
        <div className="lp-footer-inner">
          <div className="lp-footer-top">
            <div className="lp-footer-brand">
              <div className="lp-nav-logo">
                <div className="lp-nav-logo-icon"><Shield size={18} /></div>
                <span>TrustFlow</span>
              </div>
              <p>Open-source multi-tenant SOC platform. Hybrid rule + statistical + ML detection, SOAR automation, and compliance evidence in one Docker stack.</p>
            </div>

            <div className="lp-footer-cols">
              <div className="lp-footer-col">
                <h5>Platform</h5>
                <Link to="/#features">Features</Link>
                <Link to="/#pricing">Pricing</Link>
                <Link to="/benchmarks">Benchmarks</Link>
              </div>
              <div className="lp-footer-col">
                <h5>Resources</h5>
                <Link to="/docs">Documentation</Link>
                <a href="/api/v1/docs" target="_blank" rel="noopener noreferrer">
                  API Reference <ExternalLink size={10} style={{ opacity: 0.5 }} />
                </a>
                <Link to="/status">Status</Link>
                <a href={GITHUB_URL} target="_blank" rel="noopener noreferrer">
                  GitHub <ExternalLink size={10} style={{ opacity: 0.5 }} />
                </a>
              </div>
              <div className="lp-footer-col">
                <h5>Company</h5>
                <Link to="/security">Security</Link>
                <Link to="/privacy">Privacy</Link>
                <Link to="/terms">Terms</Link>
                <Link to="/security/disclosure">Responsible Disclosure</Link>
              </div>
            </div>
          </div>

          <div className="lp-footer-bottom">
            <span>© 2026 TrustFlow. Released under the MIT License.</span>
            <div className="lp-footer-socials">
              <a href={GITHUB_URL} target="_blank" rel="noopener noreferrer" aria-label="GitHub"><Github size={18} /></a>
              <a href="https://twitter.com" target="_blank" rel="noopener noreferrer" aria-label="Twitter"><Twitter size={18} /></a>
            </div>
          </div>
        </div>
      </footer>
    </div>
  );
}
