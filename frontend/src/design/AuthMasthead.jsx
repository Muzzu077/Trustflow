import React from 'react';
import { Link } from 'react-router-dom';
import { Shield } from 'lucide-react';

/**
 * Slim editorial masthead for the login / register pages.
 * Volume line + brand mark + a single "return to landing" link.
 */
export default function AuthMasthead() {
  return (
    <header className="auth-masthead">
      <div className="auth-masthead-meta ed-mono">
        <span>VOL. I</span>
        <span>ISSUE 07 · 2026</span>
        <span className="spacer" />
        <span className="live"><span className="dot" />LIVE</span>
      </div>
      <div className="auth-masthead-brand">
        <Link to="/" className="auth-brand" data-cursor="hover" data-cursor-label="HOME">
          <span className="auth-brand-mark"><Shield size={15} /></span>
          <span className="auth-brand-name ed-hed">TrustFlow</span>
        </Link>
        <Link to="/" className="auth-return ed-mono" data-cursor="hover">
          ← Return to the front page
        </Link>
      </div>
    </header>
  );
}
