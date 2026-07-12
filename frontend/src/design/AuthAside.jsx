import React from 'react';
import { motion } from 'framer-motion';

/**
 * Left column for the auth pages — editorial hero-lite: eyebrow,
 * Fraunces headline, dek, plus a small "credits" strip at the bottom.
 * All the type is set exactly like the landing page.
 */
const EASE = [0.22, 1, 0.36, 1];

const CREDITS = [
  { k: 'RUNTIME',  v: 'FastAPI · Postgres · Redis' },
  { k: 'AUTH',     v: 'JWT · bcrypt · TOTP MFA' },
  { k: 'ISOLATED', v: 'per tenant_id / app_id' },
];

export default function AuthAside({ eyebrow, title, copy }) {
  return (
    <aside className="auth-aside">
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.9, ease: EASE }}
      >
        <div className="auth-aside-eyebrow ed-chapter">{eyebrow}</div>
        <h2 className="auth-aside-title ed-display">{title}</h2>
        {copy && <p className="auth-aside-copy ed-dek">{copy}</p>}

        <div className="auth-aside-credits">
          {CREDITS.map((c) => (
            <div key={c.k} className="auth-aside-credit">
              <div className="ed-mono">{c.k}</div>
              <div className="auth-aside-credit-val">{c.v}</div>
            </div>
          ))}
        </div>
      </motion.div>
    </aside>
  );
}
