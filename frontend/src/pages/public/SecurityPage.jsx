import React, { useState } from 'react';
import {
  Lock, Key, ShieldCheck, Database, Users, Cpu, FileText, Bell,
  Shield, ChevronRight, ExternalLink,
} from 'lucide-react';
import PublicLayout from './PublicLayout';

const CATEGORIES = ['All Controls', 'Authentication', 'Cryptography', 'Isolation', 'Data & Storage', 'Audit & Alerting'];

const CONTROLS = [
  {
    id: 'auth',
    category: 'Authentication',
    icon: Key,
    title: 'Authentication & Session Management',
    tagline: 'Dual-token JWT architecture with fail-closed secret verification',
    desc: 'JSON Web Tokens signed with HS256 using a required JWT_SECRET_KEY loaded from environment (application refuses to boot if missing). Passwords are hashed with bcrypt. Optional TOTP MFA (RFC 6238) is supported via pyotp with QR provisioning and hashed backup codes.',
    specs: [
      { label: 'Token Duration', val: 'Access: 30m · Refresh: 7 days' },
      { label: 'Signing Alg', val: 'HMAC-SHA256 (env secret required)' },
      { label: 'MFA Support', val: 'TOTP (RFC 6238) + hashed backup codes' },
      { label: 'Password Hash', val: 'bcrypt' },
    ],
  },
  {
    id: 'api-keys',
    category: 'Authentication',
    icon: ShieldCheck,
    title: 'API Key Hashing & Rate Limiting',
    tagline: 'SHA-256 hashed ingestion keys with sliding-window throttling',
    desc: 'Application-scoped API keys are stored as SHA-256 digests at rest and never returned in full after creation. Redis sliding-window rate limiting throttles abusive ingest bursts.',
    specs: [
      { label: 'Storage', val: 'SHA-256 digest at rest' },
      { label: 'Rate Limiter', val: 'Redis sliding-window' },
      { label: 'Scope', val: 'Application & Tenant scoped' },
      { label: 'Revocation', val: 'Immediate active-flag check' },
    ],
  },
  {
    id: 'isolation',
    category: 'Isolation',
    icon: Users,
    title: 'Multi-Tenant Data Isolation',
    tagline: 'Tenant-scoped queries across events, incidents, assets, and playbooks',
    desc: 'Events, incidents, assets, vulnerabilities, cases, UEBA profiles, and custom playbooks carry tenant_id scoping. Cross-tenant resource lookups return 404 to reduce enumeration.',
    specs: [
      { label: 'Query Filter', val: 'Row-level tenant_id scoping' },
      { label: 'API Masking', val: '404 for cross-tenant lookups' },
      { label: 'WebSocket Feed', val: 'JWT-authenticated, tenant-filtered' },
      { label: 'Roles', val: 'admin, analyst, user' },
    ],
  },
  {
    id: 'data-rest',
    category: 'Data & Storage',
    icon: Database,
    title: 'Database & Cache Configuration',
    tagline: 'PostgreSQL 16 + TimescaleDB 2.15.2 and authenticated Redis',
    desc: 'Primary telemetry persists in PostgreSQL 16 with TimescaleDB 2.15.2. Redis requires REDIS_PASSWORD with no hardcoded fallback in compose manifests. Disk encryption depends on your cloud provider or host volume configuration.',
    specs: [
      { label: 'Database', val: 'PostgreSQL 16 + TimescaleDB 2.15.2' },
      { label: 'Redis Auth', val: 'REDIS_PASSWORD required' },
      { label: 'XML Parsing', val: 'defusedxml with DTD/entity rejection' },
      { label: 'Outbound SSRF Guard', val: 'Public-IP resolution & no redirects' },
    ],
  },
  {
    id: 'transit',
    category: 'Cryptography',
    icon: Lock,
    title: 'Transport & Security Headers',
    tagline: 'TLS termination and strict HTTP security headers',
    desc: 'Production reverse proxies enforce TLS 1.2+, HSTS, X-Frame-Options: DENY, X-Content-Type-Options: nosniff, and a Content-Security-Policy without unsafe-eval. Outbound SIEM and webhook calls enforce TLS verification (verify=True).',
    specs: [
      { label: 'Reverse Proxy', val: 'HSTS, CSP, COOP, DENY framing' },
      { label: 'Outbound TLS', val: 'verify=True, allow_redirects=False' },
      { label: 'Internal Net', val: 'Docker Compose private network' },
      { label: 'XSS Hygiene', val: 'HTML/XML escaping in reports & email' },
    ],
  },
  {
    id: 'runtime',
    category: 'Isolation',
    icon: Cpu,
    title: 'Container & Secret Hygiene',
    tagline: 'Runtime environment injection with hardened Docker build contexts',
    desc: 'Secrets and API keys are passed via environment variables at runtime rather than baked into images. Build contexts exclude .env files, local databases, and test artifacts.',
    specs: [
      { label: 'Secret Mgmt', val: 'Runtime ENV injection' },
      { label: 'Build Context', val: 'Hardened .dockerignore files' },
      { label: 'Upload Caps', val: '5 MB XML / 10 MB log limits' },
      { label: 'Error Handling', val: 'Fail-closed startup on missing JWT key' },
    ],
  },
  {
    id: 'audit',
    category: 'Audit & Alerting',
    icon: FileText,
    title: 'Audit Logging',
    tagline: 'Recorded administrative, auth, and user-lifecycle events',
    desc: 'Authentication events, MFA changes, role updates, API key changes, and playbook modifications are recorded in the AuditLog table with actor email, IP address, and timestamp.',
    specs: [
      { label: 'Captured Fields', val: 'Actor, Action, IP, Timestamp, Detail' },
      { label: 'Deletion Behavior', val: 'Anonymized rather than wiped' },
      { label: 'Access Control', val: 'Admin-only /audit-logs endpoint' },
      { label: 'SIEM Export', val: 'Splunk HEC, Elastic, Datadog, Webhook' },
    ],
  },
  {
    id: 'alerting',
    category: 'Audit & Alerting',
    icon: Bell,
    title: 'Multi-Channel Alert Dispatch',
    tagline: 'Configurable routing with SSRF-guarded webhooks',
    desc: 'Alerts can be routed via Email, Telegram, Slack, Twilio, or custom webhooks with SSRF protection. Signed webhook payloads (X-TrustFlow-Signature) and encrypted credential storage are planned for Milestone 6.',
    specs: [
      { label: 'Channels', val: 'Email, Telegram, Slack, Twilio, Webhook' },
      { label: 'Webhook Guard', val: 'Public-IP validation, no redirects' },
      { label: 'HMAC Signing', val: 'Planned (Milestone 6)' },
      { label: 'Per-User Config', val: 'Tenant-scoped preferences' },
    ],
  },
];

const SLA_DATA = [
  { severity: 'Critical', response: '24 Hours', fix: '7 Days', color: '#B91C1C', bg: 'rgba(185, 28, 28, 0.08)' },
  { severity: 'High', response: '72 Hours', fix: '30 Days', color: '#EA580C', bg: 'rgba(234, 88, 12, 0.08)' },
  { severity: 'Medium', response: '5 Business Days', fix: '60 Days', color: '#D97706', bg: 'rgba(217, 119, 6, 0.08)' },
  { severity: 'Low', response: '10 Business Days', fix: '90 Days', color: '#059669', bg: 'rgba(5, 150, 105, 0.08)' },
];

export default function SecurityPage() {
  const [activeTab, setActiveTab] = useState('All Controls');
  const [selectedControl, setSelectedControl] = useState(null);
  const [selectedSev, setSelectedSev] = useState(0);

  const filtered = activeTab === 'All Controls'
    ? CONTROLS
    : CONTROLS.filter(c => c.category === activeTab);

  return (
    <PublicLayout
      eyebrow="Security & Trust"
      title="Security Architecture"
      subtitle="An accurate, transparent overview of the security controls implemented in TrustFlow today — and what is planned next."
    >
      <div style={{
        display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between',
        background: 'var(--lp-bg-card)', backdropFilter: 'blur(16px)',
        border: '1px solid var(--lp-border-light)', borderRadius: 'var(--lp-radius)',
        padding: '1.25rem 1.75rem', marginBottom: '2.5rem', gap: '1rem',
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <div style={{
            width: 42, height: 42, borderRadius: 10, background: 'rgba(74,93,79,0.12)',
            display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--lp-accent)',
          }}>
            <Shield size={22} />
          </div>
          <div>
            <div style={{ fontFamily: 'var(--lp-font-display)', fontSize: '1.2rem', color: 'var(--lp-text-primary)' }}>
              Implemented Technical Controls
            </div>
            <div style={{ fontSize: '0.82rem', color: 'var(--lp-text-muted)', fontFamily: 'var(--lp-font-mono)' }}>
              No third-party SOC 2 or ISO 27001 certification claimed
            </div>
          </div>
        </div>
      </div>

      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: '1.5rem' }}>
        {CATEGORIES.map(cat => (
          <button
            key={cat}
            onClick={() => setActiveTab(cat)}
            style={{
              padding: '0.5rem 1rem',
              borderRadius: 100,
              fontSize: '0.82rem',
              fontFamily: 'var(--lp-font-body)',
              fontWeight: activeTab === cat ? 600 : 500,
              border: activeTab === cat ? '1px solid var(--lp-accent)' : '1px solid var(--lp-border-light)',
              background: activeTab === cat ? 'rgba(74,93,79,0.1)' : 'var(--lp-bg-card)',
              color: activeTab === cat ? 'var(--lp-text-primary)' : 'var(--lp-text-muted)',
              cursor: 'pointer',
            }}
          >
            {cat}
          </button>
        ))}
      </div>

      <div className="pub-grid" style={{ gap: '1.25rem' }}>
        {filtered.map(c => {
          const Icon = c.icon;
          return (
            <div
              key={c.id}
              className="pub-card"
              style={{
                display: 'flex', flexDirection: 'column', justifyContent: 'space-between',
                cursor: 'pointer',
                border: selectedControl?.id === c.id ? '1px solid var(--lp-accent)' : '1px solid var(--lp-border-light)',
              }}
              onClick={() => setSelectedControl(c)}
            >
              <div>
                <div style={{
                  width: 38, height: 38, borderRadius: 8,
                  background: 'rgba(74,93,79,0.1)', color: 'var(--lp-accent)',
                  display: 'flex', alignItems: 'center', justifyContent: 'center', marginBottom: 14,
                }}>
                  <Icon size={20} />
                </div>
                <h3 style={{ margin: '0 0 6px', fontSize: '1.1rem', color: 'var(--lp-text-primary)' }}>{c.title}</h3>
                <p style={{ fontSize: '0.85rem', color: 'var(--lp-text-muted)', marginBottom: 12, fontWeight: 500 }}>{c.tagline}</p>
                <p style={{ fontSize: '0.9rem', color: 'var(--lp-text-secondary)', lineHeight: 1.6, marginBottom: 16 }}>{c.desc}</p>
              </div>
              <div style={{
                display: 'flex', alignItems: 'center', justifyContent: 'space-between',
                paddingTop: 12, borderTop: '1px solid var(--lp-border-light)',
                fontSize: '0.8rem', color: 'var(--lp-accent)', fontWeight: 600,
              }}>
                <span>Inspect Technical Specs</span>
                <ChevronRight size={14} />
              </div>
            </div>
          );
        })}
      </div>

      {selectedControl && (
        <div style={{
          position: 'fixed', inset: 0, zIndex: 9999,
          background: 'rgba(20, 17, 15, 0.55)', backdropFilter: 'blur(8px)',
          display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 20,
        }} onClick={() => setSelectedControl(null)}>
          <div style={{
            background: 'var(--lp-bg-card)', border: '1px solid var(--lp-border-light)',
            borderRadius: 'var(--lp-radius)', maxWidth: 580, width: '100%', padding: '2rem',
            boxShadow: '0 20px 40px rgba(0,0,0,0.2)',
          }} onClick={e => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
              <h3 style={{ margin: 0, fontSize: '1.25rem' }}>{selectedControl.title}</h3>
              <button onClick={() => setSelectedControl(null)} style={{ background: 'none', border: 'none', fontSize: '1.2rem', cursor: 'pointer', color: 'var(--lp-text-muted)' }}>✕</button>
            </div>
            <p style={{ fontSize: '0.92rem', color: 'var(--lp-text-secondary)', lineHeight: 1.6, marginBottom: 20 }}>
              {selectedControl.desc}
            </p>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 20 }}>
              {selectedControl.specs.map(s => (
                <div key={s.label} style={{ background: 'rgba(28,25,23,0.04)', padding: '10px 12px', borderRadius: 8, border: '1px solid var(--lp-border-light)' }}>
                  <div style={{ fontSize: '0.72rem', color: 'var(--lp-text-muted)', fontFamily: 'var(--lp-font-mono)', marginBottom: 2 }}>{s.label}</div>
                  <div style={{ fontSize: '0.84rem', color: 'var(--lp-text-primary)', fontWeight: 600 }}>{s.val}</div>
                </div>
              ))}
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button className="lp-btn lp-btn-primary" style={{ padding: '0.4rem 1rem', fontSize: '0.82rem' }} onClick={() => setSelectedControl(null)}>
                Close Spec
              </button>
            </div>
          </div>
        </div>
      )}

      <h2>Vulnerability Response SLAs</h2>
      <p>Aligned with our <a href="/security/disclosure">Responsible Disclosure Policy</a>:</p>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: 10, margin: '1.5rem 0' }}>
        {SLA_DATA.map((sla, idx) => (
          <button
            key={sla.severity}
            onClick={() => setSelectedSev(idx)}
            style={{
              padding: '1rem',
              borderRadius: 'var(--lp-radius)',
              border: selectedSev === idx ? `2px solid ${sla.color}` : '1px solid var(--lp-border-light)',
              background: selectedSev === idx ? sla.bg : 'var(--lp-bg-card)',
              textAlign: 'center',
              cursor: 'pointer',
            }}
          >
            <div style={{ fontSize: '0.75rem', fontFamily: 'var(--lp-font-mono)', textTransform: 'uppercase', color: sla.color, fontWeight: 700 }}>{sla.severity}</div>
            <div style={{ fontSize: '1.25rem', fontFamily: 'var(--lp-font-display)', color: 'var(--lp-text-primary)', margin: '4px 0' }}>{sla.response}</div>
            <div style={{ fontSize: '0.72rem', color: 'var(--lp-text-muted)' }}>First Response</div>
          </button>
        ))}
      </div>

      <div className="pub-card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 16 }}>
        <div>
          <h3 style={{ margin: '0 0 6px' }}>{SLA_DATA[selectedSev].severity} Severity Target</h3>
          <p style={{ margin: 0, fontSize: '0.92rem' }}>
            First response target: <strong>{SLA_DATA[selectedSev].response}</strong>. Fix or mitigation target: <strong>{SLA_DATA[selectedSev].fix}</strong>.
          </p>
        </div>
        <a href="mailto:security@trustflow.dev" className="lp-btn lp-btn-outline" style={{ padding: '0.5rem 1rem', fontSize: '0.85rem' }}>
          Report Vulnerability
        </a>
      </div>

      <h2>Security Contact</h2>
      <div className="pub-card">
        <p style={{ fontSize: '0.9rem', color: 'var(--lp-text-secondary)', marginBottom: 12 }}>
          Report vulnerabilities privately to <a href="mailto:security@trustflow.dev">security@trustflow.dev</a>.
          Our RFC 9116 contact file is published at:
        </p>
        <a
          href="/.well-known/security.txt"
          target="_blank"
          rel="noopener noreferrer"
          className="lp-btn lp-btn-outline"
          style={{ display: 'inline-flex', alignItems: 'center', gap: 6, padding: '0.5rem 1rem', fontSize: '0.85rem' }}
        >
          <ExternalLink size={14} /> View /.well-known/security.txt
        </a>
      </div>
    </PublicLayout>
  );
}
