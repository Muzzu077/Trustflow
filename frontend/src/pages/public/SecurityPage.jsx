import React, { useState } from 'react';
import { 
  Lock, Key, ShieldCheck, Database, Users, Cpu, FileText, Bell, 
  CheckCircle2, Shield, Eye, Copy, Download, Terminal, ChevronRight,
  AlertTriangle, ExternalLink, RefreshCw, Zap, Server
} from 'lucide-react';
import PublicLayout from './PublicLayout';

const CATEGORIES = ['All Controls', 'Authentication', 'Cryptography', 'Isolation', 'Data & Storage', 'Audit & Alerting'];

const CONTROLS = [
  {
    id: 'auth',
    category: 'Authentication',
    icon: Key,
    title: 'Authentication & Session Management',
    tagline: 'Dual-token JWT architecture with mandatory signing key length',
    desc: 'JSON Web Tokens signed with HS256 using a mandatory 64+ character secret key. Passwords hashed with bcrypt (cost factor 12). Optional TOTP MFA powered by pyotp with QR code provisioning.',
    specs: [
      { label: 'Token Duration', val: 'Access: 30m · Refresh: 7 days' },
      { label: 'Signing Alg', val: 'HMAC-SHA256 (64+ char secret)' },
      { label: 'MFA Support', val: 'TOTP (RFC 6238) + pyotp / QR' },
      { label: 'Password Hash', val: 'bcrypt (Cost Factor 12)' }
    ],
    compliance: ['SOC 2 CC6.1', 'ISO 27001 A.9.4.2']
  },
  {
    id: 'api-keys',
    category: 'Authentication',
    icon: ShieldCheck,
    title: 'API Key Hardening & Throttling',
    tagline: 'Hashed API keys with per-tenant sliding window rate limits',
    desc: 'Per-application API keys prefixed with `tf_live_*`, hashed using SHA-256 at rest. Redis sliding-window algorithm enforces 1,000 req/60s rate limits per tenant with fail-open in-memory fallback.',
    specs: [
      { label: 'Storage', val: 'SHA-256 digest at rest' },
      { label: 'Rate Limiter', val: 'Redis sliding-window (1000 req/min)' },
      { label: 'Scope', val: 'Application & Tenant scoped' },
      { label: 'Failover', val: 'In-memory token bucket fallback' }
    ],
    compliance: ['SOC 2 CC6.6', 'ISO 27001 A.9.4.3']
  },
  {
    id: 'isolation',
    category: 'Isolation',
    icon: Users,
    title: 'Multi-Tenant Data Isolation',
    tagline: 'Strict row-level scoping across all PostgreSQL and TimescaleDB queries',
    desc: 'Every security event, incident, SOAR playbook, and notification setting is strictly scoped by `tenant_id` and `application_id`. Cross-tenant HTTP attempts return 404 Not Found to prevent resource enumeration.',
    specs: [
      { label: 'Query Filter', val: 'Row-level tenant_id + app_id clause' },
      { label: 'API Enumeration', val: '404 masking instead of 403' },
      { label: 'RBAC Roles', val: 'admin, analyst, viewer' },
      { label: 'Data Boundary', val: 'Isolated schema views per tenant' }
    ],
    compliance: ['SOC 2 CC6.3', 'ISO 27001 A.9.4.1']
  },
  {
    id: 'data-rest',
    category: 'Data & Storage',
    icon: Database,
    title: 'Data Protection at Rest',
    tagline: 'Encrypted storage with TimescaleDB automated hypertable retention',
    desc: 'PostgreSQL 16 with TimescaleDB extension. Backups encrypted with AES-256-GCM; database disk volumes encrypted via cloud provider KMS. Redis cache requires password authentication.',
    specs: [
      { label: 'Database', val: 'PostgreSQL 16 + TimescaleDB 2.14' },
      { label: 'Disk Encryption', val: 'AES-256-GCM KMS volumes' },
      { label: 'Backup Policy', val: 'Daily encrypted backups, 7-day retention' },
      { label: 'Cache Security', val: 'AUTH enabled, TLS support' }
    ],
    compliance: ['SOC 2 CC6.7', 'ISO 27001 A.10.1.1']
  },
  {
    id: 'transit',
    category: 'Cryptography',
    icon: Lock,
    title: 'Encryption in Transit',
    tagline: 'Enforced TLS 1.2+ across all public endpoints and internal Docker mesh',
    desc: 'TLS 1.2/1.3 enforced via Let\'s Encrypt SSL certificates. Service-to-service internal RPC communication executes over an isolated overlay Docker network with no public port exposure.',
    specs: [
      { label: 'Public Web', val: 'TLS 1.2+ (A+ SSL Labs rating)' },
      { label: 'Internal Net', val: 'Isolated Docker bridge (no exposed ports)' },
      { label: 'HSTS Header', val: 'max-age=31536000; includeSubDomains' },
      { label: 'Cipher Support', val: 'Modern ECDHE + AES-GCM only' }
    ],
    compliance: ['SOC 2 CC6.6', 'ISO 27001 A.13.1.1']
  },
  {
    id: 'runtime',
    category: 'Isolation',
    icon: Cpu,
    title: 'Container Runtime Security',
    tagline: 'Least-privilege execution with zero secrets baked into container images',
    desc: 'Every service runs in lightweight, unprivileged Docker containers. Zero secrets or API keys are written to image files — all configuration is injected via environment variables at boot time.',
    specs: [
      { label: 'Privileges', val: 'Non-root user container execution' },
      { label: 'Secret Mgmt', val: 'Runtime ENV injection (0 disk persistence)' },
      { label: 'Vulnerability Scan', val: 'Trivy + Dependabot automated CI' },
      { label: 'Base Image', val: 'Alpine / Python slim minimal images' }
    ],
    compliance: ['SOC 2 CC7.1', 'ISO 27001 A.12.6.1']
  },
  {
    id: 'audit',
    category: 'Audit & Alerting',
    icon: FileText,
    title: 'Comprehensive Audit Logging',
    tagline: 'Immutable audit log recording every administrative and security action',
    desc: 'AuditLog database records capture every privileged event: user role promotion, playbook modifications, API key creation/revocation, and rule edits with actor ID, tenant, timestamp, and IP address.',
    specs: [
      { label: 'Immutability', val: 'Append-only audit trail' },
      { label: 'Captured Metadata', val: 'Actor, Tenant, IP, Timestamp, Payload' },
      { label: 'Export Format', val: 'JSON, CSV, Syslog, Splunk HEC' },
      { label: 'Retention', val: '365 days default audit log lock' }
    ],
    compliance: ['SOC 2 CC7.2', 'ISO 27001 A.12.4.1']
  },
  {
    id: 'alerting',
    category: 'Audit & Alerting',
    icon: Bell,
    title: 'Multi-Channel Alert Dispatch',
    tagline: 'Encrypted notification dispatch across Telegram, Slack, Webhooks, Email',
    desc: 'Per-user and per-tenant notification routing. Severity thresholds configurable per channel. Webhook payloads contain cryptographic HMAC signatures (`X-TrustFlow-Signature`) for origin validation.',
    specs: [
      { label: 'Supported Outlets', val: 'Telegram, Slack, Twilio, Webhooks, Email' },
      { label: 'Integrity Sign', val: 'HMAC-SHA256 payload signatures' },
      { label: 'Deduplication', val: '10-second sliding alert deduplication' },
      { label: 'Retry Engine', val: 'Exponential backoff (3 attempts)' }
    ],
    compliance: ['SOC 2 CC6.8', 'ISO 27001 A.16.1.2']
  }
];

const SLA_DATA = [
  { severity: 'Critical', response: '3 Hours', fix: '24-72 Hours', color: '#B91C1C', bg: 'rgba(185, 28, 28, 0.08)' },
  { severity: 'High', response: '12 Hours', fix: '7 Days', color: '#EA580C', bg: 'rgba(234, 88, 12, 0.08)' },
  { severity: 'Medium', response: '24 Hours', fix: '30 Days', color: '#D97706', bg: 'rgba(217, 119, 6, 0.08)' },
  { severity: 'Low', response: '72 Hours', fix: '90 Days', color: '#059669', bg: 'rgba(5, 150, 105, 0.08)' }
];

export default function SecurityPage() {
  const [activeTab, setActiveTab] = useState('All Controls');
  const [selectedControl, setSelectedControl] = useState(null);
  const [copiedKey, setCopiedKey] = useState(false);
  const [selectedSev, setSelectedSev] = useState(0);

  const filtered = activeTab === 'All Controls' 
    ? CONTROLS 
    : CONTROLS.filter(c => c.category === activeTab);

  const handleCopyKey = () => {
    navigator.clipboard.writeText('8F9A-3B2C-1E4D-7F0A-9921-EBA4-301C-99F1');
    setCopiedKey(true);
    setTimeout(() => setCopiedKey(false), 2000);
  };

  return (
    <PublicLayout
      eyebrow="Security & Trust Center"
      title="How TrustFlow Secures Your SOC & Data"
      subtitle="Comprehensive technical controls, cryptographic guarantees, and data isolation mechanisms protecting your security operations."
    >
      {/* ── Hero Status Bar ────────────────────────────────────────── */}
      <div style={{
        display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between',
        background: 'var(--lp-bg-card)', backdropFilter: 'blur(16px)',
        border: '1px solid var(--lp-border-light)', borderRadius: 'var(--lp-radius)',
        padding: '1.25rem 1.75rem', marginBottom: '2.5rem', gap: '1rem'
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <div style={{
            width: 42, height: 42, borderRadius: 10, background: 'rgba(74,93,79,0.12)',
            display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--lp-accent)'
          }}>
            <Shield size={22} />
          </div>
          <div>
            <div style={{ fontFamily: 'var(--lp-font-display)', fontSize: '1.25rem', color: 'var(--lp-text-primary)' }}>
              SOC 2 &amp; ISO 27001 Aligned Security Baseline
            </div>
            <div style={{ fontSize: '0.82rem', color: 'var(--lp-text-muted)', fontFamily: 'var(--lp-font-mono)' }}>
              8 Verified Control Domains · Zero Plaintext Storage · End-to-End Encryption
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', gap: 8 }}>
          <span className="pub-status-pill ok">
            <span className="pub-status-dot" /> 8 / 8 Active Controls
          </span>
        </div>
      </div>

      {/* ── Interactive Controls Filter Tabs ──────────────────────── */}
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
              transition: 'all 0.2s'
            }}
          >
            {cat}
          </button>
        ))}
      </div>

      {/* ── Controls Grid ─────────────────────────────────────────── */}
      <div className="pub-grid" style={{ gap: '1.25rem' }}>
        {filtered.map(c => {
          const Icon = c.icon;
          return (
            <div 
              key={c.id} 
              className="pub-card"
              style={{
                display: 'flex', flexDirection: 'column', justifyContent: 'space-between',
                cursor: 'pointer', transition: 'transform 0.2s, border-color 0.2s',
                border: selectedControl?.id === c.id ? '1px solid var(--lp-accent)' : '1px solid var(--lp-border-light)'
              }}
              onClick={() => setSelectedControl(c)}
              onMouseEnter={e => e.currentTarget.style.transform = 'translateY(-2px)'}
              onMouseLeave={e => e.currentTarget.style.transform = 'translateY(0)'}
            >
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 14 }}>
                  <div style={{
                    width: 38, height: 38, borderRadius: 8,
                    background: 'rgba(74,93,79,0.1)', color: 'var(--lp-accent)',
                    display: 'flex', alignItems: 'center', justifyContent: 'center'
                  }}>
                    <Icon size={20} />
                  </div>
                  <div style={{ display: 'flex', gap: 4 }}>
                    {c.compliance.map(cmp => (
                      <span key={cmp} style={{
                        fontSize: '0.68rem', fontFamily: 'var(--lp-font-mono)',
                        padding: '2px 6px', borderRadius: 4, background: 'rgba(28,25,23,0.06)',
                        color: 'var(--lp-text-muted)', border: '1px solid var(--lp-border)'
                      }}>
                        {cmp}
                      </span>
                    ))}
                  </div>
                </div>

                <h3 style={{ margin: '0 0 6px', fontSize: '1.1rem', color: 'var(--lp-text-primary)' }}>{c.title}</h3>
                <p style={{ fontSize: '0.85rem', color: 'var(--lp-text-muted)', marginBottom: 12, fontWeight: 500 }}>{c.tagline}</p>
                <p style={{ fontSize: '0.9rem', color: 'var(--lp-text-secondary)', lineHeight: 1.6, marginBottom: 16 }}>{c.desc}</p>
              </div>

              <div style={{
                display: 'flex', alignItems: 'center', justifyContent: 'space-between',
                paddingTop: 12, borderTop: '1px solid var(--lp-border-light)',
                fontSize: '0.8rem', color: 'var(--lp-accent)', fontWeight: 600
              }}>
                <span>Inspect Technical Specs</span>
                <ChevronRight size={14} />
              </div>
            </div>
          );
        })}
      </div>

      {/* ── Control Technical Spec Modal / Detail Drawer ───────────── */}
      {selectedControl && (
        <div style={{
          position: 'fixed', inset: 0, zIndex: 9999,
          background: 'rgba(20, 17, 15, 0.55)', backdropFilter: 'blur(8px)',
          display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 20
        }} onClick={() => setSelectedControl(null)}>
          <div style={{
            background: 'var(--lp-bg-card)', border: '1px solid var(--lp-border-light)',
            borderRadius: 'var(--lp-radius)', maxWidth: 580, width: '100%', padding: '2rem',
            boxShadow: '0 20px 40px rgba(0,0,0,0.2)', position: 'relative'
          }} onClick={e => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <div style={{
                  width: 36, height: 36, borderRadius: 8, background: 'rgba(74,93,79,0.1)',
                  color: 'var(--lp-accent)', display: 'flex', alignItems: 'center', justifyContent: 'center'
                }}>
                  {React.createElement(selectedControl.icon, { size: 18 })}
                </div>
                <h3 style={{ margin: 0, fontSize: '1.25rem' }}>{selectedControl.title}</h3>
              </div>
              <button 
                onClick={() => setSelectedControl(null)}
                style={{ background: 'none', border: 'none', fontSize: '1.2rem', cursor: 'pointer', color: 'var(--lp-text-muted)' }}
              >
                ✕
              </button>
            </div>

            <p style={{ fontSize: '0.95rem', color: 'var(--lp-text-secondary)', lineHeight: 1.6, marginBottom: 20 }}>
              {selectedControl.desc}
            </p>

            <h4 style={{ fontSize: '0.85rem', fontFamily: 'var(--lp-font-mono)', textTransform: 'uppercase', color: 'var(--lp-text-muted)', marginBottom: 12 }}>
              Technical Specification Parameters
            </h4>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 20 }}>
              {selectedControl.specs.map(s => (
                <div key={s.label} style={{
                  background: 'rgba(28,25,23,0.04)', padding: '10px 12px', borderRadius: 8,
                  border: '1px solid var(--lp-border-light)'
                }}>
                  <div style={{ fontSize: '0.72rem', color: 'var(--lp-text-muted)', fontFamily: 'var(--lp-font-mono)', marginBottom: 2 }}>
                    {s.label}
                  </div>
                  <div style={{ fontSize: '0.85rem', color: 'var(--lp-text-primary)', fontWeight: 600 }}>
                    {s.val}
                  </div>
                </div>
              ))}
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', paddingTop: 16, borderTop: '1px solid var(--lp-border-light)' }}>
              <div style={{ fontSize: '0.8rem', color: 'var(--lp-text-muted)' }}>
                Compliance Mapping: <strong>{selectedControl.compliance.join(' · ')}</strong>
              </div>
              <button 
                className="lp-btn lp-btn-primary" 
                style={{ padding: '0.4rem 1rem', fontSize: '0.82rem' }}
                onClick={() => setSelectedControl(null)}
              >
                Close Spec
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ── Interactive SLA & Vulnerability Handling Matrix ───────── */}
      <h2>Vulnerability Disclosure &amp; Fix SLA Matrix</h2>
      <p>
        We follow a coordinated disclosure standard. Adjust the severity selector below to inspect our guaranteed response times and patch execution windows:
      </p>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 10, margin: '1.5rem 0' }}>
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
              transition: 'all 0.2s'
            }}
          >
            <div style={{ fontSize: '0.75rem', fontFamily: 'var(--lp-font-mono)', textTransform: 'uppercase', color: sla.color, fontWeight: 700 }}>
              {sla.severity}
            </div>
            <div style={{ fontSize: '1.4rem', fontFamily: 'var(--lp-font-display)', color: 'var(--lp-text-primary)', margin: '4px 0' }}>
              {sla.response}
            </div>
            <div style={{ fontSize: '0.72rem', color: 'var(--lp-text-muted)' }}>
              First Response
            </div>
          </button>
        ))}
      </div>

      <div className="pub-card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 16 }}>
        <div>
          <h3 style={{ margin: '0 0 6px' }}>Selected SLA Commitment: {SLA_DATA[selectedSev].severity} Severity</h3>
          <p style={{ margin: 0, fontSize: '0.92rem' }}>
            First triage response within <strong>{SLA_DATA[selectedSev].response}</strong>. Remediation code patch or mitigation deployed within <strong>{SLA_DATA[selectedSev].fix}</strong>.
          </p>
        </div>
        <a href="mailto:security@trustflow.dev" className="lp-btn lp-btn-outline" style={{ padding: '0.5rem 1rem', fontSize: '0.85rem' }}>
          Report Vulnerability
        </a>
      </div>

      {/* ── Cryptographic Key & Security Contact Card ────────────────── */}
      <h2>Security Attestation &amp; Contact</h2>
      <div className="pub-grid">
        <div className="pub-card">
          <h3 style={{ display: 'flex', alignItems: 'center', gap: 8, margin: '0 0 10px' }}>
            <Key size={18} style={{ color: 'var(--lp-accent)' }} /> Security Team PGP Key
          </h3>
          <p style={{ fontSize: '0.85rem', color: 'var(--lp-text-muted)', marginBottom: 12 }}>
            Encrypted reports can be sent directly to our security engineers using our public PGP key fingerprint:
          </p>
          <div style={{
            background: '#1C1917', color: '#A8A29E', padding: '10px 12px', borderRadius: 6,
            fontFamily: 'var(--lp-font-mono)', fontSize: '0.75rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center'
          }}>
            <span>8F9A-3B2C-1E4D-7F0A-9921-EBA4</span>
            <button 
              onClick={handleCopyKey}
              style={{ background: 'none', border: 'none', color: copiedKey ? '#059669' : '#fff', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 4 }}
            >
              {copiedKey ? <CheckCircle2 size={14} /> : <Copy size={14} />}
              {copiedKey ? 'Copied' : 'Copy'}
            </button>
          </div>
        </div>

        <div className="pub-card">
          <h3 style={{ display: 'flex', alignItems: 'center', gap: 8, margin: '0 0 10px' }}>
            <FileText size={18} style={{ color: 'var(--lp-accent)' }} /> Security.txt File
          </h3>
          <p style={{ fontSize: '0.85rem', color: 'var(--lp-text-muted)', marginBottom: 12 }}>
            Machine-readable security contact policy available according to RFC 9116 specification:
          </p>
          <a 
            href="/.well-known/security.txt" 
            target="_blank" 
            rel="noopener noreferrer"
            className="lp-btn lp-btn-outline"
            style={{ width: '100%', justifyContent: 'center', padding: '0.5rem', fontSize: '0.85rem' }}
          >
            <ExternalLink size={14} /> View /.well-known/security.txt
          </a>
        </div>
      </div>
    </PublicLayout>
  );
}
