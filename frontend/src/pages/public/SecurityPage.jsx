import React from 'react';
import { Lock, Key, ShieldCheck, Database, Users, Cpu, FileText, Bell } from 'lucide-react';
import PublicLayout from './PublicLayout';

const controls = [
  {
    icon: Key,
    title: 'Authentication',
    desc: 'JWT (HS256) with mandatory 64+ char signing key. bcrypt password hashing. Optional TOTP MFA with QR provisioning (pyotp + qrcode).',
  },
  {
    icon: ShieldCheck,
    title: 'API Keys',
    desc: 'Per-application tf_live_* keys, SHA-256 hashed at rest. Redis sliding-window rate limit (1000 req/60s default, per-tenant configurable).',
  },
  {
    icon: Users,
    title: 'Tenant Isolation',
    desc: 'Every event, incident, playbook, and notification preference is scoped by tenant_id + application_id. Row-level enforcement in every query.',
  },
  {
    icon: Database,
    title: 'Data at Rest',
    desc: 'PostgreSQL 16 with TimescaleDB. Backups AES-256 encrypted; retention 7 days by default. Redis requires password.',
  },
  {
    icon: Lock,
    title: 'Data in Transit',
    desc: 'TLS 1.2+ via Let\'s Encrypt on all public endpoints. Internal service-to-service communication runs on a private Docker network.',
  },
  {
    icon: Cpu,
    title: 'Runtime Isolation',
    desc: 'Each service runs in its own container with least-privilege config. No secrets baked into images — all injected via env at start.',
  },
  {
    icon: FileText,
    title: 'Audit Logging',
    desc: 'AuditLog table records every admin action (role changes, playbook edits, key revocations) with actor, tenant, timestamp, and IP.',
  },
  {
    icon: Bell,
    title: 'Alerting',
    desc: 'Per-user notification routing over Telegram, WhatsApp, Slack, Email, or generic webhook. Severity thresholds configurable per channel.',
  },
];

export default function SecurityPage() {
  return (
    <PublicLayout
      eyebrow="Security"
      title="How TrustFlow secures your data"
      subtitle="The controls that protect the SOC platform that protects you."
    >
      <div className="pub-grid">
        {controls.map((c) => (
          <div key={c.title} className="pub-card">
            <div style={{
              width: 40, height: 40, borderRadius: 10,
              background: 'var(--lp-accent)', color: '#fff',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              marginBottom: 14, boxShadow: '0 4px 12px rgba(74, 93, 79, 0.25)',
            }}>
              <c.icon size={20} />
            </div>
            <h3 style={{ margin: '0 0 6px' }}>{c.title}</h3>
            <p style={{ marginBottom: 0, fontSize: '0.92rem' }}>{c.desc}</p>
          </div>
        ))}
      </div>

      <h2>Compliance posture</h2>
      <p>
        The platform is architected to support <strong>SOC 2 Type II</strong> and
        <strong> ISO 27001</strong> evidence generation out of the box. The Compliance dashboard
        produces reports for 15 controls (access management, encryption, logging, change management,
        incident response) with evidence pulled directly from live audit data.
      </p>

      <div className="pub-callout">
        <strong>Attestation status.</strong> TrustFlow itself is not yet SOC 2 certified — the
        Community and Professional tiers are pre-audit. If you require an in-flight audit report
        (Type I or Type II), talk to us about the Enterprise tier and a shared-audit engagement.
      </div>

      <h2>Vulnerability handling</h2>
      <p>
        We follow a coordinated disclosure model. Please report vulnerabilities via our
        {' '}<a href="/security/disclosure">responsible disclosure</a> policy — <strong>do not</strong> open a
        public GitHub issue. First response within 3 business days; fix or mitigation within 30 days for
        high/critical, 90 days for medium/low.
      </p>

      <h2>Third-party dependencies</h2>
      <p>
        We monitor CVEs against pinned versions using GitHub Dependabot on every push to <code>main</code>.
        Critical CVE patches are shipped within 72 hours; high within 14 days.
      </p>

      <h2>Contact</h2>
      <p>
        Security team: <a href="mailto:security@trustflow.dev">security@trustflow.dev</a> ·
        {' '}Machine-readable contact: <a href="/.well-known/security.txt">/.well-known/security.txt</a>
      </p>
    </PublicLayout>
  );
}
