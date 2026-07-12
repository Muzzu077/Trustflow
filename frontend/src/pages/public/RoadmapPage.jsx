import React from 'react';
import { CheckCircle2, Circle, GitCommitVertical } from 'lucide-react';
import PublicLayout from './PublicLayout';

const roadmap = [
  {
    quarter: 'Shipped',
    status: 'done',
    items: [
      'Multi-tenant SOC dashboard with 20+ pages',
      'Hybrid detection engine: 17 YAML rules + Isolation Forest + UEBA',
      'SDK integration for Node (Express) and Python',
      'JWT auth + MFA (TOTP), bcrypt password hashing',
      'SOAR playbooks: built-in + visual custom builder',
      'MITRE ATT&CK mapping + attack graph (NetworkX / Neo4j)',
      'SIEM connectors: Splunk HEC, Elastic, Datadog, Webhook',
      'SOC 2 / ISO 27001 evidence report generation',
      'Docker Compose + Dokploy deployment',
      'Public Privacy, Terms, Security, Docs, Benchmarks, Status pages',
    ],
  },
  {
    quarter: 'Q3 2026',
    status: 'in-progress',
    items: [
      'Full decomposition of api/main.py into per-domain routers',
      'Prometheus /metrics endpoint + Grafana dashboards',
      'Sentry error tracking integration',
      'React.lazy() code-splitting for landing page bundle',
      'Redis caching layer for dashboard KPIs',
      'CHANGELOG automation via release-please',
    ],
  },
  {
    quarter: 'Q4 2026',
    status: 'planned',
    items: [
      'Kubernetes Helm chart',
      'Celery-based background workers (notifications, reports, threat intel refresh)',
      'SAML / OIDC single sign-on',
      'Custom RBAC roles beyond admin/user',
      'Public SOC 2 Type I audit',
      'PagerDuty + Opsgenie alert connectors',
    ],
  },
  {
    quarter: 'Q1 2027',
    status: 'planned',
    items: [
      'Managed hosted tier general availability',
      'SOC 2 Type II attestation',
      'Long-term event storage tier (S3 + Parquet)',
      'Anomaly model auto-retraining based on analyst feedback loop',
      'Native mobile app (iOS/Android) for incident triage on-call',
    ],
  },
];

const iconFor = (status) =>
  status === 'done' ? CheckCircle2 : status === 'in-progress' ? GitCommitVertical : Circle;

export default function RoadmapPage() {
  return (
    <PublicLayout
      eyebrow="Roadmap"
      title="Where we're headed"
      subtitle="Public roadmap. Dates slip. Priorities are earnest signals, not promises."
    >
      <div className="pub-callout">
        <strong>Have a request?</strong> Open a GitHub Discussion or email
        {' '}<a href="mailto:hello@trustflow.dev">hello@trustflow.dev</a>. We prioritize by number of asks
        weighted by whether an item unblocks a self-hoster from adopting the platform.
      </div>

      {roadmap.map((group) => {
        const Icon = iconFor(group.status);
        return (
          <div key={group.quarter} className="pub-card" style={{ padding: '1.75rem 2rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: '1rem' }}>
              <Icon size={20} style={{ color: group.status === 'done' ? '#059669' : 'var(--lp-accent)' }} />
              <h3 style={{ margin: 0 }}>{group.quarter}</h3>
              <span className={`pub-status-pill ${group.status === 'done' ? 'ok' : group.status === 'in-progress' ? 'warn' : 'unknown'}`}>
                {group.status.replace('-', ' ')}
              </span>
            </div>
            <ul style={{ margin: 0, paddingLeft: '1.25rem' }}>
              {group.items.map((it) => (
                <li key={it}>{it}</li>
              ))}
            </ul>
          </div>
        );
      })}

      <h2 style={{ marginTop: '3rem' }}>What we're <em>not</em> building</h2>
      <ul>
        <li><strong>Windows agents.</strong> The SDK is HTTP; deploy TrustFlow behind whatever Windows agent you already have.</li>
        <li><strong>An MSSP-style multi-customer portal.</strong> The multi-tenant model already covers this.</li>
        <li><strong>A no-code rule builder.</strong> YAML is the source of truth and stays that way.</li>
      </ul>
    </PublicLayout>
  );
}
