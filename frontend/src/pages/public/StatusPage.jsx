import React, { useEffect, useState, useCallback } from 'react';
import { RefreshCw, Info } from 'lucide-react';
import PublicLayout from './PublicLayout';

function useLiveHealth() {
  const [state, setState] = useState({
    api: 'unknown',
    database: 'unknown',
    redis: 'unknown',
    latency: null,
    last: null,
  });

  const refresh = useCallback(async () => {
    const t0 = performance.now();
    let api = 'bad';
    let latency = null;
    try {
      const res = await fetch('/api/health', { cache: 'no-store' });
      latency = Math.round(performance.now() - t0);
      api = res.ok ? 'ok' : 'bad';
    } catch {
      api = 'bad';
    }

    let database = 'unknown';
    let redis = 'unknown';
    try {
      const r = await fetch('/health/ready', { cache: 'no-store' });
      const data = await r.json().catch(() => null);
      if (data?.checks) {
        database = data.checks.database ? 'ok' : 'bad';
        redis = data.checks.redis ? 'ok' : 'warn';
      } else if (r.ok) {
        database = 'ok';
      } else {
        database = 'bad';
      }
    } catch {
      database = 'unknown';
      redis = 'unknown';
    }

    setState({ api, database, redis, latency, last: new Date() });
  }, []);

  useEffect(() => {
    refresh();
    const t = setInterval(refresh, 15000);
    return () => clearInterval(t);
  }, [refresh]);

  return [state, refresh];
}

const StatusPill = ({ status }) => {
  const label =
    status === 'ok' ? 'Operational'
      : status === 'warn' ? 'Degraded / Fallback'
        : status === 'bad' ? 'Unavailable'
          : 'Not Measured';
  return (
    <span className={`pub-status-pill ${status}`}>
      <span className="pub-status-dot" />
      {label}
    </span>
  );
};

export default function StatusPage() {
  const [health, refresh] = useLiveHealth();
  const [pinging, setPinging] = useState(false);

  const handleManualPing = async () => {
    setPinging(true);
    await refresh();
    setTimeout(() => setPinging(false), 400);
  };

  const services = [
    {
      id: 'api',
      name: 'API Gateway (FastAPI)',
      description: 'REST API, authentication, and WebSocket event streaming endpoint.',
      status: health.api,
      meta: health.latency !== null ? `Measured roundtrip: ${health.latency} ms` : 'Awaiting probe',
    },
    {
      id: 'db',
      name: 'PostgreSQL Database',
      description: 'Primary store for tenants, events, incidents, cases, and audit logs.',
      status: health.database,
      meta: 'Checked via /health/ready',
    },
    {
      id: 'redis',
      name: 'Redis Cache & Stream Queue',
      description: 'Rate limiting, token revocation cache, and async ingest stream buffer.',
      status: health.redis,
      meta: health.redis === 'warn' ? 'Running in fallback mode without Redis' : 'Checked via /health/ready',
    },
  ];

  const overall =
    health.api === 'ok' && health.database === 'ok'
      ? (health.redis === 'warn' ? 'warn' : 'ok')
      : health.api === 'unknown'
        ? 'unknown'
        : 'bad';

  return (
    <PublicLayout
      eyebrow="System Health"
      title="Platform Status"
      subtitle="Live health checks polled directly from /api/health and /health/ready every 15 seconds. No synthetic uptime percentages."
    >
      <div style={{
        display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap',
        background: 'var(--lp-bg-card)', backdropFilter: 'blur(16px)',
        border: '1px solid var(--lp-border-light)', borderRadius: 'var(--lp-radius)',
        padding: '1.75rem 2rem', marginBottom: '2rem', gap: '1.5rem',
      }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
            <span style={{
              width: 12, height: 12, borderRadius: '50%',
              background: overall === 'ok' ? '#059669' : overall === 'warn' ? '#D97706' : overall === 'bad' ? '#B91C1C' : '#78716C',
              display: 'inline-block',
            }} />
            <h2 style={{ margin: 0, fontSize: '1.6rem', color: 'var(--lp-text-primary)' }}>
              {overall === 'ok' ? 'Core Services Responding'
                : overall === 'warn' ? 'Core Ready (Optional Service Degraded)'
                  : overall === 'unknown' ? 'Checking Service Health...'
                    : 'Health Check Failing'}
            </h2>
          </div>
          <div style={{ fontSize: '0.84rem', color: 'var(--lp-text-muted)', fontFamily: 'var(--lp-font-mono)' }}>
            Last checked: <strong>{health.last ? health.last.toLocaleTimeString() : '—'}</strong>
            {health.latency !== null && ` · API latency: ${health.latency} ms`}
          </div>
        </div>

        <button
          className="lp-btn lp-btn-outline"
          onClick={handleManualPing}
          disabled={pinging}
          style={{ padding: '0.65rem 1.4rem', fontSize: '0.85rem', display: 'flex', alignItems: 'center', gap: 8 }}
        >
          <RefreshCw size={14} />
          {pinging ? 'Checking...' : 'Check Now'}
        </button>
      </div>

      <h2>Live Component Checks</h2>
      <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', margin: '1.25rem 0 2.5rem' }}>
        {services.map((svc) => (
          <div key={svc.id} className="pub-card" style={{ margin: 0, padding: '1.35rem 1.5rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '1rem' }}>
              <div>
                <div style={{ fontWeight: 600, color: 'var(--lp-text-primary)', fontSize: '1.05rem', marginBottom: 4 }}>
                  {svc.name}
                </div>
                <div style={{ fontSize: '0.86rem', color: 'var(--lp-text-muted)' }}>
                  {svc.description}
                </div>
                <div style={{ fontSize: '0.74rem', fontFamily: 'var(--lp-font-mono)', color: 'var(--lp-text-muted)', marginTop: 6 }}>
                  {svc.meta}
                </div>
              </div>
              <StatusPill status={svc.status} />
            </div>
          </div>
        ))}
      </div>

      <h2>Historical Uptime &amp; Incident Log</h2>
      <div className="pub-card" style={{ padding: '1.5rem', display: 'flex', alignItems: 'flex-start', gap: 12 }}>
        <Info size={20} style={{ color: 'var(--lp-accent)', flexShrink: 0, marginTop: 2 }} />
        <div>
          <div style={{ fontWeight: 600, color: 'var(--lp-text-primary)', marginBottom: 4 }}>
            External uptime history not yet connected
          </div>
          <div style={{ fontSize: '0.88rem', color: 'var(--lp-text-muted)', lineHeight: 1.6 }}>
            We do not display fabricated 30-day bars or hardcoded uptime percentages. Connect an external
            synthetic monitor (e.g., Uptime Kuma or Better Stack) against <code>/health/ready</code> to
            publish verified historical availability and incident records.
          </div>
        </div>
      </div>

      <h2>Planned SLA Targets</h2>
      <table className="pub-table">
        <thead>
          <tr>
            <th>Tier</th>
            <th>Availability Target</th>
            <th>Notes</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td style={{ fontWeight: 600 }}>Self-Hosted</td>
            <td>Operator-managed</td>
            <td>Dependent on customer infrastructure and monitoring.</td>
          </tr>
          <tr>
            <td style={{ fontWeight: 600 }}>Hosted SaaS (Standard)</td>
            <td>99.9% target</td>
            <td>Contractual SLAs apply once published with external uptime monitoring.</td>
          </tr>
          <tr>
            <td style={{ fontWeight: 600 }}>Enterprise</td>
            <td>Custom</td>
            <td>Dedicated deployment and written SLA terms.</td>
          </tr>
        </tbody>
      </table>
    </PublicLayout>
  );
}
