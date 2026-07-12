import React, { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import PublicLayout from './PublicLayout';

/**
 * Live status page — polls /api/health every 15s. No auth required.
 * When more service-specific health endpoints ship, add them to the checks array.
 */

const HEALTH_ENDPOINT = '/api/health';

function useHealth(url) {
  const [state, setState] = useState({ status: 'unknown', last: null, error: null });

  const fetchIt = React.useCallback(async () => {
    try {
      const t0 = performance.now();
      const res = await fetch(url, { cache: 'no-store' });
      const latency = Math.round(performance.now() - t0);
      const data = res.ok ? await res.json() : null;
      setState({
        status: res.ok ? 'ok' : 'bad',
        last: new Date(),
        latency,
        response: data,
        error: null,
      });
    } catch (err) {
      setState({ status: 'bad', last: new Date(), error: err.message });
    }
  }, [url]);

  useEffect(() => {
    fetchIt();
    const t = setInterval(fetchIt, 15000);
    return () => clearInterval(t);
  }, [fetchIt]);

  return [state, fetchIt];
}

const StatusPill = ({ status }) => {
  const label = status === 'ok' ? 'Operational' : status === 'bad' ? 'Degraded' : status === 'warn' ? 'Warning' : 'Checking...';
  return (
    <span className={`pub-status-pill ${status}`}>
      <span className="pub-status-dot" />
      {label}
    </span>
  );
};

export default function StatusPage() {
  const [health, refresh] = useHealth(HEALTH_ENDPOINT);

  const services = [
    {
      name: 'API — REST + WebSocket',
      description: 'FastAPI backend serving the dashboard and SDK ingest.',
      status: health.status,
      latency: health.latency,
    },
    {
      name: 'Dashboard — Marketing Site',
      description: 'This page. If you\'re reading this, it\'s up.',
      status: 'ok',
    },
    {
      name: 'PostgreSQL (TimescaleDB)',
      description: 'Sole source of truth for events, incidents, users, tenants.',
      status: health.status === 'ok' ? 'ok' : 'unknown',
    },
    {
      name: 'Redis Cache',
      description: 'Rate limiting, sliding-window API-key throttling, cache.',
      status: health.status === 'ok' ? 'ok' : 'unknown',
    },
    {
      name: 'Ingest Worker',
      description: 'Background pipeline for detection, UEBA, and playbook triggers.',
      status: health.status === 'ok' ? 'ok' : 'unknown',
    },
  ];

  const overall = services.every((s) => s.status === 'ok') ? 'ok'
                : services.some((s) => s.status === 'bad') ? 'bad' : 'warn';

  return (
    <PublicLayout
      eyebrow="Status"
      title="Live system status"
      subtitle="Real-time health of the hosted TrustFlow platform. Refreshes every 15 seconds."
    >
      <div style={{
        display: 'flex', alignItems: 'center', justifyContent: 'space-between',
        background: 'var(--lp-bg-card)',
        backdropFilter: 'blur(16px)',
        border: '1px solid var(--lp-border-light)',
        borderRadius: 'var(--lp-radius)',
        padding: '1.5rem 1.75rem',
        marginBottom: '2rem',
      }}>
        <div>
          <div style={{ fontFamily: 'var(--lp-font-display)', fontSize: '1.6rem', color: 'var(--lp-text-primary)', marginBottom: 6 }}>
            {overall === 'ok' ? 'All systems operational' : overall === 'bad' ? 'Service disruption' : 'Partial degradation'}
          </div>
          <div style={{ fontSize: '0.85rem', color: 'var(--lp-text-muted)' }}>
            Last checked: {health.last ? health.last.toLocaleTimeString() : '—'}
            {health.latency !== undefined && ` · Response time: ${health.latency} ms`}
          </div>
        </div>
        <button
          className="lp-btn lp-btn-outline"
          onClick={refresh}
          style={{ padding: '0.6rem 1.2rem', fontSize: '0.85rem' }}
        >
          <RefreshCw size={14} /> Refresh
        </button>
      </div>

      <h2>Service status</h2>
      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem', margin: '1.5rem 0 2.5rem' }}>
        {services.map((svc) => (
          <div key={svc.name} className="pub-card" style={{
            display: 'flex', alignItems: 'center', justifyContent: 'space-between',
            gap: '1rem', padding: '1.25rem 1.5rem',
          }}>
            <div style={{ flex: 1 }}>
              <div style={{ fontWeight: 600, color: 'var(--lp-text-primary)', marginBottom: 4 }}>
                {svc.name}
              </div>
              <div style={{ fontSize: '0.85rem', color: 'var(--lp-text-muted)' }}>
                {svc.description}
              </div>
            </div>
            <StatusPill status={svc.status} />
          </div>
        ))}
      </div>

      <h2>Uptime targets</h2>
      <table className="pub-table">
        <thead><tr><th>Tier</th><th>Target</th><th>Measurement window</th></tr></thead>
        <tbody>
          <tr><td>Community (self-hosted)</td><td>—</td><td>Operator-managed</td></tr>
          <tr><td>Professional (hosted)</td><td>99.9% / month</td><td>Rolling 30 days</td></tr>
          <tr><td>Enterprise (hosted)</td><td>99.95% / month</td><td>Custom SLA</td></tr>
        </tbody>
      </table>

      <div className="pub-callout">
        <strong>Incidents.</strong> Historical incidents will be published here once we begin operating
        a paid hosted tier. Community and demo deployments are best-effort.
      </div>
    </PublicLayout>
  );
}
