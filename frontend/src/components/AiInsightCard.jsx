import React from 'react';
import { Bot, ArrowRight, ShieldCheck, AlertTriangle } from 'lucide-react';

export default function AiInsightCard({ stats = {}, incidents = [], navigate }) {
  const openIncidents = incidents.filter(i => String(i.status || '').toUpperCase() === 'OPEN');
  const openCount = openIncidents.length;
  const criticalCount = Number(stats.critical_events || 0);
  const topIncident = [...openIncidents].sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0))[0] || null;
  const isAlert = openCount > 0 || criticalCount > 0;

  return (
    <div style={{
      background: 'var(--bg-card)',
      border: '1px solid var(--border-mid)',
      borderRadius: 'var(--radius-lg, 12px)',
      padding: '20px 22px',
      position: 'relative',
      overflow: 'hidden',
      boxShadow: 'var(--shadow-sm)',
      fontFamily: 'var(--font-body, sans-serif)',
    }}>
      <div style={{
        position: 'absolute',
        top: 0,
        left: 0,
        right: 0,
        height: 3,
        background: isAlert ? 'var(--accent-warm, #C2410C)' : 'var(--accent-green, #059669)',
      }} />

      <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 12 }}>
        <div style={{
          width: 32,
          height: 32,
          borderRadius: '50%',
          background: isAlert ? 'rgba(194, 65, 12, 0.12)' : 'rgba(5, 150, 105, 0.12)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          color: isAlert ? 'var(--accent-warm, #C2410C)' : 'var(--accent-green, #059669)',
        }}>
          {isAlert ? <AlertTriangle size={16} /> : <ShieldCheck size={16} />}
        </div>
        <div>
          <div style={{
            fontFamily: 'var(--font-mono, monospace)',
            fontSize: '0.62rem',
            letterSpacing: '0.12em',
            color: 'var(--text-muted)',
            fontWeight: 700,
          }}>
            TRIAGE SUMMARY
          </div>
          <div style={{
            fontFamily: 'var(--font-display, serif)',
            fontSize: '1rem',
            fontWeight: 600,
            color: 'var(--text-primary)',
            marginTop: 2,
          }}>
            {isAlert ? `${openCount} open incident${openCount === 1 ? '' : 's'} require review` : 'No active incidents'}
          </div>
        </div>
      </div>

      {isAlert ? (
        <div style={{ fontSize: '0.83rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
          {topIncident ? (
            <>
              Highest-risk open incident: <strong style={{ color: 'var(--text-primary)' }}>INC-{String(topIncident.id).padStart(4, '0')}</strong>
              {topIncident.attack_type ? ` (${topIncident.attack_type})` : ''}
              {typeof topIncident.risk_score === 'number' ? ` · risk ${Math.round(topIncident.risk_score)}` : ''}.
              {topIncident.note && (
                <div style={{ marginTop: 8, color: 'var(--text-muted)', fontSize: '0.8rem' }}>
                  {topIncident.note.slice(0, 180)}{topIncident.note.length > 180 ? '…' : ''}
                </div>
              )}
            </>
          ) : (
            <span>{criticalCount} critical-severity event{criticalCount === 1 ? '' : 's'} recorded in current telemetry.</span>
          )}
        </div>
      ) : (
        <p style={{ fontSize: '0.83rem', color: 'var(--text-secondary)', lineHeight: 1.5, margin: 0 }}>
          No open incidents or AI triage notes are awaiting action. Use the Security Copilot to query historical events when needed.
        </p>
      )}

      <button
        type="button"
        onClick={() => {
          const target = topIncident ? `/incidents/${topIncident.id}` : '/copilot';
          if (navigate) navigate(target);
          else window.location.href = target;
        }}
        style={{
          background: 'transparent',
          border: 'none',
          color: 'var(--accent)',
          fontSize: '0.75rem',
          fontWeight: 600,
          fontFamily: 'var(--font-mono, monospace)',
          display: 'inline-flex',
          alignItems: 'center',
          gap: 6,
          marginTop: 14,
          cursor: 'pointer',
          padding: 0,
        }}
      >
        <Bot size={13} />
        {topIncident ? 'INVESTIGATE TOP INCIDENT' : 'OPEN SECURITY COPILOT'} <ArrowRight size={12} />
      </button>
    </div>
  );
}
