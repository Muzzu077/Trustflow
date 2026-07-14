import React from 'react';
import { Shield, AlertTriangle, CheckCircle, Info } from 'lucide-react';

export default function ExecutiveSummary({ status = 'secure', message, details }) {
  const isSecure = status === 'secure';
  const isWarning = status === 'warning';
  const isCritical = status === 'critical';

  let bg = 'rgba(5, 150, 105, 0.04)';
  let border = '1px solid rgba(5, 150, 105, 0.16)';
  let color = 'var(--accent-green, #059669)';
  let Icon = CheckCircle;
  let title = 'Everything looks healthy.';

  if (isWarning) {
    bg = 'rgba(217, 119, 6, 0.04)';
    border = '1px solid rgba(217, 119, 6, 0.16)';
    color = 'var(--accent-amber, #D97706)';
    Icon = Info;
    title = 'Minor vulnerabilities require attention.';
  } else if (isCritical) {
    bg = 'rgba(185, 28, 28, 0.04)';
    border = '1px solid rgba(185, 28, 28, 0.16)';
    color = 'var(--accent-red, #B91C1C)';
    Icon = AlertTriangle;
    title = 'Action required: active security risks identified.';
  }

  return (
    <div style={{
      background: bg,
      border: border,
      borderRadius: 'var(--radius-md, 8px)',
      padding: '12px 20px',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'space-between',
      gap: 16,
      marginBottom: 24,
      boxShadow: 'var(--shadow-sm)',
      fontFamily: 'var(--font-body, sans-serif)'
    }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
        <Icon size={18} style={{ color: color, flexShrink: 0 }} />
        <div>
          <span style={{
            fontSize: '0.86rem',
            fontWeight: 700,
            color: 'var(--text-primary)',
            display: 'block',
            lineHeight: 1.2
          }}>
            {message || title}
          </span>
          {details && (
            <span style={{
              fontSize: '0.78rem',
              color: 'var(--text-secondary)',
              display: 'block',
              marginTop: 2
            }}>
              {details}
            </span>
          )}
        </div>
      </div>
      <div style={{
        fontFamily: 'var(--font-mono, monospace)',
        fontSize: '0.62rem',
        letterSpacing: '0.1em',
        padding: '2px 8px',
        borderRadius: 4,
        background: 'rgba(20, 17, 15, 0.05)',
        color: 'var(--text-muted)',
        textTransform: 'uppercase'
      }}>
        SYSTEM LOG STATUS
      </div>
    </div>
  );
}
