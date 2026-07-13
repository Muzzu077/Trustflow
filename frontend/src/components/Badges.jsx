import { getSeverity } from '../utils/helpers';

const BADGE_STYLES = {
  critical: { color: '#EF4444', bg: 'rgba(239,68,68,0.12)', border: 'rgba(239,68,68,0.3)' },
  high:     { color: '#F97316', bg: 'rgba(249,115,22,0.12)', border: 'rgba(249,115,22,0.3)' },
  medium:   { color: '#F59E0B', bg: 'rgba(245,158,11,0.12)', border: 'rgba(245,158,11,0.3)' },
  low:      { color: '#10B981', bg: 'rgba(16,185,129,0.12)', border: 'rgba(16,185,129,0.3)' },
  normal:   { color: '#8B949E', bg: 'rgba(139,148,158,0.1)', border: 'rgba(139,148,158,0.25)' },
  open:     { color: '#EF4444', bg: 'rgba(239,68,68,0.12)', border: 'rgba(239,68,68,0.3)' },
  investigating: { color: '#F59E0B', bg: 'rgba(245,158,11,0.12)', border: 'rgba(245,158,11,0.3)' },
  resolved: { color: '#10B981', bg: 'rgba(16,185,129,0.12)', border: 'rgba(16,185,129,0.3)' },
  closed:   { color: '#8B949E', bg: 'rgba(139,148,158,0.1)', border: 'rgba(139,148,158,0.25)' },
  amber:    { color: '#F59E0B', bg: 'rgba(245,158,11,0.12)', border: 'rgba(245,158,11,0.3)' },
};

function badgeStyle(key) {
  const s = BADGE_STYLES[key] || BADGE_STYLES.normal;
  return {
    display: 'inline-flex',
    alignItems: 'center',
    padding: '2px 8px',
    borderRadius: 6,
    fontSize: 10,
    fontFamily: 'var(--font-mono, monospace)',
    fontWeight: 600,
    letterSpacing: '0.06em',
    color: s.color,
    background: s.bg,
    border: `1px solid ${s.border}`,
    lineHeight: 1.5,
  };
}

export function RiskBadge({ score }) {
  const sev = getSeverity(score || 0);
  return <span style={badgeStyle(sev)}>{sev.toUpperCase()}</span>;
}

export function SeverityBadge({ severity }) {
  const s = (severity || 'low').toLowerCase();
  return <span style={badgeStyle(s)}>{s.toUpperCase()}</span>;
}

export function StatusBadge({ status }) {
  const s = (status || 'open').toLowerCase();
  return <span style={badgeStyle(s)}>{(status || 'OPEN').toUpperCase()}</span>;
}

export function AttackTypeBadge({ type }) {
  const label = (type || 'unknown').replace('_', ' ').toUpperCase();
  const classMap = {
    brute_force:        'high',
    sql_injection:      'critical',
    data_exfiltration:  'amber',
    port_scan:          'medium',
    normal:             'normal',
    unknown:            'low',
  };
  const key = classMap[type] || 'low';
  return <span style={badgeStyle(key)}>{label}</span>;
}

export function RiskBar({ score }) {
  const sev = getSeverity(score || 0);
  const colorMap = { critical: '#EF4444', high: '#F97316', medium: '#F59E0B', low: '#10B981' };
  const barColor = colorMap[sev] || '#8B949E';
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
      <div style={{
        flex: 1, height: 4, background: 'rgba(48,54,61,0.5)', borderRadius: 2, overflow: 'hidden'
      }}>
        <div style={{
          width: `${score}%`,
          height: '100%',
          background: barColor,
          borderRadius: 2,
          transition: 'width 0.5s ease',
          boxShadow: `0 0 4px ${barColor}44`,
        }} />
      </div>
      <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: barColor, minWidth: 28 }}>
        {Math.round(score || 0)}
      </span>
    </div>
  );
}
