import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Shield, Globe, Cpu, Zap, ShieldAlert, ChevronDown, ChevronUp, Clock } from 'lucide-react';
import { RiskBadge, StatusBadge } from './Badges';
import { formatDateTime } from '../utils/helpers';
import { fetchSecurityTimeline } from '../api/client';

function iconForPhase(phase) {
  if (phase === 'before') return Globe;
  if (phase === 'after') return Zap;
  if (phase === 'during') return ShieldAlert;
  return Shield;
}

function typeLabelForPhase(phase, evt) {
  if (evt.type) return String(evt.type).toUpperCase();
  if (phase === 'before') return 'ASM';
  if (phase === 'after') return 'SOAR';
  if (phase === 'during') return 'SIEM';
  return 'EVENT';
}

function riskFromSeverity(sev) {
  const s = String(sev || '').toLowerCase();
  if (s === 'critical') return 90;
  if (s === 'high') return 75;
  if (s === 'medium') return 50;
  if (s === 'low') return 25;
  return 10;
}

export default function UnifiedSecurityTimeline({ events: propEvents, limit = 8 }) {
  const [expandedId, setExpandedId] = useState(null);
  const [fetchedEvents, setFetchedEvents] = useState([]);
  const [loading, setLoading] = useState(!Array.isArray(propEvents));

  useEffect(() => {
    if (Array.isArray(propEvents)) {
      setLoading(false);
      return;
    }
    let mounted = true;
    fetchSecurityTimeline()
      .then((res) => {
        if (!mounted) return;
        setFetchedEvents(Array.isArray(res?.data) ? res.data : []);
      })
      .catch(() => {
        if (mounted) setFetchedEvents([]);
      })
      .finally(() => {
        if (mounted) setLoading(false);
      });
    return () => { mounted = false; };
  }, [propEvents]);

  const rawEvents = Array.isArray(propEvents) ? propEvents : fetchedEvents;
  const timelineEvents = rawEvents.slice(0, limit).map((evt, idx) => {
    const phase = evt.phase || (evt.type === 'ASM' ? 'before' : evt.type === 'SOAR' ? 'after' : 'during');
    return {
      id: evt.id || `${phase}-${evt.timestamp || evt.time || idx}`,
      type: typeLabelForPhase(phase, evt),
      title: evt.title || 'Security Event',
      desc: evt.description || evt.desc || '',
      time: evt.timestamp || evt.time,
      risk: typeof evt.risk === 'number' ? evt.risk : riskFromSeverity(evt.severity),
      status: evt.status || (phase === 'after' ? 'RESOLVED' : 'OPEN'),
      icon: evt.icon || (evt.type === 'EDR' ? Cpu : iconForPhase(phase)),
      details: evt.details || evt.meta || null,
    };
  });

  const getBadgeColor = (type) => {
    switch (type) {
      case 'ASM': return { color: 'var(--accent-blue)', bg: 'rgba(37,99,235,0.08)', border: 'rgba(37,99,235,0.22)' };
      case 'EDR':
      case 'SIEM': return { color: 'var(--accent-red)', bg: 'rgba(185,28,28,0.08)', border: 'rgba(185,28,28,0.22)' };
      case 'SOAR': return { color: 'var(--accent-purple)', bg: 'rgba(124,58,237,0.08)', border: 'rgba(124,58,237,0.22)' };
      default: return { color: 'var(--accent-green)', bg: 'rgba(5,150,105,0.08)', border: 'rgba(5,150,105,0.22)' };
    }
  };

  if (loading) {
    return (
      <div style={{ padding: '24px 0', textAlign: 'center', fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--text-muted)' }}>
        Loading security timeline...
      </div>
    );
  }

  if (!timelineEvents.length) {
    return (
      <div style={{
        padding: '32px 20px',
        textAlign: 'center',
        border: '1px dashed var(--border-mid)',
        borderRadius: 'var(--radius-md)',
        color: 'var(--text-muted)',
        fontSize: '0.84rem',
      }}>
        <Clock size={20} style={{ opacity: 0.45, marginBottom: 8 }} />
        <div style={{ fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 4 }}>
          No timeline events yet
        </div>
        <div>Run an ASM scan, ingest telemetry, or trigger a playbook to populate the chronological timeline.</div>
      </div>
    );
  }

  return (
    <div style={{ position: 'relative', display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div style={{
        position: 'absolute',
        top: 24,
        bottom: 24,
        left: 23,
        width: 1,
        background: 'var(--border-dim)',
        zIndex: 0,
      }} />

      {timelineEvents.map((evt, idx) => {
        const isExpanded = expandedId === evt.id;
        const Icon = evt.icon || Shield;
        const styleMeta = getBadgeColor(evt.type);
        const hasDetails = evt.details && typeof evt.details === 'object' && Object.keys(evt.details).length > 0;

        return (
          <motion.div
            key={evt.id}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.2, delay: idx * 0.03 }}
            style={{ position: 'relative', display: 'flex', gap: 14, zIndex: 1 }}
          >
            <div
              onClick={() => hasDetails && setExpandedId(isExpanded ? null : evt.id)}
              style={{
                width: 46,
                height: 46,
                borderRadius: '50%',
                background: 'var(--bg-elevated)',
                border: `1px solid ${isExpanded ? 'var(--accent)' : 'var(--border-mid)'}`,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                cursor: hasDetails ? 'pointer' : 'default',
                flexShrink: 0,
              }}
            >
              <Icon size={16} style={{ color: isExpanded ? 'var(--accent)' : styleMeta.color }} />
            </div>

            <div style={{
              flex: 1,
              background: isExpanded ? 'var(--bg-hover)' : 'var(--bg-elevated)',
              border: `1px solid ${isExpanded ? 'var(--border-bright)' : 'var(--border-dim)'}`,
              borderRadius: 'var(--radius-md)',
              padding: '14px 18px',
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 8, marginBottom: 6 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span style={{
                    fontSize: '0.62rem',
                    fontFamily: 'var(--font-mono)',
                    fontWeight: 700,
                    letterSpacing: '0.08em',
                    padding: '2px 8px',
                    borderRadius: 4,
                    background: styleMeta.bg,
                    color: styleMeta.color,
                    border: `1px solid ${styleMeta.border}`,
                  }}>{evt.type}</span>
                  <h4 style={{ fontSize: '0.88rem', fontWeight: 600, color: 'var(--text-primary)', margin: 0, fontFamily: 'var(--font-body)' }}>
                    {evt.title}
                  </h4>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.68rem', color: 'var(--text-muted)' }}>
                    {evt.time ? formatDateTime(evt.time) : '—'}
                  </span>
                  <RiskBadge score={evt.risk} />
                </div>
              </div>

              {evt.desc && (
                <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', lineHeight: 1.45, margin: '0 0 8px 0' }}>
                  {evt.desc}
                </p>
              )}

              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <StatusBadge status={evt.status} />
                {hasDetails && (
                  <button
                    type="button"
                    onClick={() => setExpandedId(isExpanded ? null : evt.id)}
                    style={{
                      background: 'transparent',
                      border: 'none',
                      fontSize: '0.7rem',
                      fontFamily: 'var(--font-mono)',
                      color: 'var(--text-muted)',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      gap: 4,
                    }}
                  >
                    {isExpanded ? <>HIDE DETAILS <ChevronUp size={12} /></> : <>VIEW DETAILS <ChevronDown size={12} /></>}
                  </button>
                )}
              </div>

              <AnimatePresence>
                {isExpanded && hasDetails && (
                  <motion.div
                    initial={{ height: 0, opacity: 0 }}
                    animate={{ height: 'auto', opacity: 1 }}
                    exit={{ height: 0, opacity: 0 }}
                    transition={{ duration: 0.18 }}
                    style={{ overflow: 'hidden' }}
                  >
                    <div style={{
                      marginTop: 12,
                      paddingTop: 10,
                      borderTop: '1px solid var(--border-dim)',
                      display: 'grid',
                      gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
                      gap: 12,
                      fontSize: '0.78rem',
                    }}>
                      {Object.entries(evt.details).map(([key, val]) => (
                        <div key={key}>
                          <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.6rem', color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: 2 }}>
                            {key.replace(/([A-Z])/g, ' $1').replace(/_/g, ' ')}
                          </div>
                          <div style={{ color: 'var(--text-secondary)', wordBreak: 'break-word' }}>
                            {typeof val === 'object' ? JSON.stringify(val) : String(val ?? '—')}
                          </div>
                        </div>
                      ))}
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          </motion.div>
        );
      })}
    </div>
  );
}
