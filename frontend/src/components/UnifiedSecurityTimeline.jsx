import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Shield, Globe, Cpu, Zap, Bot, Briefcase, Eye, ChevronDown, ChevronUp } from 'lucide-react';
import { RiskBadge, StatusBadge } from './Badges';
import { formatDateTime } from '../utils/helpers';

export default function UnifiedSecurityTimeline({ events: propEvents }) {
  const [expandedId, setExpandedId] = useState(null);

  const defaultEvents = [
    {
      id: 'evt-1',
      type: 'ASM',
      title: 'Perimeter Scan Completed on example.com',
      desc: 'Discovered 14 subdomains, queried certificate logs. Flagged 2 security headers missing.',
      time: new Date(Date.now() - 1000 * 60 * 15).toISOString(), // 15m ago
      risk: 45,
      status: 'RESOLVED',
      icon: Globe,
      details: {
        target: 'example.com',
        tool: 'DNS & Header Analyzer',
        findings: 'Missing Content-Security-Policy, Strict-Transport-Security not enforced.',
        remediation: 'Deploy HSTS and Content-Security-Policy headers in Nginx configuration.'
      }
    },
    {
      id: 'evt-2',
      type: 'EDR',
      title: 'Suspicious Execution Prevented',
      desc: 'Endpoint telemetry flagged unusual powershell script invoking external API endpoint.',
      time: new Date(Date.now() - 1000 * 60 * 45).toISOString(), // 45m ago
      risk: 85,
      status: 'OPEN',
      icon: Cpu,
      details: {
        host: 'PROD-SRV-04',
        process: 'powershell.exe -ExecutionPolicy Bypass -File C:\\Temp\\update.ps1',
        hash: 'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        remediation: 'Quarantined host server PROD-SRV-04. Initiating endpoint forensic logs sweep.'
      }
    },
    {
      id: 'evt-3',
      type: 'SOAR',
      title: 'Active Firewall Rule Block Executed',
      desc: 'Auto SOAR response policy rate-limited IP 198.51.100.12 following brute force signals.',
      time: new Date(Date.now() - 1000 * 3600 * 2).toISOString(), // 2h ago
      risk: 20,
      status: 'RESOLVED',
      icon: Zap,
      details: {
        trigger: 'Brute Force SSH Signal Threshold Exceeded',
        action: 'Null-route IP 198.51.100.12 on Edge Gateway',
        duration: 'Permanent block',
        remediation: 'Review host access policies and enforce public key only authentication.'
      }
    },
    {
      id: 'evt-4',
      type: 'AI',
      title: 'SOC Analyst Summary Generated',
      desc: 'Security Copilot generated natural language incident explanation for INC-0045.',
      time: new Date(Date.now() - 1000 * 3600 * 4).toISOString(), // 4h ago
      risk: 15,
      status: 'RESOLVED',
      icon: Bot,
      details: {
        summary: 'Incident INC-0045 involved multi-origin password spraying attacks targetting user accounts. Defense rules automatically triggered rate-limiting, containing the blast radius.',
        accuracy: '94% confidence',
        remediation: 'Inform system administrators to review target account status.'
      }
    },
    {
      id: 'evt-5',
      type: 'CASE',
      title: 'Investigation Case #1024 Assigned',
      desc: 'Assigned to Staff Analyst Muzzu. Focus area: Internal DNS exfiltration telemetry check.',
      time: new Date(Date.now() - 1000 * 3600 * 12).toISOString(), // 12h ago
      risk: 65,
      status: 'INVESTIGATING',
      icon: Briefcase,
      details: {
        caseId: 'CASE-1024',
        analyst: 'Muzzu',
        evidence: 'Exceeded threshold outbound DNS requests from workspace 10.45.2.14.',
        remediation: 'Investigating client device for DNS tunneling signatures.'
      }
    }
  ];

  const timelineEvents = propEvents || defaultEvents;

  const getBadgeColor = (type) => {
    switch (type) {
      case 'ASM': return { color: 'var(--accent-blue)', bg: 'rgba(37,99,235,0.06)', border: 'rgba(37,99,235,0.2)' };
      case 'EDR': return { color: 'var(--accent-red)', bg: 'rgba(185,28,28,0.06)', border: 'rgba(185,28,28,0.2)' };
      case 'SOAR': return { color: 'var(--accent-purple)', bg: 'rgba(124,58,237,0.06)', border: 'rgba(124,58,237,0.2)' };
      case 'AI': return { color: 'var(--accent-green)', bg: 'rgba(5,150,105,0.06)', border: 'rgba(5,150,105,0.2)' };
      default: return { color: 'var(--text-secondary)', bg: 'rgba(113,113,122,0.06)', border: 'rgba(113,113,122,0.2)' };
    }
  };

  return (
    <div style={{ position: 'relative', display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* Central timeline line connector */}
      <div style={{
        position: 'absolute',
        top: 24,
        bottom: 24,
        left: 27,
        width: 1,
        background: 'var(--border-dim, rgba(255,255,255,0.08))',
        zIndex: 0
      }} />

      {timelineEvents.map((evt, idx) => {
        const isExpanded = expandedId === evt.id;
        const Icon = evt.icon || Shield;
        const styleMeta = getBadgeColor(evt.type);

        return (
          <motion.div
            key={evt.id || idx}
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.22, delay: idx * 0.05 }}
            style={{
              position: 'relative',
              display: 'flex',
              gap: 16,
              zIndex: 1
            }}
          >
            {/* Timeline icon dot */}
            <div style={{
              width: 54,
              height: 54,
              borderRadius: '50%',
              background: 'var(--bg-elevated)',
              border: `1px solid ${isExpanded ? 'var(--accent)' : 'var(--border-mid)'}`,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              cursor: 'pointer',
              flexShrink: 0,
              boxShadow: isExpanded ? '0 0 12px rgba(194, 65, 12, 0.15)' : 'var(--shadow-sm)',
              transition: 'all 0.2s ease'
            }} onClick={() => setExpandedId(isExpanded ? null : evt.id)}>
              <Icon size={18} style={{ color: isExpanded ? 'var(--accent)' : styleMeta.color }} />
            </div>

            {/* Event Content Container */}
            <div style={{
              flex: 1,
              background: isExpanded ? 'var(--bg-glass-heavy)' : 'var(--bg-card)',
              border: `1px solid ${isExpanded ? 'var(--border-bright)' : 'var(--border-light)'}`,
              borderRadius: 'var(--radius-lg)',
              padding: '16px 20px',
              transition: 'all 0.2s ease',
              boxShadow: isExpanded ? 'var(--shadow-lg)' : 'var(--shadow-sm)'
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 8, marginBottom: 8 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span style={{
                    fontSize: '0.62rem',
                    fontFamily: 'var(--font-mono)',
                    fontWeight: 700,
                    letterSpacing: '0.08em',
                    padding: '2px 8px',
                    borderRadius: 4,
                    background: styleMeta.bg,
                    color: styleMeta.color,
                    border: `1px solid ${styleMeta.border}`
                  }}>{evt.type}</span>
                  <h4 style={{
                    fontSize: '0.9rem',
                    fontWeight: 600,
                    color: 'var(--text-primary)',
                    margin: 0,
                    fontFamily: 'var(--font-body)'
                  }}>{evt.title}</h4>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.68rem', color: 'var(--text-faint)' }}>
                    {formatDateTime(evt.time)}
                  </span>
                  <RiskBadge score={evt.risk} />
                </div>
              </div>

              <p style={{
                fontSize: '0.82rem',
                color: 'var(--text-secondary)',
                lineHeight: 1.45,
                margin: '0 0 10px 0'
              }}>{evt.desc}</p>

              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <StatusBadge status={evt.status} />
                <button
                  onClick={() => setExpandedId(isExpanded ? null : evt.id)}
                  style={{
                    background: 'transparent',
                    border: 'none',
                    fontSize: '0.72rem',
                    fontFamily: 'var(--font-mono)',
                    color: 'var(--text-muted)',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: 4
                  }}
                >
                  {isExpanded ? (
                    <>HIDE INSIGHTS <ChevronUp size={12} /></>
                  ) : (
                    <>EXPAND DEEP VIEW <ChevronDown size={12} /></>
                  )}
                </button>
              </div>

              {/* Collapsed details drawer */}
              <AnimatePresence>
                {isExpanded && (
                  <motion.div
                    initial={{ height: 0, opacity: 0 }}
                    animate={{ height: 'auto', opacity: 1 }}
                    exit={{ height: 0, opacity: 0 }}
                    transition={{ duration: 0.2 }}
                    style={{ overflow: 'hidden' }}
                  >
                    <div style={{
                      marginTop: 14,
                      paddingTop: 12,
                      borderTop: '1px solid var(--border-dim)',
                      display: 'grid',
                      gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
                      gap: 16,
                      fontSize: '0.78rem'
                    }}>
                      {Object.entries(evt.details).map(([key, val]) => (
                        <div key={key}>
                          <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.62rem', color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: 4 }}>
                            {key.replace(/([A-Z])/g, ' $1')}
                          </div>
                          <div style={{ color: 'var(--text-secondary)', lineHeight: 1.4, fontFamily: key === 'hash' || key === 'process' ? 'var(--font-mono)' : 'inherit' }}>
                            {val}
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
