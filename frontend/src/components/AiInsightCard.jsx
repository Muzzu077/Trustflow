import React from 'react';
import { Bot, Sparkles, ArrowRight, ShieldCheck, ShieldAlert } from 'lucide-react';

export default function AiInsightCard({ stats = {}, incidents = [], navigate }) {
  const openCount = incidents.filter(i => i.status === 'OPEN').length;
  const criticalCount = stats.critical_events || 0;

  let title = "ALL CLEAR: DEFENSIVE WALLS SECURE";
  let desc = "All quiet across the monitored perimeter. Telemetry logs indicate standard benign activity patterns. Threat level is 0.";
  let actions = ["Verify HSTS is globally enforced", "Conduct routine external scans"];
  let isAlert = false;

  if (openCount > 0 || criticalCount > 0) {
    isAlert = true;
    title = "RECOMMENDED INTERVENTIONS REQUIRED";
    desc = `Today, the AI Analyst identified ${openCount} active security incidents and ${criticalCount} critical alert events. Brute force password spray signals detected targetting API gateways.`;
    actions = [
      "Enable temporary IP rate-limiting policy on edge firewalls",
      "Quarantine system endpoint host SRV-PROD-04 for diagnostic verification",
      "Enforce mandatory multi-factor authentication reset for affected accounts"
    ];
  }

  return (
    <div style={{
      background: 'linear-gradient(180deg, var(--bg-surface) 0%, rgba(194,65,12,0.02) 100%)',
      border: '1px solid var(--border-mid)',
      borderRadius: 'var(--radius-lg, 12px)',
      padding: '22px 24px',
      position: 'relative',
      overflow: 'hidden',
      boxShadow: 'var(--shadow-sm)',
      fontFamily: 'var(--font-body, sans-serif)'
    }}>
      {/* Visual top highlight */}
      <div style={{
        position: 'absolute',
        top: 0,
        left: 0,
        right: 0,
        height: 3,
        background: isAlert ? 'var(--accent)' : 'var(--accent-green)'
      }} />

      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 14 }}>
        <div style={{
          width: 32,
          height: 32,
          borderRadius: '50%',
          background: isAlert ? 'rgba(194, 65, 12, 0.08)' : 'rgba(5, 150, 105, 0.08)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          color: isAlert ? 'var(--accent)' : 'var(--accent-green)'
        }}>
          <Bot size={16} />
        </div>
        <div>
          <div style={{
            fontFamily: 'var(--font-mono, monospace)',
            fontSize: '0.62rem',
            letterSpacing: '0.12em',
            color: 'var(--text-muted)',
            fontWeight: 700
          }}>
            SECURITY COPILOT INSIGHT
          </div>
          <div style={{
            fontFamily: 'var(--font-display, serif)',
            fontSize: '1rem',
            fontWeight: 700,
            color: 'var(--text-primary)',
            marginTop: 2
          }}>
            {title}
          </div>
        </div>
      </div>

      {/* Main summary */}
      <p style={{
        fontSize: '0.84rem',
        color: 'var(--text-secondary)',
        lineHeight: 1.5,
        marginBottom: 18,
        margin: '0 0 16px 0'
      }}>
        {desc}
      </p>

      {/* Action list */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div style={{
          fontFamily: 'var(--font-mono, monospace)',
          fontSize: '0.62rem',
          letterSpacing: '0.1em',
          color: 'var(--accent)',
          fontWeight: 700,
          textTransform: 'uppercase'
        }}>
          Suggested Remediation Path
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {actions.map((act, i) => (
            <div key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: 10 }}>
              <Sparkles size={11} style={{ color: 'var(--accent)', marginTop: 3, flexShrink: 0 }} />
              <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', lineHeight: 1.35 }}>
                {act}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Footer CTA */}
      {isAlert && (
        <button
          onClick={() => navigate ? navigate('/copilot') : (window.location.href = '/copilot')}
          style={{
            background: 'transparent',
            border: 'none',
            color: 'var(--accent)',
            fontSize: '0.78rem',
            fontWeight: 600,
            fontFamily: 'var(--font-mono, monospace)',
            display: 'flex',
            alignItems: 'center',
            gap: 6,
            marginTop: 18,
            cursor: 'pointer',
            padding: 0
          }}
          onMouseEnter={e => e.currentTarget.style.color = 'var(--accent-hot)'}
          onMouseLeave={e => e.currentTarget.style.color = 'var(--accent)'}
        >
          EXECUTE MITIGATION STEPS IN COPILOT <ArrowRight size={12} />
        </button>
      )}
    </div>
  );
}
