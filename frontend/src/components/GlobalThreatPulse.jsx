import { useState, useEffect } from 'react';
import { motion } from 'framer-motion';
import { Globe, Activity } from 'lucide-react';
import { fetchGeoDistribution } from '../api/client';

const SEV_COLORS = {
  critical: 'var(--accent-red, #DC2626)',
  high: 'var(--accent-amber, #D97706)',
  medium: 'var(--accent-blue, #3B82F6)',
  low: 'var(--accent-green, #10B981)',
};

function getFlagEmoji(countryCode) {
  if (!countryCode || countryCode.length !== 2 || countryCode === '??') return '🌐';
  return String.fromCodePoint(
    ...countryCode
      .toUpperCase()
      .split('')
      .map(c => 127397 + c.charCodeAt(0))
  );
}

function severityFromAvgRisk(avgRisk) {
  const r = Number(avgRisk || 0);
  if (r >= 80) return 'critical';
  if (r >= 60) return 'high';
  if (r >= 35) return 'medium';
  return 'low';
}

export default function GlobalThreatPulse({ geo: propGeo, onSelectCountry }) {
  const [selected, setSelected] = useState(null);
  const [origins, setOrigins] = useState(() => Array.isArray(propGeo) ? propGeo : []);
  const [loading, setLoading] = useState(!Array.isArray(propGeo));

  useEffect(() => {
    if (Array.isArray(propGeo)) {
      setOrigins(propGeo);
      setLoading(false);
      return;
    }
    let mounted = true;
    fetchGeoDistribution()
      .then((res) => {
        if (!mounted) return;
        setOrigins(Array.isArray(res?.data) ? res.data : []);
      })
      .catch(() => {
        if (mounted) setOrigins([]);
      })
      .finally(() => {
        if (mounted) setLoading(false);
      });
    return () => { mounted = false; };
  }, [propGeo]);

  const handleSelect = (code) => {
    const val = selected === code ? null : code;
    setSelected(val);
    if (onSelectCountry) onSelectCountry(val);
  };

  if (loading) {
    return (
      <div style={{ padding: '28px 0', textAlign: 'center', fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--text-muted)' }}>
        Loading geo-distribution telemetry...
      </div>
    );
  }

  if (!origins.length) {
    return (
      <div style={{
        padding: '36px 20px',
        textAlign: 'center',
        border: '1px dashed var(--border-mid)',
        borderRadius: 'var(--radius-md)',
        color: 'var(--text-muted)',
        fontSize: '0.84rem',
      }}>
        <Globe size={22} style={{ opacity: 0.45, marginBottom: 8 }} />
        <div style={{ fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 4 }}>
          No geographic origin data yet
        </div>
        <div>Ingest events with public IP addresses to populate origin telemetry.</div>
      </div>
    );
  }

  const normalized = origins
    .map((item) => {
      const code = String(item.country || item.code || '??').toUpperCase();
      const count = Number(item.count ?? item.events ?? 0);
      const avgRisk = Number(item.avg_risk ?? item.risk_score ?? 0);
      return {
        code,
        count,
        avgRisk: Number.isFinite(avgRisk) ? Math.round(avgRisk) : 0,
        severity: item.severity || severityFromAvgRisk(avgRisk),
      };
    })
    .filter(item => item.count > 0)
    .sort((a, b) => b.count - a.count)
    .slice(0, 12);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingBottom: 6, borderBottom: '1px solid var(--border-dim)' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Globe size={15} style={{ color: 'var(--accent)' }} />
          <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.68rem', letterSpacing: '0.15em', textTransform: 'uppercase', color: 'var(--text-muted)' }}>
            Observed Event Origins
          </span>
        </div>
        <span style={{ display: 'flex', alignItems: 'center', gap: 6, fontFamily: 'var(--font-mono)', fontSize: '0.65rem', color: 'var(--text-muted)' }}>
          <Activity size={12} /> {normalized.length} regions
        </span>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))', gap: 10 }}>
        {normalized.map((origin) => {
          const isSelected = selected === origin.code;
          const sevColor = SEV_COLORS[origin.severity] || SEV_COLORS.low;
          return (
            <motion.button
              type="button"
              key={origin.code}
              onClick={() => handleSelect(origin.code)}
              whileHover={{ y: -2 }}
              style={{
                padding: '12px 14px',
                background: isSelected ? 'var(--bg-hover)' : 'var(--bg-elevated)',
                border: isSelected ? '1px solid var(--accent)' : '1px solid var(--border-dim)',
                borderRadius: 'var(--radius-md)',
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                textAlign: 'left',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span style={{ fontSize: '1.25rem' }}>{getFlagEmoji(origin.code)}</span>
                <div style={{ display: 'flex', flexDirection: 'column' }}>
                  <span style={{ fontWeight: 600, color: 'var(--text-primary)', fontSize: '0.84rem' }}>
                    {origin.code}
                  </span>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.62rem', color: 'var(--text-muted)' }}>
                    AVG RISK {origin.avgRisk}
                  </span>
                </div>
              </div>

              <div style={{ textAlign: 'right', display: 'flex', flexDirection: 'column', alignItems: 'flex-end' }}>
                <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--text-primary)', fontSize: '0.95rem' }}>
                  {origin.count.toLocaleString()}
                </span>
                <span style={{ fontSize: '0.58rem', fontFamily: 'var(--font-mono)', color: sevColor, textTransform: 'uppercase', fontWeight: 600 }}>
                  {origin.severity}
                </span>
              </div>
            </motion.button>
          );
        })}
      </div>
    </div>
  );
}
