import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Globe, ShieldAlert, Activity } from 'lucide-react';

const ATTACK_ORIGINS = [
  { country: "United States", code: "US", count: 142, lat: "37.0902", lon: "-95.7129", severity: "medium" },
  { country: "China", code: "CN", count: 98, lat: "35.8617", lon: "104.1954", severity: "high" },
  { country: "Russia", code: "RU", count: 87, lat: "61.5240", lon: "105.3188", severity: "critical" },
  { country: "Germany", code: "DE", count: 43, lat: "51.1657", lon: "10.4515", severity: "low" },
  { country: "Brazil", code: "BR", count: 31, lat: "-14.2350", lon: "-51.9253", severity: "medium" },
  { country: "Netherlands", code: "NL", count: 28, lat: "52.1326", lon: "5.2913", severity: "low" }
];

const SEV_COLORS = {
  critical: 'var(--accent-red, #B91C1C)',
  high: 'var(--accent-amber, #D97706)',
  medium: 'var(--accent-blue, #2563EB)',
  low: 'var(--accent-green, #059669)'
};

// Emoji flag helper
function getFlagEmoji(countryCode) {
  const codePoints = countryCode
    .toUpperCase()
    .split('')
    .map(char =>  127397 + char.charCodeAt(0));
  return String.fromCodePoint(...codePoints);
}

export default function GlobalThreatPulse({ onSelectCountry }) {
  const [selected, setSelected] = useState(null);
  const [liveEvents, setLiveEvents] = useState([]);
  
  // Simulate live threat updates
  useEffect(() => {
    const interval = setInterval(() => {
      const randomOrigin = ATTACK_ORIGINS[Math.floor(Math.random() * ATTACK_ORIGINS.length)];
      const newEvent = {
        id: Math.random().toString(36).substr(2, 9),
        time: new Date().toLocaleTimeString(),
        country: randomOrigin.country,
        code: randomOrigin.code,
        attackType: ["Credential Stuffing", "SQL Injection Attempt", "Port Scan", "DDoS Burst", "Brute-force SSH"][Math.floor(Math.random() * 5)]
      };
      
      setLiveEvents(prev => [newEvent, ...prev.slice(0, 4)]);
    }, 4500);

    return () => clearInterval(interval);
  }, []);

  const handleSelect = (code) => {
    const val = selected === code ? null : code;
    setSelected(val);
    if (onSelectCountry) {
      onSelectCountry(val);
    }
  };

  return (
    <div style={{ display: 'grid', gridTemplateColumns: '1fr 280px', gap: 16, minHeight: 280 }}>
      {/* Origins List Panel */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, paddingBottom: 6, borderBottom: '1px solid var(--border-mid)' }}>
          <Globe size={16} style={{ color: 'var(--accent)' }} />
          <span style={{ fontFamily: 'var(--ed-mono, var(--font-mono), monospace)', fontSize: '0.68rem', letterSpacing: '0.15em', textTransform: 'uppercase', color: 'var(--text-muted)' }}>
            Active Threat Origins
          </span>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(210px, 1fr))', gap: 8 }}>
          {ATTACK_ORIGINS.map((origin) => {
            const isSelected = selected === origin.code;
            return (
              <motion.div
                key={origin.code}
                onClick={() => handleSelect(origin.code)}
                whileHover={{ y: -2 }}
                style={{
                  padding: '12px 16px',
                  background: isSelected ? 'rgba(74,93,79,0.06)' : 'var(--bg-elevated)',
                  border: isSelected ? '1px solid var(--accent)' : '1px solid var(--border-dim)',
                  borderRadius: 'var(--radius-md)',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  position: 'relative',
                  overflow: 'hidden',
                  boxShadow: isSelected ? 'var(--shadow-glow)' : 'none'
                }}
              >
                {/* Ping wave animation for active origins */}
                <span style={{
                  position: 'absolute',
                  top: 8,
                  right: 8,
                  width: 6,
                  height: 6,
                  borderRadius: '50%',
                  background: SEV_COLORS[origin.severity]
                }}>
                  <span style={{
                    position: 'absolute',
                    top: 0, left: 0, right: 0, bottom: 0,
                    borderRadius: '50%',
                    border: `1.5px solid ${SEV_COLORS[origin.severity]}`,
                    animation: 'pulse-live 2s infinite ease-in-out'
                  }} />
                </span>

                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span style={{ fontSize: '1.4rem' }}>{getFlagEmoji(origin.code)}</span>
                  <div style={{ display: 'flex', flexDirection: 'column' }}>
                    <span style={{ fontWeight: 600, color: 'var(--text-primary)', fontSize: '0.82rem' }}>
                      {origin.country}
                    </span>
                    <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.62rem', color: 'var(--text-muted)' }}>
                      LAT: {origin.lat} · LON: {origin.lon}
                    </span>
                  </div>
                </div>

                <div style={{ textAlign: 'right', display: 'flex', flexDirection: 'column', alignItems: 'flex-end' }}>
                  <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--text-primary)', fontSize: '1rem' }}>
                    {origin.count}
                  </span>
                  <span style={{ fontSize: '0.58rem', fontFamily: 'var(--font-mono)', color: SEV_COLORS[origin.severity], textTransform: 'uppercase', fontWeight: 600 }}>
                    {origin.severity}
                  </span>
                </div>
              </motion.div>
            );
          })}
        </div>
      </div>

      {/* Live Threat Log Side Panel */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12, paddingLeft: 16, borderLeft: '1px solid var(--border-mid)' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, paddingBottom: 6 }}>
          <Activity size={14} style={{ color: 'var(--accent-red)' }} />
          <span style={{ fontFamily: 'var(--ed-mono, var(--font-mono), monospace)', fontSize: '0.62rem', letterSpacing: '0.15em', textTransform: 'uppercase', color: 'var(--text-muted)' }}>
            Threat Stream (Live)
          </span>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, overflow: 'hidden', height: '100%' }}>
          <AnimatePresence initial={false}>
            {liveEvents.map((evt) => (
              <motion.div
                key={evt.id}
                initial={{ opacity: 0, x: 20 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, height: 0 }}
                style={{
                  padding: '8px 12px',
                  background: 'var(--bg-glass)',
                  border: '1px solid var(--border-dim)',
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '0.75rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 2
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', color: 'var(--text-muted)', fontSize: '0.65rem' }}>
                  <span>{evt.time}</span>
                  <span style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                    {getFlagEmoji(evt.code)} {evt.country}
                  </span>
                </div>
                <div style={{ color: 'var(--text-primary)', fontWeight: 500, display: 'flex', alignItems: 'center', gap: 6 }}>
                  <ShieldAlert size={10} style={{ color: 'var(--accent-red)' }} />
                  {evt.attackType}
                </div>
              </motion.div>
            ))}
          </AnimatePresence>
        </div>
      </div>
    </div>
  );
}
