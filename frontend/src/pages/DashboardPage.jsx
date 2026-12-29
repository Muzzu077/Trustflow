import { useEffect, useState, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid,
  BarChart, Bar, Cell, RadarChart, PolarGrid, PolarAngleAxis, Radar
} from 'recharts';
import { fetchStats, fetchEvents, fetchIncidents, fetchGeoDistribution, fetchMttdMttr, fetchQueueStatus, fetchAsmScans, fetchHealthReady, uploadLogsCsv } from '../api/client';
import { getSeverity, formatDateTime } from '../utils/helpers';
import { RiskBadge, AttackTypeBadge } from '../components/Badges';
import LiveFeed from '../components/LiveFeed';
import PredictionWidget from '../components/PredictionWidget';
import TrustScoreRing from '../components/TrustScoreRing';
import GlobalThreatPulse from '../components/GlobalThreatPulse';
import ExecutiveSummary from '../components/ExecutiveSummary';
import QuickActionDock from '../components/QuickActionDock';
import AiInsightCard from '../components/AiInsightCard';
import UnifiedSecurityTimeline from '../components/UnifiedSecurityTimeline';

// Country flag emoji helper (ISO-2)
function flagEmoji(code) {
  if (!code || code.length !== 2) return '🌐';
  return String.fromCodePoint(...[...code.toUpperCase()].map(c => 0x1F1A5 + c.charCodeAt(0)));
}

function formatDuration(seconds) {
  if (seconds === null || seconds === undefined) return '\u2014';
  if (seconds <= 0) return '< 1s';
  if (seconds < 60) return `${Math.round(seconds)}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${Math.round(seconds % 60)}s`;
  return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
}

const SEV_COLORS = { critical: '#B91C1C', high: '#EA580C', medium: '#D97706', low: '#059669' };

// Animated counter hook
function useCounter(target, duration = 1200) {
  const [val, setVal] = useState(0);
  useEffect(() => {
    if (!target) return;
    let start = 0;
    const step = Math.ceil(target / (duration / 16));
    const timer = setInterval(() => {
      start += step;
      if (start >= target) { setVal(target); clearInterval(timer); }
      else setVal(start);
    }, 16);
    return () => clearInterval(timer);
  }, [target]);
  return val;
}

function AnimCounter({ value, color = 'inherit' }) {
  const v = useCounter(Number(value) || 0);
  return <span style={{ color }}>{v}</span>;
}

function AnimDurationCounter({ seconds, color = 'inherit' }) {
  const v = useCounter(seconds || 0, 1200);
  return <span style={{ color }}>{formatDuration(v)}</span>;
}

const CustomTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null;
  return (
    <div style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-mid)', borderRadius: 8, padding: '10px 14px', fontFamily: 'var(--font-mono)', fontSize: 11, boxShadow: 'var(--shadow-md)', color: 'var(--text-primary)' }}>
      <div style={{ color: 'var(--text-muted)', marginBottom: 4 }}>{label}</div>
      {payload.map(p => <div key={p.dataKey} style={{ color: p.color || 'var(--text-primary)' }}>{p.name}: <strong>{typeof p.value === 'number' ? p.value.toFixed(1) : p.value}</strong></div>)}
    </div>
  );
};

export default function DashboardPage() {
  const [stats, setStats] = useState({});
  const [events, setEvents] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [geo, setGeo] = useState([]);
  const [mttd, setMttd] = useState({});
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [pulse, setPulse] = useState(false);
  const [queueHealth, setQueueHealth] = useState(null);
  const [readiness, setReadiness] = useState(null);
  const [uploadNotice, setUploadNotice] = useState(null);
  const [selectedCountryFilter, setSelectedCountryFilter] = useState(null);
  const navigate = useNavigate();
  const fileInputRef = useRef(null);

  useEffect(() => {
    const poll = () => {
      if (document.hidden) return;
      fetchQueueStatus().then(setQueueHealth).catch(() => setQueueHealth(null));
      fetchHealthReady().then(setReadiness).catch(() => setReadiness({ status: 'unreachable', checks: { database: false, redis: false } }));
    };
    poll();
    const t = setInterval(poll, 15000);
    return () => clearInterval(t);
  }, []);

  const load = async () => {
    if (document.hidden && !loading) return;
    try {
      const [s, e, i, g, m, sc] = await Promise.all([
        fetchStats(), fetchEvents(1, 200), fetchIncidents(), fetchGeoDistribution(), fetchMttdMttr(), fetchAsmScans()
      ]);
      setStats(s);
      setEvents(e.data || []);
      setIncidents(i.data || []);
      setGeo(g.data || []);
      setMttd(m || {});
      setScans(sc.data || []);
      setPulse(p => !p);
    } catch {}
    setLoading(false);
  };

  useEffect(() => { load(); const t = setInterval(load, 15000); return () => clearInterval(t); }, []);

  if (loading) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 24, padding: '20px 0 40px 0' }} className="ed-fade">
        {/* Skeleton Hero */}
        <div className="card skeleton-loading" style={{ height: 160, borderRadius: 'var(--radius-lg)', border: '1px solid var(--border-mid)', background: 'rgba(255,255,255,0.2)' }}>
          <div className="skeleton-line" style={{ width: '40%', height: 16, margin: '24px 24px 12px' }} />
          <div className="skeleton-line" style={{ width: '70%', height: 12, margin: '0 24px 20px' }} />
          <div className="skeleton-line" style={{ width: '30%', height: 40, margin: '0 24px' }} />
        </div>
        {/* Skeleton Grid */}
        <div className="dash-grid-5">
          {[1, 2, 3, 4, 5].map(i => (
            <div key={i} className="card skeleton-loading" style={{ height: 110, borderRadius: 'var(--radius-lg)', border: '1px solid var(--border-mid)', background: 'rgba(255,255,255,0.2)' }}>
              <div className="skeleton-line" style={{ width: '65%', height: 10, margin: '18px 20px 14px' }} />
              <div className="skeleton-line" style={{ width: '40%', height: 32, margin: '0 20px' }} />
            </div>
          ))}
        </div>
        {/* Skeleton Charts */}
        <div className="dash-charts" style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
          <div className="card skeleton-loading" style={{ height: 240, borderRadius: 'var(--radius-lg)', border: '1px solid var(--border-mid)', background: 'rgba(255,255,255,0.2)' }}>
            <div className="skeleton-line" style={{ width: '30%', height: 12, margin: '20px' }} />
            <div className="skeleton-line" style={{ width: '90%', height: 150, margin: '0 20px' }} />
          </div>
          <div className="card skeleton-loading" style={{ height: 240, borderRadius: 'var(--radius-lg)', border: '1px solid var(--border-mid)', background: 'rgba(255,255,255,0.2)' }}>
            <div className="skeleton-line" style={{ width: '30%', height: 12, margin: '20px' }} />
            <div className="skeleton-line" style={{ width: '90%', height: 150, margin: '0 20px' }} />
          </div>
        </div>
      </div>
    );
  }

  // Hourly activity for area chart
  const hourly = Array.from({ length: 24 }, (_, h) => {
    const evts = events.filter(e => new Date(e.timestamp).getHours() === h);
    const criticals = evts.filter(e => getSeverity(e.risk_score).toLowerCase() === 'critical').length;
    const avgRisk = evts.length ? Math.round(evts.reduce((a, b) => a + b.risk_score, 0) / evts.length) : 0;
    return { hour: `${String(h).padStart(2,'0')}:00`, events: evts.length, avgRisk, criticals };
  });

  // Severity breakdown
  const sevDist = ['Low', 'Medium', 'High', 'Critical'].map(sev => ({
    name: sev,
    count: events.filter(e => getSeverity(e.risk_score).toLowerCase() === sev.toLowerCase()).length,
    fill: SEV_COLORS[sev.toLowerCase()]
  }));

  // Attack type radar
  const attackMap = {};
  events.forEach(e => { const t = e.attack_type || 'unknown'; attackMap[t] = (attackMap[t] || 0) + 1; });
  const radarData = Object.entries(attackMap).slice(0, 6).map(([type, count]) => ({ type: type.replace('_', ' ').toUpperCase(), count }));

  const criticalCount = stats.critical_events || 0;
  // Apply interactive filter from Global Threat Pulse if present
  const filteredIncidents = selectedCountryFilter 
    ? incidents.filter(i => (i.country_code || '').toUpperCase() === selectedCountryFilter.toUpperCase())
    : incidents;

  const openIncidents = filteredIncidents.filter(i => i.status === 'OPEN').length;
  const isCritical = criticalCount > 0;

  const recentCritical = filteredIncidents.filter(i => i.status === 'OPEN').slice(0, 5);

  const securityScore = Math.max(10, 100 - Math.round(stats.avg_risk || 0));

  const handleFileUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadNotice({ type: 'info', text: `Uploading ${file.name}...` });
    try {
      const data = await uploadLogsCsv(file);
      const count = data?.events_processed ?? data?.events_count ?? data?.ingested ?? 0;
      setUploadNotice({ type: 'success', text: `Uploaded ${file.name} (${count} events processed).` });
      load();
    } catch (err) {
      const detail = err?.response?.data?.detail || 'Upload failed. Ensure the file is a valid CSV and you are signed in.';
      setUploadNotice({ type: 'error', text: detail });
    } finally {
      e.target.value = '';
    }
  };

  return (
    <div className="page-enter" style={{ minHeight: '100vh' }}>
      
      {/* Hidden file upload */}
      <input type="file" ref={fileInputRef} accept=".csv" style={{ display: 'none' }} onChange={handleFileUpload} />

      {uploadNotice && (
        <div style={{
          marginBottom: 16,
          padding: '10px 14px',
          borderRadius: 'var(--radius-sm)',
          fontSize: '0.82rem',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          background: uploadNotice.type === 'error' ? 'rgba(185,28,28,0.1)' : uploadNotice.type === 'success' ? 'rgba(5,150,105,0.1)' : 'var(--bg-elevated)',
          border: `1px solid ${uploadNotice.type === 'error' ? 'rgba(185,28,28,0.3)' : uploadNotice.type === 'success' ? 'rgba(5,150,105,0.3)' : 'var(--border-mid)'}`,
          color: uploadNotice.type === 'error' ? 'var(--accent-red)' : uploadNotice.type === 'success' ? 'var(--accent-green)' : 'var(--text-primary)',
        }}>
          <span>{uploadNotice.text}</span>
          <button type="button" onClick={() => setUploadNotice(null)} style={{ background: 'none', border: 'none', color: 'inherit', cursor: 'pointer' }}>✕</button>
        </div>
      )}

      {/* ── Hero Header ── */}
      <div style={{ marginBottom: 28, position: 'relative' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 16 }}>
          <div>
            <div className="ed-page-head-eyebrow">§ COMMAND DECK · LIVE MONITORING</div>
            <h1 className="ed-page-head-title" style={{ color: isCritical ? 'var(--accent-red)' : 'var(--text-primary)' }}>
              {isCritical ? <>Under <em>fire.</em></> : <>All <em>quiet.</em></>}
            </h1>
            <div className="ed-page-head-dek" style={{ fontSize: '0.88rem' }}>
              Real-time SOC telemetry across every registered application and tenant.
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
            {/* Quick Action Dock */}
            <QuickActionDock
              navigate={navigate}
              onUploadClick={() => fileInputRef.current?.click()}
              onSearchClick={() => window.dispatchEvent(new CustomEvent('tf:open-search'))}
            />

            <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontFamily: 'var(--font-mono)', fontSize: 11 }}>
              {queueHealth && (
                <span title={`pending: ${queueHealth.pending ?? 0}`} style={{
                  padding: '5px 12px', borderRadius: 'var(--radius-sm)', letterSpacing: 1,
                  background: queueHealth.mode === 'async' ? 'rgba(5,150,105,0.08)' : 'rgba(217,119,6,0.08)',
                  border: `1px solid ${queueHealth.mode === 'async' ? 'rgba(5,150,105,0.25)' : 'rgba(217,119,6,0.3)'}`,
                  color: queueHealth.mode === 'async' ? 'var(--accent-green)' : 'var(--accent-amber)',
                }}>
                  {queueHealth.mode === 'async'
                    ? `ASYNC · ${queueHealth.queued ?? 0} QUEUED`
                    : 'SYNC FALLBACK'}
                </span>
              )}
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ width: 7, height: 7, borderRadius: '50%', background: 'var(--accent)', boxShadow: '0 0 8px rgba(74,93,79,0.5)', animation: 'pulse-live 2s ease-in-out infinite', display: 'inline-block' }}/>
                <span style={{ color: 'var(--accent)', fontWeight: 600 }}>LIVE</span>
              </div>
              <span style={{ color: 'var(--text-muted)' }}>{new Date().toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric' })}</span>
            </div>
          </div>
        </div>

        {/* Dynamic Executive Summary Panel */}
        <div style={{ marginTop: 20 }}>
          <ExecutiveSummary
            status={isCritical ? 'critical' : 'secure'}
            message={isCritical ? 'Action required: active security risks identified.' : 'Everything looks healthy.'}
            details={isCritical ? `SOC telemetry flagged ${criticalCount} active security incidents requiring immediate action.` : 'Perimeter monitoring active, zero active threat vectors detected.'}
          />
        </div>

      {/* Threat Level Gauge replaced with Trust Score Ring */}
      <div style={{ display: 'flex', justifyContent: 'center', margin: '24px 0' }}>
        <TrustScoreRing score={securityScore} trend={null} size={160} />
      </div>
      </div>

      {/* ── KPI Grid ── */}
      <div className="dash-grid-5">
        {[
          { label: 'TOTAL EVENTS', value: stats.total_events, accent: 'var(--accent)', accentRaw: '#4A5D4F', icon: '◉', glow: 'rgba(74,93,79,0.15)' },
          { label: 'OPEN INCIDENTS', value: openIncidents, accent: 'var(--accent-red)', accentRaw: '#B91C1C', icon: '⚠', glow: 'rgba(185,28,28,0.12)' },
          { label: 'CRITICAL ALERTS', value: criticalCount, accent: 'var(--accent-red)', accentRaw: '#B91C1C', icon: '◈', glow: 'rgba(185,28,28,0.12)' },
          { label: 'AVG RISK SCORE', value: stats.avg_risk ? Math.round(stats.avg_risk) : 0, accent: 'var(--accent-amber)', accentRaw: '#D97706', icon: '▲', glow: 'rgba(217,119,6,0.12)' },
          { label: 'HIGH SEVERITY', value: stats.high_events || 0, accent: '#EA580C', accentRaw: '#EA580C', icon: '◆', glow: 'rgba(234,88,12,0.12)' },
        ].map((kpi, i) => (
          <div key={i} className="stagger-item" style={{ background: 'var(--bg-card)', backdropFilter: 'blur(16px)', border: '1px solid var(--border-light)', borderRadius: 'var(--radius-lg)', padding: '18px 20px', position: 'relative', overflow: 'hidden', cursor: 'default', transition: 'all var(--duration-normal) var(--ease-out)', boxShadow: 'var(--shadow-sm)', animationDelay: `${i * 0.07}s` }}
            onMouseEnter={e => { e.currentTarget.style.transform = 'translateY(-3px)'; e.currentTarget.style.boxShadow = `var(--shadow-lg)`; e.currentTarget.style.borderColor = 'var(--border-mid)'; }}
            onMouseLeave={e => { e.currentTarget.style.transform = 'translateY(0)'; e.currentTarget.style.boxShadow = 'var(--shadow-sm)'; e.currentTarget.style.borderColor = 'var(--border-light)'; }}
          >
            <div style={{ position: 'absolute', top: 0, left: 0, right: 0, height: 3, background: `linear-gradient(90deg, transparent, ${kpi.accentRaw}, transparent)`, opacity: 0.6 }} />
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 9, color: 'var(--text-muted)', letterSpacing: 3, textTransform: 'uppercase', marginBottom: 10, fontWeight: 500 }}>{kpi.label}</div>
            <div style={{ fontFamily: 'var(--font-display)', fontSize: 34, color: kpi.accent, lineHeight: 1 }}>
              <AnimCounter value={kpi.value} color={kpi.accent} />
            </div>
            <div style={{ position: 'absolute', bottom: 14, right: 16, fontSize: 28, opacity: 0.08, color: kpi.accentRaw }}>{kpi.icon}</div>
          </div>
        ))}
      </div>

      {/* MTTD/MTTR Row */}
      <div className="dash-grid-3">
        {[
          { label: 'MTTD (MEAN TIME TO DETECT)', seconds: mttd.mttd_avg_seconds, accent: 'var(--accent-blue)', accentRaw: '#2563EB', icon: '\u23F1', glow: 'rgba(37,99,235,0.12)' },
          { label: 'MTTR (MEAN TIME TO RESPOND)', seconds: mttd.mttr_avg_seconds, accent: 'var(--accent-purple)', accentRaw: '#7C3AED', icon: '\u26A1', glow: 'rgba(124,58,237,0.12)' },
          { label: 'AVG RESOLUTION TIME', seconds: mttd.resolution_avg_seconds, accent: 'var(--accent)', accentRaw: '#4A5D4F', icon: '\u2713', glow: 'rgba(74,93,79,0.12)' },
        ].map((kpi, i) => (
          <div key={i} style={{ background: 'var(--bg-card)', backdropFilter: 'blur(16px)', border: '1px solid var(--border-light)', borderRadius: 'var(--radius-lg)', padding: '18px 20px', position: 'relative', overflow: 'hidden', boxShadow: 'var(--shadow-sm)' }}>
            <div style={{ position: 'absolute', top: 0, left: 0, right: 0, height: 3, background: `linear-gradient(90deg, transparent, ${kpi.accentRaw}, transparent)`, opacity: 0.6 }} />
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 9, color: 'var(--text-muted)', letterSpacing: 3, textTransform: 'uppercase', marginBottom: 10, fontWeight: 500 }}>{kpi.label}</div>
            <div style={{ fontFamily: 'var(--font-display)', fontSize: 28, color: kpi.accent, lineHeight: 1 }}>
              <AnimDurationCounter seconds={kpi.seconds} color={kpi.accent} />
            </div>
            <div style={{ position: 'absolute', bottom: 14, right: 16, fontSize: 28, opacity: 0.08, color: kpi.accentRaw }}>{kpi.icon}</div>
          </div>
        ))}
      </div>

      {/* ── Charts Row ── */}
      <div className="dash-charts">

        {/* Hourly Activity Area Chart */}
        <div style={{ background: 'var(--bg-card)', backdropFilter: 'blur(16px)', border: '1px solid var(--border-light)', borderRadius: 'var(--radius-lg)', padding: '20px 20px 12px', boxShadow: 'var(--shadow-sm)' }}>
          <div style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)', letterSpacing: 3, textTransform: 'uppercase', marginBottom: 16, fontWeight: 500 }}>24-H Risk Timeline</div>
          <ResponsiveContainer width="100%" height={180}>
            <AreaChart data={hourly} margin={{ top: 4, right: 4, bottom: 0, left: -20 }}>
              <defs>
                <linearGradient id="riskGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#B91C1C" stopOpacity={0.35} />
                  <stop offset="100%" stopColor="#B91C1C" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="evtGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#4A5D4F" stopOpacity={0.3} />
                  <stop offset="100%" stopColor="#4A5D4F" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border-dim)" />
              <XAxis dataKey="hour" tick={{ fontSize: 9, fill: '#78716C', fontFamily: 'var(--font-mono)' }} interval={5} />
              <YAxis tick={{ fontSize: 9, fill: '#78716C', fontFamily: 'var(--font-mono)' }} />
              <Tooltip content={<CustomTooltip />} />
              <Area type="monotone" dataKey="avgRisk" name="Avg Risk" stroke="#B91C1C" strokeWidth={1.5} fill="url(#riskGrad)" />
              <Area type="monotone" dataKey="events" name="Events" stroke="#4A5D4F" strokeWidth={1.5} fill="url(#evtGrad)" />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {/* Severity Distribution */}
        <div style={{ background: 'var(--bg-card)', backdropFilter: 'blur(16px)', border: '1px solid var(--border-light)', borderRadius: 'var(--radius-lg)', padding: '20px 20px 12px', boxShadow: 'var(--shadow-sm)' }}>
          <div style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)', letterSpacing: 3, textTransform: 'uppercase', marginBottom: 16, fontWeight: 500 }}>Severity Breakdown</div>
          <ResponsiveContainer width="100%" height={180}>
            <BarChart data={sevDist} layout="vertical" margin={{ top: 0, right: 8, bottom: 0, left: 0 }}>
              <XAxis type="number" tick={{ fontSize: 9, fill: '#78716C' }} />
              <YAxis type="category" dataKey="name" tick={{ fontSize: 11, fill: '#44403C', fontFamily: 'var(--font-mono)' }} width={60} />
              <Tooltip content={<CustomTooltip />} />
              <Bar dataKey="count" name="Events" radius={[0, 4, 4, 0]}>
                {sevDist.map((d, i) => <Cell key={i} fill={d.fill} fillOpacity={0.85} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* ── Unified Security Timeline (Signature Component) ── */}
      <div style={{ background: 'var(--bg-card)', backdropFilter: 'blur(16px)', border: '1px solid var(--border-light)', borderRadius: 'var(--radius-lg)', padding: '24px 20px', boxShadow: 'var(--shadow-sm)', marginBottom: 24 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
          <div>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)', letterSpacing: 3, textTransform: 'uppercase', fontWeight: 600 }}>🪵 Unified Security Timeline</div>
            <p style={{ margin: '4px 0 0 0', fontSize: 12, color: 'var(--text-muted)' }}>Chronological correlation of attack surface changes, EDR detections, active cases, and automatic SOAR responses.</p>
          </div>
        </div>
        <UnifiedSecurityTimeline />
      </div>

      {/* ── Global Threat Pulse (Signature Component) ── */}
      <div style={{ background: 'var(--bg-card)', backdropFilter: 'blur(16px)', border: '1px solid var(--border-light)', borderRadius: 'var(--radius-lg)', padding: '24px 20px', boxShadow: 'var(--shadow-sm)', marginBottom: 24 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
          <div>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)', letterSpacing: 3, textTransform: 'uppercase', fontWeight: 600 }}>🌐 Global Threat Pulse</div>
            <p style={{ margin: '4px 0 0 0', fontSize: 12, color: 'var(--text-muted)' }}>Interactive attack origins and incoming vector stream. Click a country to filter incidents.</p>
          </div>
          {selectedCountryFilter && (
            <button className="btn btn-ghost" style={{ fontSize: 11, color: 'var(--accent-red)' }} onClick={() => setSelectedCountryFilter(null)}>
              RESET FILTER [ {selectedCountryFilter} ] ✕
            </button>
          )}
        </div>
        <GlobalThreatPulse geo={geo} onSelectCountry={setSelectedCountryFilter} />
      </div>

      {/* ── Bottom Row ── */}
      <div className="dash-bottom" style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: 16 }}>

        {/* Left: Active Incidents */}
        <div style={{ background: 'var(--bg-card)', backdropFilter: 'blur(16px)', border: '1px solid var(--border-light)', borderRadius: 'var(--radius-lg)', padding: 20, boxShadow: 'var(--shadow-sm)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)', letterSpacing: 3, textTransform: 'uppercase', fontWeight: 500 }}>Active Incidents</div>
            <button className="btn btn-ghost" style={{ fontSize: 10, padding: '4px 10px' }} onClick={() => navigate('/incidents')}>VIEW ALL →</button>
          </div>
          {recentCritical.length === 0 ? (
            <div style={{ textAlign: 'center', padding: '30px 0', fontFamily: 'var(--font-body)', fontSize: 12, color: 'var(--text-muted)' }}>
              {selectedCountryFilter ? `NO INCIDENTS FROM ${selectedCountryFilter}` : "NO ACTIVE INCIDENTS"}
            </div>
          ) : recentCritical.map(inc => (
            <div key={inc.id} onClick={() => navigate(`/incidents/${inc.id}`)}
              style={{ padding: '12px 14px', background: 'var(--bg-glass)', borderRadius: 'var(--radius-md)', marginBottom: 8, border: '1px solid var(--border-dim)', cursor: 'pointer', transition: 'all 0.2s', backdropFilter: 'blur(8px)' }}
              onMouseEnter={e => { e.currentTarget.style.borderColor = 'var(--border-mid)'; e.currentTarget.style.background = 'rgba(255,255,255,0.4)'; e.currentTarget.style.boxShadow = 'var(--shadow-sm)'; }}
              onMouseLeave={e => { e.currentTarget.style.borderColor = 'var(--border-dim)'; e.currentTarget.style.background = 'var(--bg-glass)'; e.currentTarget.style.boxShadow = 'none'; }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-primary)', fontWeight: 500 }}>INC-{String(inc.id).padStart(4, '0')}</span>
                <RiskBadge score={inc.risk_score} />
              </div>
              <div style={{ fontFamily: 'var(--font-body)', fontSize: 12, color: 'var(--text-secondary)', marginBottom: 4 }}>{inc.user}</div>
              <AttackTypeBadge type={inc.attack_type} />
            </div>
          ))}
        </div>

        {/* Center: Recent ASM Scans */}
        <div style={{ background: 'var(--bg-card)', backdropFilter: 'blur(16px)', border: '1px solid var(--border-light)', borderRadius: 'var(--radius-lg)', padding: 20, boxShadow: 'var(--shadow-sm)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)', letterSpacing: 3, textTransform: 'uppercase', fontWeight: 500 }}>Recent ASM Scans</div>
            <button className="btn btn-ghost" style={{ fontSize: 10, padding: '4px 10px' }} onClick={() => navigate('/attack-surface')}>ASM PANEL →</button>
          </div>
          {scans.length === 0 ? (
            <div style={{ textAlign: 'center', padding: '30px 0', display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 12 }}>
              <span style={{ fontSize: 24, opacity: 0.4 }}>🌐</span>
              <span style={{ fontFamily: 'var(--font-body)', fontSize: 12, color: 'var(--text-muted)' }}>NO SCANS REGISTERED</span>
              <button className="btn btn-primary" style={{ fontSize: 10, padding: '4px 12px' }} onClick={() => navigate('/attack-surface')}>New Scan</button>
            </div>
          ) : scans.slice(0, 4).map(scan => (
            <div key={scan.id} onClick={() => navigate('/attack-surface')}
              style={{ padding: '12px 14px', background: 'var(--bg-glass)', borderRadius: 'var(--radius-md)', marginBottom: 8, border: '1px solid var(--border-dim)', cursor: 'pointer', transition: 'all 0.2s', backdropFilter: 'blur(8px)' }}
              onMouseEnter={e => { e.currentTarget.style.borderColor = 'var(--border-mid)'; e.currentTarget.style.background = 'rgba(255,255,255,0.4)'; }}
              onMouseLeave={e => { e.currentTarget.style.borderColor = 'var(--border-dim)'; e.currentTarget.style.background = 'var(--bg-glass)'; }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-primary)', fontWeight: 600 }}>{scan.target_domain}</span>
                <span style={{
                  fontSize: 10, fontFamily: 'var(--font-mono)', fontWeight: 700, padding: '1px 6px', borderRadius: 4,
                  background: scan.status === 'COMPLETED' ? 'rgba(5,150,105,0.08)' : 'rgba(217,119,6,0.08)',
                  color: scan.status === 'COMPLETED' ? 'var(--accent-green)' : 'var(--accent-amber)',
                  border: `1px solid ${scan.status === 'COMPLETED' ? 'rgba(5,150,105,0.2)' : 'rgba(217,119,6,0.2)'}`
                }}>
                  {scan.status}
                </span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 8 }}>
                <span style={{ fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                  FINDINGS: <strong style={{ color: 'var(--text-primary)' }}>{scan.findings_count || 0}</strong>
                </span>
                <span style={{ fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                  GRADE: <strong style={{ color: 'var(--accent)' }}>{scan.grade || 'A'}</strong>
                </span>
              </div>
            </div>
          ))}
        </div>

        {/* Right: AI Prediction & System Health stacked */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <AiInsightCard stats={stats} incidents={incidents} navigate={navigate} />

          {/* System Health (live readiness & queue status) */}
          <div style={{ background: 'var(--bg-card)', backdropFilter: 'blur(16px)', border: '1px solid var(--border-light)', borderRadius: 'var(--radius-lg)', padding: 20, boxShadow: 'var(--shadow-sm)' }}>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)', letterSpacing: 3, textTransform: 'uppercase', marginBottom: 16, fontWeight: 500 }}>System Health</div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              {[
                {
                  name: 'API READINESS',
                  ok: readiness?.status === 'ready' || readiness?.status === 'ready-no-redis',
                  status: readiness ? readiness.status.toUpperCase() : 'CHECKING',
                  detail: readiness ? 'Live probe' : 'Pending',
                },
                {
                  name: 'POSTGRESQL',
                  ok: readiness?.checks?.database === true,
                  status: readiness ? (readiness.checks?.database ? 'Connected' : 'Down') : 'Checking',
                  detail: 'Primary store',
                },
                {
                  name: 'REDIS CACHE',
                  ok: readiness?.checks?.redis === true,
                  status: readiness ? (readiness.checks?.redis ? 'Connected' : 'Unavailable') : 'Checking',
                  detail: readiness?.checks?.redis ? 'Rate limit + streams' : 'Fallback mode',
                },
                {
                  name: 'INGEST QUEUE',
                  ok: queueHealth?.mode === 'async',
                  status: queueHealth ? queueHealth.mode.toUpperCase() : 'Unknown',
                  detail: queueHealth ? `${queueHealth.queued ?? 0} queued` : 'No telemetry',
                },
              ].map((sys, idx, arr) => (
                <div key={sys.name} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '6px 0', borderBottom: idx < arr.length - 1 ? '1px solid var(--border-dim)' : 'none' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span style={{
                      width: 6, height: 6, borderRadius: '50%',
                      background: readiness ? (sys.ok ? 'var(--accent-green)' : 'var(--accent-amber)') : 'var(--text-faint)',
                      display: 'inline-block',
                    }} />
                    <span style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>{sys.name}</span>
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end' }}>
                    <div style={{ fontSize: 11, color: 'var(--text-primary)', fontWeight: 500 }}>{sys.status}</div>
                    <div style={{ fontSize: 9, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>{sys.detail}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

      </div>

      {/* Live Feed (full width at bottom) */}
      <div style={{ marginTop: 16, background: 'var(--bg-card)', backdropFilter: 'blur(16px)', border: '1px solid var(--border-light)', borderRadius: 'var(--radius-lg)', overflow: 'hidden', boxShadow: 'var(--shadow-sm)' }}>
        <div style={{ padding: '14px 20px', borderBottom: '1px solid var(--border-dim)', fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)', letterSpacing: 3, textTransform: 'uppercase', display: 'flex', alignItems: 'center', gap: 8, fontWeight: 500 }}>
          <span style={{ width: 7, height: 7, borderRadius: '50%', background: 'var(--accent)', boxShadow: '0 0 8px rgba(74,93,79,0.5)', display: 'inline-block', animation: 'pulse-live 2s ease-in-out infinite' }} />
          Live Event Feed
        </div>
        <LiveFeed />
      </div>
    </div>
  );
}
