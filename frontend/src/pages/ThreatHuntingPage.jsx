import { useState, useEffect } from 'react';
import { fetchEvents } from '../api/client';
import { formatDateTime } from '../utils/helpers';
import { RiskBadge, AttackTypeBadge } from '../components/Badges';

const ATTACK_TYPES = [
  'normal',
  'brute_force',
  'sql_injection',
  'data_exfiltration',
  'port_scan',
  'xss',
  'privilege_escalation',
  'dos_attack',
  'command_injection',
  'directory_traversal',
  'session_hijacking',
  'credential_stuffing',
  'ssrf',
  'malware',
  'insider_threat'
];

const PRESETS = [
  {
    name: '🇷🇺 Attacks from Russia',
    filters: { country: 'Russia', minRisk: 30 }
  },
  {
    name: '🔑 Credential Stuffing',
    filters: { attack_type: 'credential_stuffing' }
  },
  {
    name: '🛡️ Targeting Admin Accounts',
    filters: { user: 'admin' }
  },
  {
    name: '⚠️ High Risk Internal',
    filters: { minRisk: 70, ip: '192.168.' }
  },
  {
    name: '📁 Suspicious Resource Hits',
    filters: { resource: '/admin' }
  }
];

export default function ThreatHuntingPage() {
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [limit, setLimit] = useState(50);
  const [selectedEvent, setSelectedEvent] = useState(null);

  // Filters State
  const [userFilter, setUserFilter] = useState('');
  const [ipFilter, setIpFilter] = useState('');
  const [actionFilter, setActionFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [resourceFilter, setResourceFilter] = useState('');
  const [attackTypeFilter, setAttackTypeFilter] = useState('');
  const [countryFilter, setCountryFilter] = useState('');
  const [minRisk, setMinRisk] = useState(0);
  const [startTime, setStartTime] = useState('');
  const [endTime, setEndTime] = useState('');

  const loadEvents = async () => {
    setLoading(true);
    setError('');
    try {
      const filters = {};
      if (userFilter) filters.user = userFilter;
      if (ipFilter) filters.ip = ipFilter;
      if (actionFilter) filters.action = actionFilter;
      if (statusFilter) filters.status = statusFilter;
      if (resourceFilter) filters.resource = resourceFilter;
      if (attackTypeFilter) filters.attack_type = attackTypeFilter;
      if (countryFilter) filters.country = countryFilter;
      if (startTime) filters.start_time = startTime;
      if (endTime) filters.end_time = endTime;

      const data = await fetchEvents(page, limit, minRisk, filters);
      setEvents(data.data || []);
      setTotal(data.total || 0);
    } catch (err) {
      setError('Failed to fetch events from backend. Ensure API server is reachable.');
    }
    setLoading(false);
  };

  useEffect(() => {
    loadEvents();
  }, [page, limit]);

  const handleSearch = (e) => {
    if (e) e.preventDefault();
    setPage(1);
    loadEvents();
  };

  const handleReset = () => {
    setUserFilter('');
    setIpFilter('');
    setActionFilter('');
    setStatusFilter('');
    setResourceFilter('');
    setAttackTypeFilter('');
    setCountryFilter('');
    setMinRisk(0);
    setStartTime('');
    setEndTime('');
    setPage(1);
    // Directly load after reset via next tick or temporary variables
    setTimeout(() => {
      fetchEvents(1, limit, 0, {}).then(data => {
        setEvents(data.data || []);
        setTotal(data.total || 0);
      });
    }, 0);
  };

  const applyPreset = (preset) => {
    handleReset();
    setTimeout(() => {
      if (preset.filters.country) setCountryFilter(preset.filters.country);
      if (preset.filters.attack_type) setAttackTypeFilter(preset.filters.attack_type);
      if (preset.filters.user) setUserFilter(preset.filters.user);
      if (preset.filters.ip) setIpFilter(preset.filters.ip);
      if (preset.filters.resource) setResourceFilter(preset.filters.resource);
      if (preset.filters.minRisk !== undefined) setMinRisk(preset.filters.minRisk);

      fetchEvents(1, limit, preset.filters.minRisk || 0, {
        user: preset.filters.user,
        ip: preset.filters.ip,
        resource: preset.filters.resource,
        attack_type: preset.filters.attack_type,
        country: preset.filters.country,
      }).then(data => {
        setEvents(data.data || []);
        setTotal(data.total || 0);
        setPage(1);
      });
    }, 10);
  };

  const handleExportCSV = () => {
    if (events.length === 0) return;
    const headers = ['Timestamp', 'User', 'Role', 'IP', 'Action', 'Status', 'Resource', 'Attack Type', 'Risk Score', 'Country', 'Explanation'];
    const rows = events.map(e => [
      e.timestamp,
      e.user,
      e.role,
      e.ip,
      e.action,
      e.status,
      e.resource,
      e.attack_type,
      e.risk_score,
      e.country,
      e.explanation?.replace(/"/g, '""')
    ]);

    const csvContent = "data:text/csv;charset=utf-8," 
      + [headers.join(','), ...rows.map(r => r.map(val => `"${val}"`).join(','))].join('\n');
    
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    link.setAttribute("download", `threat_hunt_export_${Date.now()}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const pagesCount = Math.ceil(total / limit) || 1;

  return (
    <div className="page-enter" style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      {/* Header */}
      <div>
        <div className="page-title">Threat Hunting</div>
        <div className="page-subtitle">Historical Event Query Engine & Indicator Lookups</div>
      </div>

      {/* Preset Hunting Queries */}
      <div style={{ background: 'var(--bg-card)', border: '1px solid var(--border-light)', borderRadius: 'var(--radius-lg)', padding: 20 }}>
        <div style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)', letterSpacing: 2, textTransform: 'uppercase', marginBottom: 12 }}>
          ⚡ Common Hunt Presets
        </div>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
          {PRESETS.map((p, i) => (
            <button key={i} className="btn btn-ghost" onClick={() => applyPreset(p)} style={{ fontSize: '0.8rem', padding: '6px 12px' }}>
              {p.name}
            </button>
          ))}
        </div>
      </div>

      {/* Main Search Panel */}
      <div style={{ background: 'var(--bg-card)', border: '1px solid var(--border-light)', borderRadius: 'var(--radius-lg)', padding: 24 }}>
        <div style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)', letterSpacing: 2, textTransform: 'uppercase', marginBottom: 16 }}>
          🔍 Advanced Search Filters
        </div>
        <form onSubmit={handleSearch} style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
          {/* Filters Grid */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))', gap: 16 }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <label style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-secondary)' }}>User / Identity</label>
              <input className="input" placeholder="e.g. admin" value={userFilter} onChange={e => setUserFilter(e.target.value)} />
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <label style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-secondary)' }}>Source IP Address</label>
              <input className="input" placeholder="e.g. 192.168.1.100" value={ipFilter} onChange={e => setIpFilter(e.target.value)} />
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <label style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-secondary)' }}>HTTP Action / Protocol</label>
              <input className="input" placeholder="e.g. POST" value={actionFilter} onChange={e => setActionFilter(e.target.value)} />
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <label style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-secondary)' }}>Status Code</label>
              <input className="input" placeholder="e.g. 401" value={statusFilter} onChange={e => setStatusFilter(e.target.value)} />
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <label style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-secondary)' }}>Resource / Path</label>
              <input className="input" placeholder="e.g. /etc/passwd" value={resourceFilter} onChange={e => setResourceFilter(e.target.value)} />
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <label style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-secondary)' }}>Classification (ML)</label>
              <select className="input" value={attackTypeFilter} onChange={e => setAttackTypeFilter(e.target.value)} style={{ appearance: 'auto', background: 'var(--bg-glass)' }}>
                <option value="">All Detections</option>
                {ATTACK_TYPES.map(t => (
                  <option key={t} value={t}>{t.replace(/_/g, ' ').toUpperCase()}</option>
                ))}
              </select>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <label style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-secondary)' }}>Geographic Origin</label>
              <input className="input" placeholder="e.g. Russia" value={countryFilter} onChange={e => setCountryFilter(e.target.value)} />
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <label style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-secondary)' }}>Start Time (ISO)</label>
              <input type="datetime-local" className="input" value={startTime} onChange={e => setStartTime(e.target.value)} style={{ colorScheme: 'dark' }} />
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <label style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-secondary)' }}>End Time (ISO)</label>
              <input type="datetime-local" className="input" value={endTime} onChange={e => setEndTime(e.target.value)} style={{ colorScheme: 'dark' }} />
            </div>
          </div>

          {/* Risk Score Slider */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxWidth: 400 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline' }}>
              <label style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-secondary)' }}>Minimum Risk Score</label>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: 14, fontWeight: 600, color: 'var(--accent)' }}>{minRisk}%</span>
            </div>
            <input type="range" min="0" max="100" value={minRisk} onChange={e => setMinRisk(Number(e.target.value))} style={{ cursor: 'pointer', accentColor: 'var(--accent)' }} />
          </div>

          {/* Search Button Actions */}
          <div style={{ display: 'flex', gap: 12, justifyContent: 'flex-end', borderTop: '1px solid var(--border-dim)', paddingTop: 16 }}>
            <button type="button" className="btn btn-ghost" onClick={handleReset}>RESET ALL</button>
            <button type="submit" className="btn btn-primary" disabled={loading} style={{ minWidth: 140 }}>
              {loading ? 'HUNTING...' : '◉ RUN HUNT QUERY'}
            </button>
          </div>
        </form>
      </div>

      {/* Events Results Section */}
      <div style={{ display: 'flex', gap: 24, position: 'relative' }}>
        {/* Main Table */}
        <div style={{ flex: 1, minWidth: 0, background: 'var(--bg-card)', border: '1px solid var(--border-light)', borderRadius: 'var(--radius-lg)', overflow: 'hidden' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '18px 24px', borderBottom: '1px solid var(--border-dim)' }}>
            <div>
              <span style={{ fontFamily: 'var(--font-display)', fontSize: 18 }}>Hunt Matches</span>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-muted)', marginLeft: 12 }}>({total} events found)</span>
            </div>
            <button className="btn btn-ghost" onClick={handleExportCSV} disabled={events.length === 0} style={{ padding: '6px 12px', fontSize: '0.8rem' }}>
              📥 Export CSV
            </button>
          </div>

          {error && (
            <div style={{ padding: 24, color: 'var(--accent-red)', fontFamily: 'var(--font-mono)', fontSize: 13 }}>
              ❌ {error}
            </div>
          )}

          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: 13 }}>
              <thead>
                <tr style={{ borderBottom: '1px solid var(--border-dim)', background: 'rgba(0,0,0,0.02)' }}>
                  <th style={{ padding: '12px 18px', fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)' }}>TIME</th>
                  <th style={{ padding: '12px 18px', fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)' }}>SOURCE IP</th>
                  <th style={{ padding: '12px 18px', fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)' }}>COUNTRY</th>
                  <th style={{ padding: '12px 18px', fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)' }}>IDENTITY</th>
                  <th style={{ padding: '12px 18px', fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)' }}>ACTION</th>
                  <th style={{ padding: '12px 18px', fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)' }}>RESOURCE</th>
                  <th style={{ padding: '12px 18px', fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)' }}>CLASSIFICATION</th>
                  <th style={{ padding: '12px 18px', fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)' }}>RISK</th>
                </tr>
              </thead>
              <tbody>
                {events.length === 0 ? (
                  <tr>
                    <td colSpan="8" style={{ padding: 48, textAlign: 'center', color: 'var(--text-muted)', fontStyle: 'italic' }}>
                      No events match your current hunt criteria. Adjust filters or run another preset.
                    </td>
                  </tr>
                ) : (
                  events.map(e => {
                    const isSelected = selectedEvent?.id === e.id;
                    return (
                      <tr 
                        key={e.id} 
                        onClick={() => setSelectedEvent(isSelected ? null : e)}
                        style={{ 
                          borderBottom: '1px solid var(--border-dim)', 
                          cursor: 'pointer',
                          background: isSelected ? 'var(--bg-glass-heavy)' : 'transparent',
                          transition: 'background 0.2s'
                        }}
                        className="table-row-hover"
                      >
                        <td style={{ padding: '12px 18px', fontFamily: 'var(--font-mono)', fontSize: 11, whiteSpace: 'nowrap' }}>{formatDateTime(e.timestamp)}</td>
                        <td style={{ padding: '12px 18px', fontFamily: 'var(--font-mono)', fontSize: 11 }}>{e.ip}</td>
                        <td style={{ padding: '12px 18px' }}>{e.country}</td>
                        <td style={{ padding: '12px 18px' }}>
                          <div style={{ display: 'flex', flexDirection: 'column' }}>
                            <span style={{ fontWeight: 550 }}>{e.user}</span>
                            <span style={{ fontSize: 10, color: 'var(--text-faint)' }}>{e.role}</span>
                          </div>
                        </td>
                        <td style={{ padding: '12px 18px' }}>
                          <span style={{ 
                            fontFamily: 'var(--font-mono)', fontSize: 11, padding: '2px 6px', borderRadius: 4, 
                            background: e.status?.toString().startsWith('2') ? 'rgba(5,150,105,0.06)' : 'rgba(185,28,28,0.06)',
                            color: e.status?.toString().startsWith('2') ? 'var(--accent-green)' : 'var(--accent-red)',
                            border: '1px solid var(--border-dim)'
                          }}>
                            {e.action} ({e.status})
                          </span>
                        </td>
                        <td style={{ padding: '12px 18px', fontFamily: 'var(--font-mono)', fontSize: 11, maxWidth: 160, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{e.resource}</td>
                        <td style={{ padding: '12px 18px' }}><AttackTypeBadge type={e.attack_type} /></td>
                        <td style={{ padding: '12px 18px' }}><RiskBadge score={e.risk_score} /></td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          {pagesCount > 1 && (
            <div style={{ padding: '16px 24px', display: 'flex', justifySelf: 'flex-end', justifyContent: 'space-between', width: '100%', borderTop: '1px solid var(--border-dim)', alignItems: 'center' }}>
              <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                Page {page} of {pagesCount}
              </div>
              <div style={{ display: 'flex', gap: 8 }}>
                <button className="btn btn-ghost" disabled={page === 1} onClick={() => setPage(page - 1)}>
                  ◀ PREV
                </button>
                <button className="btn btn-ghost" disabled={page === pagesCount} onClick={() => setPage(page + 1)}>
                  NEXT ▶
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Side Event Detail Drawer */}
        {selectedEvent && (
          <div style={{
            width: 380,
            background: 'var(--bg-card)',
            backdropFilter: 'blur(20px)',
            border: '1px solid var(--border-light)',
            borderRadius: 'var(--radius-lg)',
            padding: 24,
            display: 'flex',
            flexDirection: 'column',
            gap: 20,
            position: 'sticky',
            top: 24,
            maxHeight: 'calc(100vh - 120px)',
            overflowY: 'auto',
            boxShadow: 'var(--shadow-lg)',
            animation: 'slideIn 0.3s cubic-bezier(0.16, 1, 0.3, 1)'
          }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid var(--border-dim)', pb: 12, paddingBottom: 10 }}>
              <span style={{ fontFamily: 'var(--font-display)', fontSize: 18 }}>Event Details</span>
              <button 
                onClick={() => setSelectedEvent(null)}
                style={{ background: 'none', border: 'none', cursor: 'pointer', fontSize: 18, color: 'var(--text-muted)' }}
              >
                ✕
              </button>
            </div>

            {/* Risk Summary */}
            <div style={{ background: 'rgba(0,0,0,0.02)', padding: 14, borderRadius: 'var(--radius-sm)', border: '1px solid var(--border-dim)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)', letterSpacing: 1 }}>RISK EVALUATION</span>
                <RiskBadge score={selectedEvent.risk_score} />
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Behavioral Anomaly:</span>
                  <span style={{ fontWeight: 500 }}>{Math.round(selectedEvent.anomaly_score || 0)}%</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Time Risk:</span>
                  <span style={{ fontWeight: 500 }}>{Math.round(selectedEvent.time_risk || 0)}%</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Role Risk:</span>
                  <span style={{ fontWeight: 500 }}>{Math.round(selectedEvent.role_risk || 0)}%</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Resource Risk:</span>
                  <span style={{ fontWeight: 500 }}>{Math.round(selectedEvent.resource_risk || 0)}%</span>
                </div>
              </div>
            </div>

            {/* Narrative Explanation */}
            <div>
              <div style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)', letterSpacing: 1, marginBottom: 6 }}>EXPLANATION</div>
              <p style={{ fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.5, background: 'rgba(255,255,255,0.3)', padding: 12, borderRadius: 6, border: '1px solid var(--border-dim)' }}>
                {selectedEvent.explanation || 'No statistical explanation provided for this event.'}
              </p>
            </div>

            {/* Metadata Fields */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: 12 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <span style={{ color: 'var(--text-muted)' }}>Event ID:</span>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11 }}>{selectedEvent.id}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <span style={{ color: 'var(--text-muted)' }}>Origin Country:</span>
                <span style={{ fontWeight: 500 }}>{selectedEvent.country}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <span style={{ color: 'var(--text-muted)' }}>Threat Intel Score:</span>
                <span style={{ fontWeight: 500, color: selectedEvent.threat_intel_score > 0 ? 'var(--accent-red)' : 'inherit' }}>
                  {selectedEvent.threat_intel_score || 0}%
                </span>
              </div>
              {selectedEvent.threat_intel_reason && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                  <span style={{ color: 'var(--text-muted)' }}>Intel Feed Insights:</span>
                  <span style={{ fontSize: 11, background: 'rgba(185,28,28,0.04)', color: 'var(--accent-red)', padding: 6, borderRadius: 4, border: '1px solid rgba(185,28,28,0.1)' }}>
                    {selectedEvent.threat_intel_reason}
                  </span>
                </div>
              )}
              {selectedEvent.response_actions && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                  <span style={{ color: 'var(--text-muted)' }}>SOAR Responses Triggered:</span>
                  <span style={{ fontSize: 11, background: 'rgba(5,150,105,0.04)', color: 'var(--accent-green)', padding: 6, borderRadius: 4, border: '1px solid rgba(5,150,105,0.1)', fontFamily: 'var(--font-mono)' }}>
                    {selectedEvent.response_actions}
                  </span>
                </div>
              )}
            </div>

            {/* RAW Event JSON */}
            <div>
              <div style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)', letterSpacing: 1, marginBottom: 6 }}>RAW DATA</div>
              <pre style={{
                fontFamily: 'var(--font-mono)', fontSize: 11, background: '#1c1917', color: '#f5f5f4',
                padding: 12, borderRadius: 6, overflowX: 'auto', maxHeight: 220
              }}>
                {JSON.stringify(selectedEvent, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
