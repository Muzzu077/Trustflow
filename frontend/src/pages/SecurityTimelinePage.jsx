import { useState, useEffect, useMemo } from 'react';
import { 
  fetchSecurityTimeline 
} from '../api/client';
import { 
  ShieldAlert, AlertTriangle, ShieldCheck, Clock, Search, Filter, 
  HelpCircle, Eye, ChevronRight, Activity, ArrowRight, Shield
} from 'lucide-react';
import { getSeverity, parseDate } from '../utils/helpers';

const PHASE_DETAILS = {
  before: {
    label: 'BEFORE ATTACK',
    description: 'Attack Surface & Exposures',
    color: '#f59f00', // Amber
    bg: 'rgba(245,159,0,0.06)',
    border: 'rgba(245,159,0,0.2)',
    icon: Shield,
  },
  during: {
    label: 'DURING ATTACK',
    description: 'SIEM Alerts & Threat Activity',
    color: '#f03e3e', // Red
    bg: 'rgba(240,62,62,0.06)',
    border: 'rgba(240,62,62,0.2)',
    icon: ShieldAlert,
  },
  after: {
    label: 'AFTER ATTACK',
    description: 'SOAR Action & Playbooks',
    color: '#37b24d', // Green
    bg: 'rgba(55,178,77,0.06)',
    border: 'rgba(55,178,77,0.2)',
    icon: ShieldCheck,
  }
};

const SEV_COLORS = {
  critical: '#e03131',
  high: '#f08c00',
  medium: '#fcc419',
  low: '#74b816',
  info: '#1c7ed6'
};

export default function SecurityTimelinePage() {
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  
  // Filter States
  const [searchTerm, setSearchTerm] = useState('');
  const [phaseFilter, setPhaseFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [selectedEvent, setSelectedEvent] = useState(null);

  useEffect(() => {
    fetchSecurityTimeline()
      .then(res => {
        setEvents(res.data || []);
        setLoading(false);
      })
      .catch(err => {
        console.error('Failed to load security timeline:', err);
        setError('Failed to load security timeline events.');
        setLoading(false);
      });
  }, []);

  // Compute counts
  const stats = useMemo(() => {
    const counts = { before: 0, during: 0, after: 0 };
    events.forEach(e => {
      if (counts[e.phase] !== undefined) {
        counts[e.phase]++;
      }
    });
    return counts;
  }, [events]);

  // Filter events
  const filteredEvents = useMemo(() => {
    return events.filter(e => {
      const matchesSearch = 
        e.title.toLowerCase().includes(searchTerm.toLowerCase()) ||
        e.description.toLowerCase().includes(searchTerm.toLowerCase());
      
      const matchesPhase = phaseFilter === 'all' || e.phase === phaseFilter;
      
      const matchesSeverity = severityFilter === 'all' || 
        e.severity.toLowerCase() === severityFilter.toLowerCase();

      return matchesSearch && matchesPhase && matchesSeverity;
    });
  }, [events, searchTerm, phaseFilter, severityFilter]);

  if (loading) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 24, padding: '20px 0 40px 0' }} className="ed-fade">
        <div className="grid-3">
          {[1, 2, 3].map(i => (
            <div key={i} className="card skeleton-loading" style={{ height: 110, borderRadius: 'var(--radius-md)', border: '1px solid var(--border-mid)', background: 'rgba(255,255,255,0.25)', position: 'relative', overflow: 'hidden' }}>
              <div className="skeleton-line" style={{ width: '40%', height: 12, margin: 12 }} />
              <div className="skeleton-line" style={{ width: '20%', height: 32, margin: '0 12px 8px' }} />
              <div className="skeleton-line" style={{ width: '70%', height: 10, margin: '0 12px' }} />
            </div>
          ))}
        </div>
        <div className="grid-3" style={{ gridTemplateColumns: '320px 1fr', gap: 16 }}>
          <div className="card skeleton-loading" style={{ height: 260, borderRadius: 'var(--radius-md)', border: '1px solid var(--border-mid)', background: 'rgba(255,255,255,0.25)' }}>
            <div className="skeleton-line" style={{ width: '60%', height: 14, margin: '16px 20px 24px' }} />
            <div className="skeleton-line" style={{ width: '80%', height: 36, margin: '0 20px 16px' }} />
            <div className="skeleton-line" style={{ width: '80%', height: 36, margin: '0 20px 16px' }} />
            <div className="skeleton-line" style={{ width: '80%', height: 36, margin: '0 20px 16px' }} />
          </div>
          <div className="card skeleton-loading" style={{ height: 420, borderRadius: 'var(--radius-md)', border: '1px solid var(--border-mid)', background: 'rgba(255,255,255,0.25)' }}>
            <div className="skeleton-line" style={{ width: '30%', height: 14, margin: '20px 20px 24px' }} />
            {[1, 2, 3, 4].map(j => (
              <div key={j} style={{ display: 'flex', gap: 16, margin: '0 20px 20px' }}>
                <div className="skeleton-circle" style={{ width: 34, height: 34, borderRadius: 8 }} />
                <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div className="skeleton-line" style={{ width: '40%', height: 12 }} />
                  <div className="skeleton-line" style={{ width: '90%', height: 10 }} />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="page-enter" style={{ display: 'flex', flexDirection: 'column', gap: 24, padding: '10px 0 40px 0' }}>
      
      {/* Overview Cards */}
      <div className="grid-3">
        {/* BEFORE CARD */}
        <div className="card" style={{ borderColor: PHASE_DETAILS.before.border, background: PHASE_DETAILS.before.bg }}>
          <div className="flex-between" style={{ marginBottom: 12 }}>
            <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: PHASE_DETAILS.before.color, letterSpacing: '0.1em', fontWeight: 600 }}>
              {PHASE_DETAILS.before.label}
            </span>
            <Shield style={{ color: PHASE_DETAILS.before.color, width: 18, height: 18 }} />
          </div>
          <div style={{ fontSize: 32, fontFamily: 'var(--font-display)', color: 'var(--text-primary)', marginBottom: 4 }}>
            {stats.before}
          </div>
          <div style={{ fontFamily: 'var(--font-body)', fontSize: 13, color: 'var(--text-secondary)' }}>
            Exposures & ASM vulnerabilities detected.
          </div>
        </div>

        {/* DURING CARD */}
        <div className="card" style={{ borderColor: PHASE_DETAILS.during.border, background: PHASE_DETAILS.during.bg }}>
          <div className="flex-between" style={{ marginBottom: 12 }}>
            <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: PHASE_DETAILS.during.color, letterSpacing: '0.1em', fontWeight: 600 }}>
              {PHASE_DETAILS.during.label}
            </span>
            <ShieldAlert style={{ color: PHASE_DETAILS.during.color, width: 18, height: 18 }} />
          </div>
          <div style={{ fontSize: 32, fontFamily: 'var(--font-display)', color: 'var(--text-primary)', marginBottom: 4 }}>
            {stats.during}
          </div>
          <div style={{ fontFamily: 'var(--font-body)', fontSize: 13, color: 'var(--text-secondary)' }}>
            SIEM intrusion detection alerts triggered.
          </div>
        </div>

        {/* AFTER CARD */}
        <div className="card" style={{ borderColor: PHASE_DETAILS.after.border, background: PHASE_DETAILS.after.bg }}>
          <div className="flex-between" style={{ marginBottom: 12 }}>
            <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: PHASE_DETAILS.after.color, letterSpacing: '0.1em', fontWeight: 600 }}>
              {PHASE_DETAILS.after.label}
            </span>
            <ShieldCheck style={{ color: PHASE_DETAILS.after.color, width: 18, height: 18 }} />
          </div>
          <div style={{ fontSize: 32, fontFamily: 'var(--font-display)', color: 'var(--text-primary)', marginBottom: 4 }}>
            {stats.after}
          </div>
          <div style={{ fontFamily: 'var(--font-body)', fontSize: 13, color: 'var(--text-secondary)' }}>
            SOAR playbooks & countermeasures logged.
          </div>
        </div>
      </div>

      {/* Filter and Content Row */}
      <div className="grid-3" style={{ gridTemplateColumns: '320px 1fr' }}>
        
        {/* Sidebar Filters */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div className="card">
            <div className="section-header" style={{ marginBottom: 16 }}>
              <div className="section-title flex-align" style={{ gap: 8 }}>
                <Filter size={16} /> Filters
              </div>
            </div>
            
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              {/* Search input */}
              <div>
                <label style={{ display: 'block', fontSize: 11, fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', marginBottom: 6 }}>
                  KEYWORD SEARCH
                </label>
                <div style={{ position: 'relative' }}>
                  <input
                    type="text"
                    className="input"
                    placeholder="Search titles, logs..."
                    value={searchTerm}
                    onChange={e => setSearchTerm(e.target.value)}
                    style={{ paddingLeft: 34, width: '100%' }}
                  />
                  <Search size={14} style={{ position: 'absolute', left: 12, top: 11, color: 'var(--text-muted)' }} />
                </div>
              </div>

              {/* Phase filter */}
              <div>
                <label style={{ display: 'block', fontSize: 11, fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', marginBottom: 6 }}>
                  DEFENSE PHASE
                </label>
                <select
                  className="input"
                  value={phaseFilter}
                  onChange={e => setPhaseFilter(e.target.value)}
                  style={{ width: '100%' }}
                >
                  <option value="all">All Phases</option>
                  <option value="before">Before Attack (ASM)</option>
                  <option value="during">During Attack (SIEM)</option>
                  <option value="after">After Attack (SOAR)</option>
                </select>
              </div>

              {/* Severity filter */}
              <div>
                <label style={{ display: 'block', fontSize: 11, fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', marginBottom: 6 }}>
                  SEVERITY THRESHOLD
                </label>
                <select
                  className="input"
                  value={severityFilter}
                  onChange={e => setSeverityFilter(e.target.value)}
                  style={{ width: '100%' }}
                >
                  <option value="all">All Severities</option>
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                  <option value="Info">Info</option>
                </select>
              </div>
            </div>
          </div>

          {/* Event details card if selected */}
          {selectedEvent && (
            <div className="card" style={{ borderLeft: `4px solid ${PHASE_DETAILS[selectedEvent.phase].color}`, animation: 'fadeIn 0.2s ease-out' }}>
              <div className="section-header" style={{ marginBottom: 12 }}>
                <span style={{ fontSize: 9, fontFamily: 'var(--font-mono)', color: PHASE_DETAILS[selectedEvent.phase].color, letterSpacing: '0.1em' }}>
                  {PHASE_DETAILS[selectedEvent.phase].label}
                </span>
                <h4 style={{ margin: '4px 0 0 0', fontFamily: 'var(--font-display)', color: 'var(--text-primary)', fontSize: 15 }}>
                  Event Insights
                </h4>
              </div>
              
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12, fontSize: 13 }}>
                <div>
                  <span style={{ color: 'var(--text-muted)', display: 'block', fontSize: 10, fontFamily: 'var(--font-mono)' }}>TITLE</span>
                  <span style={{ color: 'var(--text-primary)', fontWeight: 500 }}>{selectedEvent.title}</span>
                </div>
                <div>
                  <span style={{ color: 'var(--text-muted)', display: 'block', fontSize: 10, fontFamily: 'var(--font-mono)' }}>TIMESTAMP</span>
                  <span style={{ color: 'var(--text-secondary)' }}>{new Date(selectedEvent.timestamp).toLocaleString()}</span>
                </div>
                <div>
                  <span style={{ color: 'var(--text-muted)', display: 'block', fontSize: 10, fontFamily: 'var(--font-mono)' }}>DESCRIPTION</span>
                  <span style={{ color: 'var(--text-secondary)', lineHeight: 1.5 }}>{selectedEvent.description}</span>
                </div>
                <div>
                  <span style={{ color: 'var(--text-muted)', display: 'block', fontSize: 10, fontFamily: 'var(--font-mono)' }}>METADATA</span>
                  <pre style={{ 
                    background: 'var(--bg-glass)', border: '1px solid var(--border-dim)', 
                    padding: 8, borderRadius: 4, fontFamily: 'var(--font-mono)', fontSize: 11, 
                    color: 'var(--text-primary)', overflowX: 'auto', margin: '4px 0 0 0'
                  }}>
                    {JSON.stringify(selectedEvent.meta, null, 2)}
                  </pre>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Timeline Sequence */}
        <div className="card">
          <div className="section-header flex-between" style={{ marginBottom: 20 }}>
            <div>
              <div className="section-title">Chronological Logstream</div>
              <p style={{ margin: '4px 0 0 0', fontSize: 12, color: 'var(--text-muted)' }}>
                Unified attack lifecycle timeline representing security postures over time.
              </p>
            </div>
            <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-muted)' }}>
              Showing {filteredEvents.length} events
            </span>
          </div>

          {filteredEvents.length === 0 ? (
            <div className="p-empty" style={{ padding: 40 }}>
              No timeline events match the current filter selection.
            </div>
          ) : (
            <div style={{ position: 'relative', paddingLeft: 24, margin: '10px 0 20px 0' }}>
              {/* Timeline center spine */}
              <div style={{
                position: 'absolute',
                left: 8,
                top: 8,
                bottom: 8,
                width: 2,
                background: 'linear-gradient(to bottom, var(--border-mid) 80%, transparent 100%)',
              }} />

              <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
                {filteredEvents.map((evt, idx) => {
                  const phaseInfo = PHASE_DETAILS[evt.phase];
                  const IconComp = phaseInfo.icon;
                  const sevColor = SEV_COLORS[evt.severity?.toLowerCase()] || 'var(--text-muted)';
                  const isSelected = selectedEvent && selectedEvent.timestamp === evt.timestamp && selectedEvent.title === evt.title;
                  
                  return (
                    <div 
                      key={idx}
                      onClick={() => setSelectedEvent(evt)}
                      style={{ 
                        display: 'flex', 
                        gap: 16, 
                        alignItems: 'flex-start',
                        position: 'relative', 
                        cursor: 'pointer',
                        animation: `fadeIn 0.3s ease ${Math.min(idx * 0.04, 1.2)}s both`
                      }}
                    >
                      {/* Interactive Connector Dot */}
                      <div style={{
                        position: 'absolute',
                        left: -22,
                        top: 4,
                        width: 14,
                        height: 14,
                        borderRadius: '50%',
                        background: 'var(--bg-card)',
                        border: `3px solid ${phaseInfo.color}`,
                        boxShadow: isSelected ? `0 0 10px ${phaseInfo.color}` : 'none',
                        zIndex: 2,
                        transition: 'all 0.2s ease-in-out'
                      }} />

                      {/* Event Row Body */}
                      <div 
                        className="flex-align"
                        style={{
                          flex: 1,
                          background: isSelected ? 'rgba(255,255,255,0.02)' : 'transparent',
                          border: '1px solid transparent',
                          borderColor: isSelected ? 'var(--border-mid)' : 'transparent',
                          borderRadius: 'var(--radius-sm)',
                          padding: '6px 12px',
                          margin: '0 -12px',
                          transition: 'all 0.2s ease'
                        }}
                      >
                        {/* Phase Icon */}
                        <div style={{
                          width: 36,
                          height: 36,
                          borderRadius: 8,
                          background: 'var(--bg-glass)',
                          border: `1px solid ${phaseInfo.border}`,
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          flexShrink: 0,
                          color: phaseInfo.color
                        }}>
                          <IconComp size={18} />
                        </div>

                        {/* Title & Desc */}
                        <div style={{ flex: 1, paddingLeft: 12 }}>
                          <div className="flex-between">
                            <div className="flex-align" style={{ gap: 8 }}>
                              <span style={{ fontWeight: 600, fontSize: 13, color: 'var(--text-primary)' }}>
                                {evt.title}
                              </span>
                              
                              {/* Severity Tag */}
                              <span style={{
                                fontSize: 9,
                                fontFamily: 'var(--font-mono)',
                                fontWeight: 700,
                                textTransform: 'uppercase',
                                padding: '1px 6px',
                                borderRadius: 4,
                                border: `1px solid ${sevColor}33`,
                                background: `${sevColor}0a`,
                                color: sevColor
                              }}>
                                {evt.severity || 'Info'}
                              </span>
                            </div>
                            
                            <span style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)' }}>
                              {new Date(evt.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                            </span>
                          </div>
                          
                          <p style={{ margin: '4px 0 0 0', fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.4 }}>
                            {evt.description}
                          </p>
                        </div>

                        {/* Click indicator */}
                        <ChevronRight size={14} style={{ color: 'var(--text-muted)', marginLeft: 8 }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
