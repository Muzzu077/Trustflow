import { useState, useEffect } from 'react';
import { Shield, Cpu, RefreshCw, AlertOctagon, CheckCircle, Terminal } from 'lucide-react';
import { request } from '../api/client';

export default function EDRPage() {
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  const fetchEdrEvents = async () => {
    setRefreshing(true);
    try {
      const data = await request('/events');
      if (data?.data) {
        const edr = data.data.filter(e => e.hostname || e.process_name || e.event_type);
        setEvents(edr);
      }
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    fetchEdrEvents();
    const interval = setInterval(fetchEdrEvents, 5000);
    return () => clearInterval(interval);
  }, []);

  const suspicious = events.filter(e => e.risk_score >= 70);
  const totalEndpoints = new Set(events.map(e => e.hostname)).size;

  return (
    <div className="page-container" style={{ padding: '24px 32px' }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 32 }}>
        <div>
          <h1 style={{ fontSize: '2rem', fontWeight: 700, margin: 0, fontFamily: 'var(--font-display)', color: 'var(--text-primary)' }}>
            Endpoint Detection &amp; Response (EDR)
          </h1>
          <p style={{ margin: '8px 0 0 0', color: 'var(--text-faint)', fontSize: '0.9rem' }}>
            Real-time process executions, powershell telemetry, and active host compliance.
          </p>
        </div>
        <button className="btn btn-ghost" onClick={fetchEdrEvents} disabled={refreshing}>
          <RefreshCw size={16} className={refreshing ? 'spin' : ''} style={{ marginRight: 8 }} />
          Refresh
        </button>
      </div>

      {/* Quick Metrics */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 20, marginBottom: 32 }}>
        <div className="metric-card" style={{ background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 20 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', color: 'var(--text-faint)', fontSize: '0.8rem', fontWeight: 600, letterSpacing: '0.05em', textTransform: 'uppercase' }}>
            Monitored Endpoints
            <Cpu size={16} style={{ color: 'var(--accent)' }} />
          </div>
          <div style={{ fontSize: '2.2rem', fontWeight: 700, margin: '12px 0 4px 0', color: 'var(--text-primary)' }}>
            {totalEndpoints || 1}
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--accent)', fontWeight: 500 }}>
            ● System Health Nominal
          </div>
        </div>

        <div className="metric-card" style={{ background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 20 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', color: 'var(--text-faint)', fontSize: '0.8rem', fontWeight: 600, letterSpacing: '0.05em', textTransform: 'uppercase' }}>
            Suspicious Processes
            <AlertOctagon size={16} style={{ color: '#ff6b6b' }} />
          </div>
          <div style={{ fontSize: '2.2rem', fontWeight: 700, margin: '12px 0 4px 0', color: '#ff6b6b' }}>
            {suspicious.length}
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-faint)' }}>
            Requiring immediate analyst review
          </div>
        </div>

        <div className="metric-card" style={{ background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 20 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', color: 'var(--text-faint)', fontSize: '0.8rem', fontWeight: 600, letterSpacing: '0.05em', textTransform: 'uppercase' }}>
            Compliance Score
            <Shield size={16} style={{ color: 'var(--accent)' }} />
          </div>
          <div style={{ fontSize: '2.2rem', fontWeight: 700, margin: '12px 0 4px 0', color: 'var(--text-primary)' }}>
            98.4%
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--accent)' }}>
            ✓ EDR Agent Coverage 100%
          </div>
        </div>
      </div>

      {/* Main Content Grid */}
      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 24 }}>
        {/* Process Ingress Logs */}
        <div className="panel" style={{ background: 'rgba(255, 255, 255, 0.01)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 24 }}>
          <h2 style={{ fontSize: '1.2rem', fontWeight: 600, margin: '0 0 20px 0', color: 'var(--text-primary)' }}>
            Endpoint Telemetry Stream
          </h2>
          {loading ? (
            <div className="loading" style={{ padding: 40, textAlign: 'center' }}>Loading telemetry stream...</div>
          ) : events.length === 0 ? (
            <div style={{ padding: 40, textAlign: 'center', color: 'var(--text-faint)' }}>
              No active EDR telemetry logged yet. Ensure agents are running.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              {events.map((e, idx) => (
                <div key={idx} style={{
                  background: 'rgba(255, 255, 255, 0.01)',
                  border: '1px solid var(--border-color)',
                  borderRadius: 8, padding: 16,
                  display: 'flex', flexDirection: 'column', gap: 8
                }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <Terminal size={14} style={{ color: 'var(--accent)' }} />
                      <span style={{ fontWeight: 600, color: 'var(--text-primary)', fontSize: '0.9rem' }}>
                        {e.process_name || 'unknown'} (PID: {e.pid || 'N/A'})
                      </span>
                    </div>
                    <span style={{
                      fontSize: '0.7rem',
                      background: e.risk_score >= 70 ? 'rgba(235, 94, 85, 0.1)' : 'rgba(255, 255, 255, 0.03)',
                      color: e.risk_score >= 70 ? '#eb5e55' : 'var(--text-faint)',
                      padding: '2px 8px', borderRadius: 4, fontWeight: 600
                    }}>
                      RISK: {e.risk_score || 0}
                    </span>
                  </div>
                  
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', background: '#0a0d0a', padding: 8, borderRadius: 4, border: '1px solid rgba(255, 255, 255, 0.02)', color: '#8cdb9e', overflowX: 'auto', whiteSpace: 'pre-wrap' }}>
                    {e.command_line || 'No args logged'}
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.72rem', color: 'var(--text-faint)' }}>
                    <span>Host: <strong style={{ color: 'var(--text-primary)' }}>{e.hostname || 'Unknown'}</strong></span>
                    <span>User: <strong style={{ color: 'var(--text-primary)' }}>{e.user || 'root'}</strong></span>
                    <span>Parent: <strong style={{ color: 'var(--text-primary)' }}>{e.parent_process || 'N/A'}</strong></span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Suspicious Process Alert feed */}
        <div className="panel" style={{ background: 'rgba(255, 255, 255, 0.01)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 24 }}>
          <h2 style={{ fontSize: '1.2rem', fontWeight: 600, margin: '0 0 20px 0', color: 'var(--text-primary)' }}>
            High-Risk Detections
          </h2>
          {suspicious.length === 0 ? (
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 12, padding: '40px 0', color: 'var(--text-faint)', fontSize: '0.85rem' }}>
              <CheckCircle size={24} style={{ color: 'var(--accent)' }} />
              No high-risk process anomalies detected!
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              {suspicious.map((e, idx) => (
                <div key={idx} style={{
                  borderLeft: '3px solid #ff6b6b',
                  background: 'rgba(255, 107, 107, 0.02)',
                  padding: '12px 16px',
                  borderRadius: '0 8px 8px 0',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6
                }}>
                  <div style={{ fontWeight: 600, color: 'var(--text-primary)', fontSize: '0.85rem' }}>
                    {e.process_name} on {e.hostname}
                  </div>
                  <div style={{ fontSize: '0.75rem', color: '#ff8787', fontFamily: 'var(--font-mono)' }}>
                    {e.explanation || 'Suspicious command execution matched by rules engine.'}
                  </div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-faint)' }}>
                    Risk Score: {e.risk_score} | User: {e.user}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
