import { useEffect, useRef, useState } from 'react';
import { getSeverity, parseDate } from '../utils/helpers';
import { apiBase } from '../api/client';

export default function LiveFeed() {
  const [events, setEvents] = useState([]);
  const feedRef = useRef(null);
  const wsRef = useRef(null);
  const reconnectRef = useRef(null);

  const formatTime = (ts) => {
    const d = parseDate(ts);
    if (!d) return '--:--:--';
    return d.toLocaleTimeString('en-US', { hour12: false });
  };

  const getSeverityClass = (score) => {
    const sev = getSeverity(score || 0);
    return `entry-${sev}`;
  };

  const getRiskColor = (score) => {
    if (score >= 85) return 'var(--accent-red)';
    if (score >= 61) return '#C2410C';
    if (score >= 31) return 'var(--accent-amber)';
    return 'var(--accent-green)';
  };

  useEffect(() => {
    let cancelled = false;

    const scheduleReconnect = (delayMs) => {
      if (cancelled) return;
      clearTimeout(reconnectRef.current);
      reconnectRef.current = setTimeout(connect, delayMs);
    };

    const connect = () => {
      if (cancelled) return;
      try {
        let accessToken = '';
        try {
          const raw = localStorage.getItem('tp_tokens');
          if (raw) accessToken = JSON.parse(raw).access_token || '';
        } catch { /* ignore */ }
        if (!accessToken) {
          scheduleReconnect(5000);
          return;
        }
        const origin = apiBase || `${window.location.protocol}//${window.location.host}`;
        const wsUrl = origin.replace(/^http/, 'ws') + '/ws/live-feed?token=' + encodeURIComponent(accessToken);
        const ws = new WebSocket(wsUrl);
        wsRef.current = ws;

        ws.onmessage = (e) => {
          let msg;
          try {
            msg = JSON.parse(e.data);
          } catch {
            return;
          }
          if (!msg || msg.type === 'ping' || msg.type === 'heartbeat' || msg.type === 'ready') return;
          if ((msg.type === 'new_event' || msg.type === 'history_event') && msg.data) {
            setEvents(prev => [msg.data, ...prev].slice(0, 200));
          }
        };

        ws.onclose = () => {
          scheduleReconnect(3000);
        };

        ws.onerror = () => {
          try { ws.close(); } catch { /* ignore */ }
        };
      } catch {
        scheduleReconnect(5000);
      }
    };

    connect();
    return () => {
      cancelled = true;
      clearTimeout(reconnectRef.current);
      try { wsRef.current?.close(); } catch { /* ignore */ }
    };
  }, []);

  return (
    <div className="live-feed">
      <div className="feed-header">
        <div className="live-dot" />
        <span className="feed-title">Live Telemetry Feed</span>
        <span style={{ marginLeft: 'auto', fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)' }}>
          {events.length} events
        </span>
      </div>

      <div ref={feedRef}>
        {events.length === 0 ? (
          <div className="p-empty">AWAITING TELEMETRY STREAM...</div>
        ) : (
          events.map((evt, i) => (
            <div
              key={`${evt.id}-${i}`}
              className={`feed-entry ${getSeverityClass(evt.risk_score)}`}
            >
              <span className="feed-time">{formatTime(evt.timestamp)}</span>
              <span className="feed-risk" style={{ color: getRiskColor(evt.risk_score) }}>
                {Math.round(evt.risk_score || 0)}
              </span>
              <span className="feed-user">{evt.user}</span>
              <span className="feed-action">
                {evt.action}
                {evt.attack_type && evt.attack_type !== 'normal' && evt.attack_type !== 'unknown' && (
                  <span style={{ marginLeft: 6, color: '#C2410C', fontSize: 10 }}>
                    [{evt.attack_type}]
                  </span>
                )}
              </span>
              <span className="feed-country">{evt.country || '??'}</span>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
