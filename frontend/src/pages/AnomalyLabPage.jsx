import { useEffect, useState, useMemo } from 'react';
import {
  fetchZeroDayClusters,
  fetchSequenceAnomaly,
  trainSequenceModel,
} from '../api/client';
import { 
  Activity, RefreshCw, HelpCircle, ShieldAlert, Cpu, 
  Binary, Terminal, CheckCircle2, AlertOctagon 
} from 'lucide-react';
import { motion } from 'framer-motion';

const btnPrimary = {
  fontFamily: 'var(--font-mono)',
  fontSize: 10,
  padding: '6px 14px',
  borderRadius: 'var(--radius-sm)',
  border: 'none',
  cursor: 'pointer',
  background: 'var(--bg-glass-heavy)',
  color: 'var(--text-primary)',
  letterSpacing: '0.08em',
  textTransform: 'uppercase',
  outline: '1px solid var(--border-mid)',
  display: 'flex',
  alignItems: 'center',
  gap: 6,
  transition: 'all 0.2s ease',
};

const cardStyle = {
  background: 'var(--bg-card)',
  backdropFilter: 'blur(16px)',
  border: '1px solid var(--border-light)',
  borderRadius: 'var(--radius-lg)',
  padding: 22,
  marginBottom: 24,
  boxShadow: 'var(--shadow-sm)',
};

const headerStyle = {
  display: 'flex',
  justifyContent: 'space-between',
  alignItems: 'flex-start',
  marginBottom: 16,
};

const titleStyle = {
  fontFamily: 'var(--font-display)',
  fontSize: 15,
  color: 'var(--text-primary)',
  letterSpacing: 1.5,
  display: 'flex',
  alignItems: 'center',
  gap: 8,
};

const subtitleStyle = {
  fontFamily: 'var(--font-mono)',
  fontSize: 9,
  color: 'var(--text-muted)',
  letterSpacing: '0.18em',
  marginTop: 4,
  textTransform: 'uppercase',
};

const mono = (sz, c) => ({ fontFamily: 'var(--font-mono)', fontSize: sz, color: c });

function Section({ title, subtitle, icon: Icon, action, children }) {
  return (
    <motion.div 
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.3 }}
      style={cardStyle}
    >
      <div style={headerStyle}>
        <div>
          <div style={titleStyle}>
            {Icon && <Icon size={16} className="text-muted" />}
            {title}
          </div>
          <div style={subtitleStyle}>{subtitle}</div>
        </div>
        {action}
      </div>
      {children}
    </motion.div>
  );
}

function ZeroDaySection() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const load = async () => { 
    try { 
      setData(await fetchZeroDayClusters()); 
    } catch (err) {
      console.error('Failed to load zero day clusters:', err);
    } finally { 
      setLoading(false); 
    } 
  };
  useEffect(() => { load(); }, []);

  return (
    <Section
      title="ZERO-DAY CLUSTERS"
      subtitle={`DBSCAN unsupervised · ${data?.total_analysed ?? 0} candidates analysed`}
      icon={Binary}
      action={
        <button 
          onClick={() => { setLoading(true); load(); }} 
          style={btnPrimary} 
          className="btn btn-ghost"
        >
          <RefreshCw size={12} className={loading ? "spin" : ""} />
          REFRESH
        </button>
      }
    >
      {loading ? <Loading /> :
        !data?.clusters?.length ? (
          <Empty msg="No suspicious behavioral clusters surfaced from current event volume" />
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table" style={{ marginTop: 8 }}>
              <thead>
                <tr>
                  {['CLUSTER', 'SIZE', 'NOVELTY', 'MEAN RISK', 'COMMON RESOURCE', 'UNIQUE PATHS'].map(h => (
                    <th key={h}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {data.clusters.slice(0, 10).map(c => (
                  <tr key={c.cluster_id}>
                    <td style={mono(11, 'var(--text-primary)')}>#{c.cluster_id}</td>
                    <td style={mono(12, 'var(--accent-blue)')}>{c.size}</td>
                    <td style={mono(12, 'var(--accent-orange)')}>{c.novelty_score}</td>
                    <td style={mono(12, c.mean_risk >= 60 ? 'var(--accent-red)' : c.mean_risk >= 30 ? 'var(--accent-orange)' : 'var(--accent-green)')}>
                      {c.mean_risk}
                    </td>
                    <td style={{ ...mono(10, 'var(--text-secondary)'), maxWidth: 300, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {c.common_resource}
                    </td>
                    <td style={mono(10, 'var(--text-muted)')}>
                      {c.unique_ips} IPs / {c.unique_users} Users
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      }
      {data?.isolated_outliers > 0 && (
        <div style={{ fontFamily: 'var(--font-mono)', fontSize: 9, color: 'var(--text-muted)', marginTop: 14, letterSpacing: '0.12em', display: 'flex', alignItems: 'center', gap: 6 }}>
          <AlertOctagon size={11} className="text-warning" />
          <span>Surfaced {data.isolated_outliers} isolated behavioral anomalies (outliers that haven't formed a cluster yet).</span>
        </div>
      )}
    </Section>
  );
}

function SequenceSection() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [training, setTraining] = useState(false);
  const [trainResult, setTrainResult] = useState(null);

  const load = async () => { 
    try { 
      setData(await fetchSequenceAnomaly(10)); 
    } catch (err) {
      console.error('Failed to load sequence anomalies:', err);
    } finally { 
      setLoading(false); 
    } 
  };
  useEffect(() => { load(); }, []);

  const handleTrain = async () => {
    setTraining(true); 
    setTrainResult(null);
    try {
      const r = await trainSequenceModel(5);
      setTrainResult(r);
      await load();
    } catch (e) { 
      setTrainResult({ error: e.response?.data?.detail || 'Training request failed' }); 
    }
    setTraining(false);
  };

  const isModel = data?.method === 'transformer';
  return (
    <Section
      title="SESSION SEQUENCE ANOMALIES"
      subtitle={`Transformer Encoder · ${data?.total_users ?? 0} active sessions scored`}
      icon={Terminal}
      action={
        <button 
          onClick={handleTrain} 
          disabled={training} 
          style={btnPrimary} 
          className="btn btn-primary"
        >
          {training ? <RefreshCw size={12} className="spin" /> : <Cpu size={12} />}
          {training ? 'TRAINING...' : 'RE-TRAIN TRANSFORMER'}
        </button>
      }
    >
      {!isModel && data && (
        <div style={{
          fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--accent-orange)',
          padding: '10px 14px', marginBottom: 14, background: 'rgba(230,168,23,0.04)',
          border: '1px solid rgba(230,168,23,0.15)', borderRadius: 'var(--radius-sm)', letterSpacing: '0.06em',
          display: 'flex', alignItems: 'center', gap: 8
        }}>
          <ShieldAlert size={14} />
          <span>Currently running on heuristic fallback. Train model to initialize deep-learning Transformer scoring.</span>
        </div>
      )}
      {trainResult && (
        <div style={{ 
          fontFamily: 'var(--font-mono)', fontSize: 10, 
          color: trainResult.error ? 'var(--accent-red)' : 'var(--accent-green)', 
          marginBottom: 12, letterSpacing: '0.06em', display: 'flex', alignItems: 'center', gap: 6
        }}>
          {trainResult.error ? <AlertOctagon size={12} /> : <CheckCircle2 size={12} />}
          <span>
            {trainResult.error ? `Failed: ${trainResult.error}` :
              `Successfully trained on ${trainResult.training_windows} telemetry windows. Loss: ${trainResult.final_loss}`}
          </span>
        </div>
      )}
      {loading ? <Loading /> :
        !data?.sessions?.length ? (
          <Empty msg="No active sessions with enough commands to evaluate (minimum 3 telemetry events)" />
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table" style={{ marginTop: 8 }}>
              <thead>
                <tr>
                  {['USER / HOST', 'SEQUENCE LENGTH', 'ANOMALY CONFIDENCE', 'COMMAND SEQUENCE'].map(h => (
                    <th key={h}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {data.sessions.map(s => {
                  const score = s.anomaly_score;
                  const color = score >= 0.7 ? 'var(--accent-red)' : score >= 0.4 ? 'var(--accent-orange)' : 'var(--accent-green)';
                  return (
                    <tr key={s.user}>
                      <td style={mono(11, 'var(--text-primary)')}>{s.user}</td>
                      <td style={mono(11, 'var(--accent-blue)')}>{s.length}</td>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <div style={{ width: 80, height: 4, background: 'var(--bg-elevated)', borderRadius: 2, overflow: 'hidden' }}>
                            <div style={{ width: `${score * 100}%`, height: '100%', background: color, transition: 'width 0.3s' }} />
                          </div>
                          <span style={{ ...mono(11, color), minWidth: 36 }}>{score.toFixed(2)}</span>
                        </div>
                      </td>
                      <td style={{ ...mono(9, 'var(--text-secondary)'), maxWidth: 360, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {s.sample_tokens.join(' → ')}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )
      }
    </Section>
  );
}

const Loading = () => <div style={{ padding: 40, textAlign: 'center', fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-muted)' }}><RefreshCw size={18} className="spin" style={{ margin: '0 auto 8px', display: 'block' }} />Loading...</div>;
const Empty = ({ msg }) => <div style={{ padding: 40, textAlign: 'center', fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-muted)' }}>{msg}</div>;

export default function AnomalyLabPage() {
  return (
    <div className="page-enter">
      {/* Editorial Header */}
      <div style={{ marginBottom: 28 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <Activity className="text-muted" size={20} />
          <h1 style={{ fontFamily: 'var(--font-display)', fontSize: 22, color: 'var(--text-primary)', letterSpacing: 2, margin: 0 }}>
            BEHAVIORAL ANOMALY LAB
          </h1>
        </div>
        <div style={{ fontFamily: 'var(--font-mono)', fontSize: 9, color: 'var(--text-muted)', letterSpacing: 3, textTransform: 'uppercase', marginTop: 6 }}>
          Unsupervised zero-day clustering · session sequence analytics
        </div>
      </div>

      {/* Info card describing the detection engine changes */}
      <div style={{ 
        background: 'rgba(37,99,235,0.03)', 
        border: '1px solid rgba(37,99,235,0.12)', 
        borderRadius: 'var(--radius-md)', 
        padding: '16px 20px', 
        marginBottom: 28, 
        fontFamily: 'var(--font-mono)', 
        fontSize: 10, 
        color: 'var(--text-secondary)',
        lineHeight: 1.8
      }}>
        <div style={{ color: 'var(--accent-blue)', fontWeight: 600, fontSize: 11, marginBottom: 4, display: 'flex', alignItems: 'center', gap: 6 }}>
          <HelpCircle size={14} />
          <span>BEHAVIORAL DETECTIONS ARCHITECTURE</span>
        </div>
        Supervised classifiers (LightGBM/XGBoost) have been retired in favor of unsupervised anomaly models. This dashboard traces outlier activities in real-time, utilizing <span style={{ color: 'var(--text-primary)' }}>DBSCAN clustering</span> on residual traffic and <span style={{ color: 'var(--text-primary)' }}>Transformer session sequence encoders</span> to detect insider threats and novel attack vectors without historical labels.
      </div>

      <ZeroDaySection />
      <SequenceSection />
    </div>
  );
}
