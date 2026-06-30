import { useState } from 'react';
import { Beaker, ShieldAlert, Sparkles, RefreshCw, BarChart2, ShieldCheck, Play } from 'lucide-react';
import { request } from '../api/client';

export default function DetectionLabPage() {
  const [metrics, setMetrics] = useState(null);
  const [running, setRunning] = useState(false);
  const [message, setMessage] = useState('');

  const runValidation = async () => {
    setRunning(true);
    setMessage('Replaying test attack logs and baseline scenarios...');
    try {
      const data = await request('/api/detection-lab/run', { method: 'POST' });
      if (data) {
        setMetrics(data);
        setMessage('Detection Validation suite completed!');
      } else {
        setMessage('Validation suite returned empty metrics.');
      }
    } catch (err) {
      console.error(err);
      setMessage('Failed to run detection validation suite.');
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="page-container" style={{ padding: '24px 32px' }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 32 }}>
        <div>
          <h1 style={{ fontSize: '2rem', fontWeight: 700, margin: 0, fontFamily: 'var(--font-display)', color: 'var(--text-primary)' }}>
            Detection Validation Lab
          </h1>
          <p style={{ margin: '8px 0 0 0', color: 'var(--text-faint)', fontSize: '0.9rem' }}>
            Evaluate Rule Engine, Anomaly Models, and AI Reasoning quality by replaying security testing scenarios.
          </p>
        </div>
      </div>

      {message && (
        <div style={{
          background: 'rgba(255, 255, 255, 0.02)',
          border: '1px solid var(--border-color)',
          color: 'var(--text-primary)',
          borderRadius: 8, padding: '12px 16px', marginBottom: 24, fontSize: '0.85rem'
        }}>
          {message}
        </div>
      )}

      {/* Main Layout */}
      <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 2fr', gap: 24 }}>
        {/* Controls Panel */}
        <div className="panel" style={{ background: 'rgba(255, 255, 255, 0.01)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 24 }}>
          <h2 style={{ fontSize: '1.2rem', fontWeight: 600, margin: '0 0 20px 0', color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 8 }}>
            <Beaker size={18} style={{ color: 'var(--accent)' }} />
            Replay Suite Controls
          </h2>
          <p style={{ fontSize: '0.85rem', color: 'var(--text-faint)', lineHeight: 1.5, marginBottom: 24 }}>
            Ingest mock payloads into the telemetry pipeline. The lab will evaluate whether attacks (Mimikatz, PowerShell Encoded cmd, Reverse shell, Ransomware) are correctly escalated to incidents while normal system activities (Outlook execution, Safe Systemd service updates) are successfully ignored.
          </p>
          <button className="btn btn-primary" onClick={runValidation} disabled={running} style={{ width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8 }}>
            {running ? <RefreshCw size={16} className="spin" /> : <Play size={16} />}
            Execute Replay Scenarios
          </button>
        </div>

        {/* Evaluation Metrics Results Panel */}
        <div className="panel" style={{ background: 'rgba(255, 255, 255, 0.01)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 24 }}>
          <h2 style={{ fontSize: '1.2rem', fontWeight: 600, margin: '0 0 20px 0', color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 8 }}>
            <BarChart2 size={18} style={{ color: 'var(--accent)' }} />
            Detection Quality Metrics
          </h2>

          {!metrics ? (
            <div style={{ textAlign: 'center', padding: '60px 0', color: 'var(--text-faint)', fontSize: '0.85rem' }}>
              Run the validation suite on the left to compute Precision, Recall, F1 Score, and Latencies.
            </div>
          ) : (
            <div>
              {/* Top Score banner */}
              <div style={{
                display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 16,
                background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)',
                borderRadius: 8, padding: 16, marginBottom: 24, textAlign: 'center'
              }}>
                <div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-faint)', fontWeight: 600 }}>PRECISION</div>
                  <div style={{ fontSize: '1.8rem', fontWeight: 700, color: 'var(--text-primary)', marginTop: 4 }}>
                    {Math.round(metrics.precision * 100)}%
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-faint)', fontWeight: 600 }}>RECALL</div>
                  <div style={{ fontSize: '1.8rem', fontWeight: 700, color: 'var(--text-primary)', marginTop: 4 }}>
                    {Math.round(metrics.recall * 100)}%
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-faint)', fontWeight: 600 }}>F1 SCORE</div>
                  <div style={{ fontSize: '1.8rem', fontWeight: 700, color: 'var(--accent)', marginTop: 4 }}>
                    {metrics.f1_score}
                  </div>
                </div>
              </div>

              {/* Detail Metrics */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12, fontSize: '0.85rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid rgba(255,255,255,0.02)', paddingBottom: 8 }}>
                  <span style={{ color: 'var(--text-faint)' }}>True Positives (Correct Detections)</span>
                  <span style={{ color: 'var(--accent)', fontWeight: 600 }}>{metrics.true_positives} / {metrics.total_attack_replayed}</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid rgba(255,255,255,0.02)', paddingBottom: 8 }}>
                  <span style={{ color: 'var(--text-faint)' }}>False Positives (False Alarms)</span>
                  <span style={{ color: '#ff6b6b', fontWeight: 600 }}>{metrics.false_positives}</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid rgba(255,255,255,0.02)', paddingBottom: 8 }}>
                  <span style={{ color: 'var(--text-faint)' }}>True Negatives (Correctly Ignored)</span>
                  <span style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{metrics.true_negatives} / {metrics.total_baseline_replayed}</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid rgba(255,255,255,0.02)', paddingBottom: 8 }}>
                  <span style={{ color: 'var(--text-faint)' }}>False Negatives (Missed Attacks)</span>
                  <span style={{ color: '#ff6b6b', fontWeight: 600 }}>{metrics.false_negatives}</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid rgba(255,255,255,0.02)', paddingBottom: 8 }}>
                  <span style={{ color: 'var(--text-faint)' }}>False Positive Rate (FPR)</span>
                  <span style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{Math.round(metrics.false_positive_rate * 100)}%</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid rgba(255,255,255,0.02)', paddingBottom: 8 }}>
                  <span style={{ color: 'var(--text-faint)' }}>False Negative Rate (FNR)</span>
                  <span style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{Math.round(metrics.false_negative_rate * 100)}%</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', paddingBottom: 8 }}>
                  <span style={{ color: 'var(--text-faint)' }}>Avg Pipeline Processing Latency</span>
                  <span style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{metrics.avg_detection_latency_seconds} seconds</span>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
