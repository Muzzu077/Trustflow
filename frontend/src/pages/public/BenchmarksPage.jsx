import React, { useState } from 'react';
import { Copy, CheckCircle2, Info } from 'lucide-react';
import PublicLayout from './PublicLayout';

const LAYERS = [
  {
    tier: 'Tier 1',
    name: 'Deterministic Rules & Threat Intel',
    detail: '20 hot-reloadable YAML detection signatures covering SQLi, XSS, SSRF, command injection, brute force, directory traversal, and EDR behaviors, paired with Redis-cached threat intelligence lookups.',
    status: 'Active',
  },
  {
    tier: 'Tier 2',
    name: 'Per-Tenant Behavioral Baselines (UEBA)',
    detail: 'Statistical z-score tracking scoped per tenant and user for login hours, request rates, and failure ratios. Flags anomalous deviations without claiming synthetic lab precision.',
    status: 'Active',
  },
  {
    tier: 'Tier 3',
    name: 'Asynchronous AI Triage (Roadmap — M5)',
    detail: 'Zero-Data-Retention Cloud LLM triage running asynchronously on high-risk flagged incidents only — never blocking the ingest path and never using free-tier public training endpoints.',
    status: 'In Rollout',
  },
];

export default function BenchmarksPage() {
  const [copiedCmd, setCopiedCmd] = useState(false);

  const testCommand = `hey -n 5000 -c 25 -m POST -H "X-API-Key: <YOUR_KEY>" -H "Content-Type: application/json" -d '{"events":[{"user":"alice","ip":"203.0.113.10","action":"GET /api/orders"}]}' http://localhost:8000/api/v1/ingest`;

  const handleCopy = () => {
    navigator.clipboard.writeText(testCommand);
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 2000);
  };

  return (
    <PublicLayout
      eyebrow="Evaluation & Transparency"
      title="Detection Architecture & Benchmarks"
      subtitle="We retired synthetic 100% precision/recall claims. Real benchmark numbers will be published here once measured on independent public corpora."
    >
      <div className="pub-callout" style={{ marginTop: 0, display: 'flex', alignItems: 'flex-start', gap: 10 }}>
        <Info size={18} style={{ flexShrink: 0, marginTop: 2 }} />
        <div>
          <strong>Honesty Notice.</strong> Earlier prototype builds shipped synthetic training CSVs and
          linear load estimators that did not reflect real-world SOC performance. Those figures have been
          removed. TrustFlow evaluates its 3-tier hybrid pipeline honestly using reproducible local replay
          and real tenant feedback loops.
        </div>
      </div>

      <h2>3-Tier Hybrid Detection Architecture</h2>
      <table className="pub-table">
        <thead>
          <tr>
            <th style={{ width: 90 }}>Layer</th>
            <th style={{ width: 260 }}>Component</th>
            <th>How It Works</th>
            <th style={{ width: 110 }}>Status</th>
          </tr>
        </thead>
        <tbody>
          {LAYERS.map(layer => (
            <tr key={layer.tier}>
              <td style={{ fontFamily: 'var(--lp-font-mono)', fontWeight: 600 }}>{layer.tier}</td>
              <td style={{ fontWeight: 600 }}>{layer.name}</td>
              <td style={{ fontSize: '0.9rem', color: 'var(--lp-text-secondary)' }}>{layer.detail}</td>
              <td>
                <span className={`pub-status-pill ${layer.status === 'Active' ? 'ok' : 'warn'}`} style={{ fontSize: '0.7rem', padding: '2px 8px' }}>
                  {layer.status}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      <h2>Reproduce Throughput on Your Hardware</h2>
      <p>
        Measure ingest throughput directly against your own deployment using <code>hey</code> and an
        application-scoped API key:
      </p>

      <div style={{
        background: '#1C1917', borderRadius: 'var(--lp-radius)', padding: '1.25rem',
        border: '1px solid var(--lp-border)', position: 'relative',
      }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
          <span style={{ color: '#78716C', fontSize: '0.75rem', fontFamily: 'var(--lp-font-mono)' }}>
            bash — local ingest benchmark
          </span>
          <button
            onClick={handleCopy}
            style={{
              background: 'none', border: 'none', color: copiedCmd ? '#059669' : '#A8A29E',
              cursor: 'pointer', fontSize: '0.8rem', display: 'flex', alignItems: 'center', gap: 4,
            }}
          >
            {copiedCmd ? <CheckCircle2 size={14} /> : <Copy size={14} />}
            {copiedCmd ? 'Copied' : 'Copy Command'}
          </button>
        </div>
        <pre style={{ margin: 0, padding: 0, boxShadow: 'none', background: 'transparent', overflowX: 'auto' }}>
          <code>{testCommand}</code>
        </pre>
      </div>

      <h2>Published Metric Policy</h2>
      <ul>
        <li>No self-graded synthetic datasets cited as production accuracy.</li>
        <li>Detection evaluations report exact rule count (<strong>20 YAML rules</strong>), dataset provenance, and false-positive rate.</li>
        <li>Latency and throughput tables will list exact instance specs, concurrency, and raw command output.</li>
      </ul>
    </PublicLayout>
  );
}
