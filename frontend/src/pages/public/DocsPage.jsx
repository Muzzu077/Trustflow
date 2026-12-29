import React, { useState, useMemo } from 'react';
import { 
  Book, Zap, Package, Server, ShieldCheck, HelpCircle, Code, Rocket, 
  Search, Copy, CheckCircle2, ChevronRight, Terminal, ExternalLink, Filter
} from 'lucide-react';
import PublicLayout from './PublicLayout';

const SECTIONS = [
  {
    id: 'getting-started',
    icon: Rocket,
    title: 'Getting Started',
    category: 'Setup',
    summary: 'Spin up the full TrustFlow stack in three commands with Docker Compose.',
    body: (
      <>
        <p>Spin up the full TrustFlow SOC stack in three simple commands:</p>
        <div style={{ background: '#1C1917', padding: '1.25rem', borderRadius: 8, margin: '1rem 0' }}>
          <pre style={{ margin: 0, padding: 0, background: 'transparent' }}><code>{`git clone https://github.com/Muzzu077/Trustflow.git
cd Trustflow
cp .env.example .env      # Set POSTGRES_PASSWORD + JWT_SECRET_KEY + REDIS_PASSWORD
docker compose up -d`}</code></pre>
        </div>
        <p>Bootstrap your primary administrator account:</p>
        <div style={{ background: '#1C1917', padding: '1.25rem', borderRadius: 8, margin: '1rem 0' }}>
          <pre style={{ margin: 0, padding: 0, background: 'transparent' }}><code>{`docker compose exec api python -m src.bootstrap_admin --email admin@example.com`}</code></pre>
        </div>
        <p>Log into your Command Deck at <code>http://localhost:3000</code> or <code>http://localhost:8000/docs</code>.</p>
      </>
    ),
  },
  {
    id: 'sdk',
    icon: Package,
    title: 'SDK & Ingest Integration',
    category: 'SDKs',
    summary: 'Ship security events from Node.js, Python, or raw cURL HTTP endpoints.',
    body: (
      <SdkSnippetTab />
    ),
  },
  {
    id: 'deployment',
    icon: Server,
    title: 'Production Deployment',
    category: 'Ops',
    summary: 'Deploy on Dokploy, Coolify, VPS, or Kubernetes with SSL.',
    body: (
      <>
        <p>TrustFlow is packaged as lightweight OCI containers ready for any host:</p>
        <ul>
          <li><strong>Dokploy / Coolify:</strong> One-click deployment with automatic Let's Encrypt SSL certificates.</li>
          <li><strong>Plain VPS (Hetzner / DigitalOcean):</strong> 4 vCPU, 8 GB RAM handles up to 5,000,000 events/day.</li>
          <li><strong>Docker Compose:</strong> Production configuration provided in <code>docker-compose.yml</code>.</li>
        </ul>
      </>
    ),
  },
  {
    id: 'api',
    icon: Code,
    title: 'REST API & WebSockets',
    category: 'API',
    summary: 'Interactive OpenAPI docs, ingest endpoints, and WebSocket live feeds.',
    body: (
      <>
        <p>Interactive Swagger API Explorer is served by the FastAPI backend at <code>/docs</code> (OpenAPI schema: <code>/openapi.json</code>). Public web documentation lives at <a href="/docs">/docs</a>.</p>
        <table className="pub-table">
          <thead>
            <tr><th>Method &amp; Path</th><th>Description</th><th>Auth Required</th></tr>
          </thead>
          <tbody>
            <tr>
              <td><code>POST /api/v1/ingest</code></td>
              <td>SDK Event Ingest (batch or single)</td>
              <td><code>X-API-Key</code></td>
            </tr>
            <tr>
              <td><code>POST /api/auth/login</code></td>
              <td>JWT Authentication &amp; Session Tokens</td>
              <td>None</td>
            </tr>
            <tr>
              <td><code>GET /api/incidents</code></td>
              <td>Fetch Tenant Incidents</td>
              <td>Bearer JWT</td>
            </tr>
            <tr>
              <td><code>WS /ws/live-feed</code></td>
              <td>Real-Time SOC Event Telemetry Stream</td>
              <td>Query Token</td>
            </tr>
          </tbody>
        </table>
      </>
    ),
  },
  {
    id: 'rules',
    icon: ShieldCheck,
    title: 'YAML Detection Rules',
    category: 'Engine',
    summary: 'Custom YAML detection signatures with MITRE ATT&CK mapping.',
    body: (
      <>
        <p>Detection signatures live in <code>src/detection_engine/rules/*.yaml</code> and are hot-reloaded automatically on disk edit:</p>
        <div style={{ background: '#1C1917', padding: '1.25rem', borderRadius: 8, margin: '1rem 0' }}>
          <pre style={{ margin: 0, padding: 0, background: 'transparent' }}><code>{`id: sql_injection_basic
name: Basic SQL Injection Attack
severity: high
mitre:
  tactic: initial-access
  technique: T1190
conditions:
  - field: action
    operator: regex
    patterns:
      - "UNION\\\\s+SELECT"
      - "'\\\\s+OR\\\\s+'1'='1"
risk_score: 85`}</code></pre>
        </div>
      </>
    ),
  },
  {
    id: 'integrations',
    icon: Zap,
    title: 'Integrations & Webhooks',
    category: 'Integrations',
    summary: 'Alert dispatch over Telegram, Slack, Webhooks, and SIEM forwarders.',
    body: (
      <div className="pub-grid">
        <div className="pub-card">
          <h4>Telegram &amp; Slack</h4>
          <p style={{ fontSize: '0.85rem' }}>Instant push notifications with inline remediation actions for SOC analysts.</p>
        </div>
        <div className="pub-card">
          <h4>Splunk &amp; Datadog HEC</h4>
          <p style={{ fontSize: '0.85rem' }}>HTTP Event Collector streaming raw events downstream for long-term retention.</p>
        </div>
      </div>
    ),
  },
  {
    id: 'faq',
    icon: HelpCircle,
    title: 'Pricing & Licensing FAQ',
    category: 'FAQ',
    summary: 'Common questions regarding event volume caps, assets, and self-hosting.',
    body: (
      <FaqAccordion />
    ),
  }
];

function SdkSnippetTab() {
  const [lang, setLang] = useState('node');
  const [copied, setCopied] = useState(false);

  const snippets = {
    node: `const { TrustFlow } = require('trustflow-sdk');

const tf = new TrustFlow({
  apiKey: process.env.TRUSTFLOW_API_KEY,
  endpoint: 'https://your-trustflow-instance.com'
});

// Middleware for Express
app.use(tf.expressMiddleware());`,
    python: `from trustflow import TrustFlow

tf = TrustFlow(
    api_key=os.environ["TRUSTFLOW_API_KEY"],
    endpoint="https://your-trustflow-instance.com"
)

# Manual log event
tf.log(user="alice", ip="1.2.3.4", action="GET /admin", status=403)`,
    curl: `curl -X POST https://your-trustflow-instance.com/api/v1/ingest \\
  -H "X-API-Key: tf_live_xyz123" \\
  -H "Content-Type: application/json" \\
  -d '{
    "events": [
      {"user": "alice", "ip": "1.2.3.4", "action": "POST /login", "status": 200}
    ]
  }'`
  };

  const handleCopy = () => {
    navigator.clipboard.writeText(snippets[lang]);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
        <div style={{ display: 'flex', gap: 6 }}>
          {['node', 'python', 'curl'].map(l => (
            <button
              key={l}
              onClick={() => setLang(l)}
              style={{
                padding: '4px 12px', borderRadius: 6, fontSize: '0.8rem',
                fontFamily: 'var(--lp-font-mono)', border: 'none', cursor: 'pointer',
                background: lang === l ? 'var(--lp-accent)' : 'rgba(28,25,23,0.06)',
                color: lang === l ? '#fff' : 'var(--lp-text-primary)'
              }}
            >
              {l === 'node' ? 'Node.js' : l === 'python' ? 'Python' : 'cURL HTTP'}
            </button>
          ))}
        </div>
        <button 
          onClick={handleCopy}
          style={{ background: 'none', border: 'none', color: copied ? '#059669' : 'var(--lp-text-muted)', cursor: 'pointer', fontSize: '0.8rem', display: 'flex', alignItems: 'center', gap: 4 }}
        >
          {copied ? <CheckCircle2 size={14} /> : <Copy size={14} />}
          {copied ? 'Copied' : 'Copy Code'}
        </button>
      </div>

      <div style={{ background: '#1C1917', padding: '1.25rem', borderRadius: 8 }}>
        <pre style={{ margin: 0, padding: 0, background: 'transparent' }}>
          <code>{snippets[lang]}</code>
        </pre>
      </div>
    </div>
  );
}

function FaqAccordion() {
  const [openIdx, setOpenIdx] = useState(0);

  const faqs = [
    { q: 'What counts as an ingested event?', a: 'One HTTP request captured by an SDK or one JSON event pushed to /api/v1/ingest. Deduplicated automatically.' },
    { q: 'Are there limits on the self-hosted Community edition?', a: 'Community is completely uncapped by license. Practical hardware limit on 4 vCPU is ~50M events/month.' },
    { q: 'Can I write custom detection rules?', a: 'Yes! Custom rules can be written in standard YAML and saved directly in src/detection_engine/rules/.' }
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      {faqs.map((f, idx) => (
        <div 
          key={idx} 
          className="pub-card" 
          style={{ margin: 0, padding: '1.2rem', cursor: 'pointer' }}
          onClick={() => setOpenIdx(openIdx === idx ? -1 : idx)}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontWeight: 600 }}>
            <span>{f.q}</span>
            <span>{openIdx === idx ? '−' : '+'}</span>
          </div>
          {openIdx === idx && (
            <div style={{ marginTop: 8, fontSize: '0.9rem', color: 'var(--lp-text-muted)', borderTop: '1px solid var(--lp-border-light)', paddingTop: 8 }}>
              {f.a}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

export default function DocsPage() {
  const [activeId, setActiveId] = useState(SECTIONS[0].id);
  const [search, setSearch] = useState('');

  const filteredSections = useMemo(() => {
    if (!search.trim()) return SECTIONS;
    const q = search.toLowerCase();
    return SECTIONS.filter(s => s.title.toLowerCase().includes(q) || s.summary.toLowerCase().includes(q) || s.category.toLowerCase().includes(q));
  }, [search]);

  const current = SECTIONS.find((s) => s.id === activeId) || SECTIONS[0];

  return (
    <PublicLayout
      eyebrow="Documentation &amp; Guides"
      title="TrustFlow Technical Documentation"
      subtitle="Complete integration guides, SDK snippets, REST API endpoints, and custom detection engine rules."
    >
      {/* ── Instant Docs Search Filter Bar ──────────────────────────── */}
      <div style={{
        position: 'relative', marginBottom: '2rem', background: 'var(--lp-bg-card)',
        backdropFilter: 'blur(16px)', borderRadius: 'var(--lp-radius)',
        border: '1px solid var(--lp-border-light)', padding: '6px 16px',
        display: 'flex', alignItems: 'center', gap: 10
      }}>
        <Search size={18} style={{ color: 'var(--lp-text-muted)' }} />
        <input 
          type="text"
          placeholder="Filter documentation topics (e.g., SDK, Docker, YAML, API)..."
          value={search}
          onChange={e => setSearch(e.target.value)}
          style={{
            flex: 1, background: 'transparent', border: 'none', outline: 'none',
            fontFamily: 'var(--lp-font-body)', fontSize: '0.95rem', color: 'var(--lp-text-primary)',
            padding: '8px 0'
          }}
        />
        {search && (
          <button onClick={() => setSearch('')} style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--lp-text-muted)' }}>
            Clear
          </button>
        )}
      </div>

      {/* ── Docs Layout Grid ────────────────────────────────────────── */}
      <div style={{
        display: 'grid', gridTemplateColumns: 'minmax(220px, 260px) 1fr',
        gap: '2.5rem', alignItems: 'flex-start',
      }} className="docs-layout">
        
        {/* Sidebar */}
        <aside style={{
          position: 'sticky', top: 100,
          background: 'var(--lp-bg-card)', backdropFilter: 'blur(16px)',
          border: '1px solid var(--lp-border-light)', borderRadius: 'var(--lp-radius)',
          padding: '1.25rem',
        }}>
          <div style={{ fontSize: '0.75rem', fontFamily: 'var(--lp-font-mono)', textTransform: 'uppercase', color: 'var(--lp-text-muted)', marginBottom: 10 }}>
            Documentation Index
          </div>
          <nav style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            {filteredSections.map((s) => {
              const Icon = s.icon;
              return (
                <button
                  key={s.id}
                  onClick={() => setActiveId(s.id)}
                  style={{
                    display: 'flex', alignItems: 'center', gap: 10,
                    width: '100%', textAlign: 'left',
                    background: activeId === s.id ? 'rgba(74, 93, 79, 0.12)' : 'transparent',
                    color: activeId === s.id ? 'var(--lp-text-primary)' : 'var(--lp-text-secondary)',
                    border: activeId === s.id ? '1px solid var(--lp-accent)' : '1px solid transparent',
                    padding: '0.6rem 0.75rem', borderRadius: 8,
                    fontFamily: 'var(--lp-font-body)', fontSize: '0.88rem',
                    fontWeight: activeId === s.id ? 600 : 500,
                    cursor: 'pointer', transition: 'all 0.2s',
                  }}
                >
                  <Icon size={16} style={{ color: activeId === s.id ? 'var(--lp-accent)' : 'var(--lp-text-muted)' }} />
                  <span>{s.title}</span>
                </button>
              );
            })}
          </nav>
        </aside>

        {/* Main Section Content */}
        <section>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: '1.25rem' }}>
            <div style={{
              width: 40, height: 40, borderRadius: 10, background: 'rgba(74,93,79,0.1)',
              color: 'var(--lp-accent)', display: 'flex', alignItems: 'center', justifyContent: 'center'
            }}>
              {React.createElement(current.icon, { size: 20 })}
            </div>
            <div>
              <h2 style={{ margin: 0, fontSize: '1.6rem' }}>{current.title}</h2>
              <div style={{ fontSize: '0.82rem', color: 'var(--lp-text-muted)', fontFamily: 'var(--lp-font-mono)' }}>
                Category: {current.category}
              </div>
            </div>
          </div>

          <div style={{ lineHeight: 1.7, color: 'var(--lp-text-secondary)' }}>
            {current.body}
          </div>
        </section>
      </div>

      <style>{`
        @media (max-width: 700px) {
          .docs-layout { grid-template-columns: 1fr !important; }
          .docs-layout aside { position: static !important; }
        }
      `}</style>
    </PublicLayout>
  );
}
