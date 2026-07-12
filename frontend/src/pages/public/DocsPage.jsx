import React, { useState } from 'react';
import { Book, Zap, Package, Server, ShieldCheck, HelpCircle, Code, Rocket } from 'lucide-react';
import PublicLayout from './PublicLayout';

const sections = [
  {
    id: 'getting-started',
    icon: Rocket,
    title: 'Getting Started',
    body: (
      <>
        <p>Spin up the full TrustFlow stack in three commands:</p>
        <pre><code>{`git clone https://github.com/Muzzu077/Threat-Detection-and-Risk-Scoring.git
cd Threat-Detection-and-Risk-Scoring
cp .env.example .env      # then set POSTGRES_PASSWORD + JWT_SECRET_KEY
docker compose up -d`}</code></pre>
        <p>Bootstrap the first admin account:</p>
        <pre><code>{`docker compose exec api python -m src.bootstrap_admin --email you@example.com`}</code></pre>
        <p>Then log in at <code>http://localhost</code>. Detailed guide in the repository <code>README.md</code>.</p>
      </>
    ),
  },
  {
    id: 'sdk',
    icon: Package,
    title: 'SDK Integration',
    body: (
      <>
        <p>Ship events from your application using our Node or Python SDKs.</p>
        <h3>Node (Express)</h3>
        <pre><code>{`const { trustFlowMiddleware } = require('@trustflow/node');

app.use(trustFlowMiddleware({
  apiKey:   process.env.TRUSTFLOW_API_KEY,
  endpoint: 'https://your-trustflow.example.com',
}));`}</code></pre>
        <h3>Python</h3>
        <pre><code>{`from trustflow import TrustFlow

tf = TrustFlow(api_key=os.environ['TRUSTFLOW_API_KEY'],
               endpoint='https://your-trustflow.example.com')

tf.log(user='alice', ip='1.2.3.4', action='GET /admin', status=403)`}</code></pre>
        <h3>Raw HTTP</h3>
        <pre><code>{`curl -X POST https://your-trustflow.example.com/api/v1/ingest \\
  -H "X-API-Key: tf_live_..." \\
  -H "Content-Type: application/json" \\
  -d '{"events":[{"user":"alice","ip":"1.2.3.4","action":"GET /admin","status":403}]}'`}</code></pre>
      </>
    ),
  },
  {
    id: 'deployment',
    icon: Server,
    title: 'Deployment',
    body: (
      <>
        <p>Any platform that runs Docker Compose can host TrustFlow. We recommend:</p>
        <ul>
          <li><strong>Dokploy / Coolify</strong> — one-click, managed SSL via Let's Encrypt.</li>
          <li><strong>Plain VPS</strong> — 4 vCPU, 8 GB RAM handles ~5M events/day.</li>
          <li><strong>Kubernetes</strong> — Helm chart on the roadmap (see <a href="/roadmap">/roadmap</a>).</li>
        </ul>
        <p>Full step-by-step in the repository <code>README.md</code> under "Deployment".</p>
      </>
    ),
  },
  {
    id: 'api',
    icon: Code,
    title: 'API Reference',
    body: (
      <>
        <p>Interactive Swagger UI: <a href="/api/v1/docs" target="_blank" rel="noopener noreferrer">/api/v1/docs</a>. Highlights:</p>
        <ul>
          <li><code>POST /api/v1/ingest</code> — SDK entry point. Requires <code>X-API-Key</code>.</li>
          <li><code>POST /api/auth/login</code> — JWT login. Returns <code>access_token</code> + <code>refresh_token</code>.</li>
          <li><code>GET /api/incidents</code> — Paginated tenant-scoped incidents.</li>
          <li><code>WS /ws/live-feed</code> — Real-time WebSocket event stream.</li>
        </ul>
        <p>Legacy <code>/api/*</code> paths remain supported. Prefer <code>/api/v1/*</code> for new integrations.</p>
      </>
    ),
  },
  {
    id: 'rules',
    icon: ShieldCheck,
    title: 'Detection Rules',
    body: (
      <>
        <p>Rules live in <code>src/detection_engine/rules/*.yaml</code> and are hot-reloaded on file change. Minimal example:</p>
        <pre><code>{`id: sql_injection_basic
name: Basic SQL Injection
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
risk_score: 78`}</code></pre>
        <p>17 rules ship out-of-the-box covering SQL injection, XSS, brute-force, credential stuffing, EDR (Mimikatz, encoded PowerShell, ransomware), and more.</p>
      </>
    ),
  },
  {
    id: 'integrations',
    icon: Zap,
    title: 'Integrations',
    body: (
      <>
        <p>Alert channels: Telegram, WhatsApp (Twilio), Slack, Email (SMTP), generic webhook.</p>
        <p>SIEM forwarders: Splunk HEC, Elasticsearch, Datadog, generic CEF webhook.</p>
        <p>Threat intel: AbuseIPDB, AlienVault OTX, VirusTotal, STIX/TAXII feeds.</p>
        <p>Streaming (opt-in): Kafka producer for downstream analytics. Neo4j for large-scale attack graphs.</p>
      </>
    ),
  },
  {
    id: 'pricing-faq',
    icon: HelpCircle,
    title: 'Pricing FAQ',
    body: (
      <>
        <h3>What counts as an event?</h3>
        <p>One HTTP request captured by the SDK, or one row in a batch pushed to <code>/api/v1/ingest</code>. Duplicate events (same IP, action, path within 1s) are deduplicated at ingest and don't count.</p>

        <h3>What counts as an asset?</h3>
        <p>An entry in the Assets table — a host, endpoint, container, or workload you're monitoring. Assets are billed per-month at the highest count seen in that month.</p>

        <h3>How does billing work?</h3>
        <p>Monthly or annual, invoiced in advance via Stripe. Overages beyond your plan's event cap are billed at $0.20 per 100K additional events.</p>

        <h3>Are there limits on the Community edition?</h3>
        <p>Community is uncapped by license, but the built-in in-memory queue has ~1M events/month practical limits without Kafka. For higher throughput either enable Kafka (opt-in) or move to Professional.</p>

        <h3>Can I self-host and still get support?</h3>
        <p>Community is community-supported (GitHub Discussions). Professional includes email + Slack support with 24h SLA even on self-hosted deployments — we help you operate the software, we just don't operate it for you.</p>
      </>
    ),
  },
];

export default function DocsPage() {
  const [active, setActive] = useState(sections[0].id);
  const current = sections.find((s) => s.id === active) || sections[0];

  return (
    <PublicLayout
      eyebrow="Documentation"
      title="Docs"
      subtitle="Getting Started · SDK · Deployment · API · Detection Rules · Integrations · Pricing FAQ"
    >
      <div style={{
        display: 'grid',
        gridTemplateColumns: 'minmax(220px, 260px) 1fr',
        gap: '2.5rem',
        alignItems: 'flex-start',
      }} className="docs-layout">
        {/* Sidebar */}
        <aside style={{
          position: 'sticky',
          top: 100,
          background: 'var(--lp-bg-card)',
          backdropFilter: 'blur(16px)',
          border: '1px solid var(--lp-border-light)',
          borderRadius: 'var(--lp-radius)',
          padding: '1.25rem',
        }}>
          <nav>
            {sections.map((s) => (
              <button
                key={s.id}
                onClick={() => setActive(s.id)}
                style={{
                  display: 'flex', alignItems: 'center', gap: 10,
                  width: '100%', textAlign: 'left',
                  background: active === s.id ? 'rgba(74, 93, 79, 0.1)' : 'transparent',
                  color: active === s.id ? 'var(--lp-text-primary)' : 'var(--lp-text-secondary)',
                  border: 'none',
                  padding: '0.6rem 0.75rem',
                  borderRadius: 8,
                  fontFamily: 'var(--lp-font-body)',
                  fontSize: '0.9rem',
                  fontWeight: active === s.id ? 600 : 500,
                  cursor: 'pointer',
                  transition: 'all 0.2s',
                }}
              >
                <s.icon size={16} style={{ color: 'var(--lp-accent)' }} />
                {s.title}
              </button>
            ))}
          </nav>
        </aside>

        {/* Content */}
        <section>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: '1.5rem' }}>
            <current.icon size={22} style={{ color: 'var(--lp-accent)' }} />
            <h2 style={{ margin: 0 }}>{current.title}</h2>
          </div>
          {current.body}
        </section>
      </div>

      <style>{`
        @media (max-width: 700px) {
          .docs-layout {
            grid-template-columns: 1fr !important;
          }
          .docs-layout aside {
            position: static !important;
          }
        }
      `}</style>
    </PublicLayout>
  );
}
