import { useState } from 'react';
import { apiBase } from '../api/client';
import { Code, Copy, Check, Terminal, Shield, ArrowRight } from 'lucide-react';

const TABS = [
  { id: 'nodejs', label: 'Node.js', icon: '⚡' },
  { id: 'python', label: 'Python', icon: '🐍' },
  { id: 'rest', label: 'REST API', icon: '🌐' },
];

const INGEST_ORIGIN =
  apiBase ||
  (typeof window !== 'undefined' ? `${window.location.protocol}//${window.location.host}` : 'http://localhost:3000');

const buildTabContent = (origin) => ({
  nodejs: {
    title: 'Node.js SDK Integration',
    sections: [
      {
        heading: '01 // INSTALLATION',
        description: 'Install the official TrustFlow Node.js SDK via npm or yarn.',
        code: 'npm install trustflow-sdk',
      },
      {
        heading: '02 // INITIALIZE CLIENT',
        description: 'The endpoint is required — without it the SDK will POST to localhost and your events will not reach this dashboard.',
        code: `const { TrustFlow } = require('trustflow-sdk');

const tp = new TrustFlow({
  apiKey: process.env.TRUSTFLOW_API_KEY,
  endpoint: '${origin}',
});`,
      },
      {
        heading: '03 // EXPRESS MIDDLEWARE',
        description: 'Automatically analyze all incoming requests for active security threats.',
        code: `const { trustFlowMiddleware } = require('trustflow-sdk/express');

app.use(trustFlowMiddleware({
  apiKey: process.env.TRUSTFLOW_API_KEY,
  endpoint: '${origin}',
}));`,
      },
    ],
  },
  python: {
    title: 'Python SDK Integration',
    sections: [
      {
        heading: '01 // INSTALLATION',
        description: 'Install the TrustFlow Python client using pip.',
        code: 'pip install trustflow-sdk',
      },
      {
        heading: '02 // INITIALIZE CLIENT',
        description: 'Configure your credentials and target ingest endpoint.',
        code: `import os
from trustflow import TrustFlow

tp = TrustFlow(
    api_key=os.environ['TRUSTFLOW_API_KEY'],
    endpoint='${origin}',
)`,
      },
      {
        heading: '03 // FLASK / FASTAPI MIDDLEWARE',
        description: 'Wrap your WSGI/ASGI application to monitor all telemetry in real-time.',
        code: `from trustflow.middleware import TrustFlowMiddleware

app.wsgi_app = TrustFlowMiddleware(
    app.wsgi_app,
    api_key=os.environ['TRUSTFLOW_API_KEY'],
    endpoint='${origin}',
)`,
      },
    ],
  },
  rest: {
    title: 'REST API Direct Ingestion',
    sections: [
      {
        heading: '01 // ENDPOINT',
        description: 'Send JSON event payloads directly to the ingestion API endpoint.',
        code: `POST ${origin}/api/v1/ingest`,
      },
      {
        heading: '02 // HTTP HEADERS',
        description: 'Include your authentication key and JSON content header.',
        code: `X-API-Key: tf_live_your_key_here
Content-Type: application/json`,
      },
      {
        heading: '03 // REQUEST BODY FORMAT',
        description: 'Send an array of log events for automated ML & heuristic threat analysis.',
        code: `{
  "events": [
    {
      "timestamp": "2026-07-20T10:30:00Z",
      "user": "analyst@example.com",
      "ip": "192.168.1.100",
      "action": "login",
      "status": "success",
      "resource": "/api/auth"
    }
  ]
}`,
      },
      {
        heading: '04 // CURL TEST COMMAND',
        description: 'Verify your API key and network connectivity with a one-shot terminal command.',
        code: `curl -X POST '${origin}/api/v1/ingest' \\
  -H 'X-API-Key: tf_live_your_key_here' \\
  -H 'Content-Type: application/json' \\
  -d '{"events":[{"timestamp":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'","user":"test@example.com","ip":"203.0.113.42","action":"GET","status":"success","resource":"/health"}]}'`,
      },
    ],
  },
});

function CodeBlock({ code }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = code;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const KEYWORDS = [
    'const', 'require', 'import', 'from', 'new', 'process', 'os',
    'POST', 'GET', 'PUT', 'DELETE', 'PATCH',
    'pip', 'npm', 'install', 'app', 'use', 'def', 'class', 'return'
  ];

  const STRING_RE = /('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")/g;
  const COMMENT_RE = /(\/\/.*$|#.*$)/gm;

  const highlightLine = (line) => {
    const commentMatch = line.match(COMMENT_RE);
    let mainPart = line;
    let commentPart = null;
    if (commentMatch) {
      const idx = line.indexOf(commentMatch[0]);
      mainPart = line.slice(0, idx);
      commentPart = commentMatch[0];
    }

    const segments = mainPart.split(STRING_RE);
    const parts = [];

    segments.forEach((seg, i) => {
      if (seg.match(STRING_RE)) {
        parts.push(<span key={`s${i}`} style={{ color: '#F59E0B' }}>{seg}</span>);
      } else {
        const wordRe = new RegExp(`\\b(${KEYWORDS.join('|')})\\b`, 'g');
        let wLast = 0;
        let match;
        const subParts = [];
        while ((match = wordRe.exec(seg)) !== null) {
          if (match.index > wLast) {
            subParts.push(<span key={`w${i}-${wLast}`} style={{ color: '#EDE7DC' }}>{seg.slice(wLast, match.index)}</span>);
          }
          subParts.push(<span key={`w${i}-${match.index}`} style={{ color: '#60A5FA', fontWeight: 600 }}>{match[0]}</span>);
          wLast = match.index + match[0].length;
        }
        if (wLast < seg.length) {
          subParts.push(<span key={`w${i}-end`} style={{ color: '#EDE7DC' }}>{seg.slice(wLast)}</span>);
        }
        parts.push(...subParts);
      }
    });

    if (commentPart) {
      parts.push(<span key="comment" style={{ color: '#78716C', fontStyle: 'italic' }}>{commentPart}</span>);
    }

    return parts;
  };

  const lines = code.split('\n');

  return (
    <div style={{ position: 'relative', marginBottom: 20 }}>
      <div style={{
        background: '#14110F',
        border: '1px solid rgba(20, 17, 15, 0.25)',
        borderRadius: 'var(--radius-md)',
        boxShadow: 'var(--shadow-md)',
        overflow: 'hidden'
      }}>
        {/* Terminal Header */}
        <div style={{
          display: 'flex', justifyContent: 'space-between', alignItems: 'center',
          padding: '8px 16px', background: 'rgba(255, 255, 255, 0.05)',
          borderBottom: '1px solid rgba(255, 255, 255, 0.08)'
        }}>
          <div style={{ display: 'flex', gap: 6 }}>
            <span style={{ width: 8, height: 8, borderRadius: '50%', background: '#EF4444' }} />
            <span style={{ width: 8, height: 8, borderRadius: '50%', background: '#F59E0B' }} />
            <span style={{ width: 8, height: 8, borderRadius: '50%', background: '#10B981' }} />
          </div>
          <button onClick={handleCopy} style={{
            fontFamily: 'var(--font-mono)', fontSize: '0.68rem',
            padding: '4px 10px', borderRadius: 'var(--radius-sm)',
            border: '1px solid rgba(255, 255, 255, 0.2)',
            cursor: 'pointer',
            background: copied ? 'var(--accent-green)' : 'rgba(255, 255, 255, 0.1)',
            color: '#FFFFFF',
            letterSpacing: '0.08em', textTransform: 'uppercase',
            display: 'flex', alignItems: 'center', gap: 6,
            transition: 'all 0.2s ease'
          }}>
            {copied ? <Check size={12} /> : <Copy size={12} />}
            {copied ? 'Copied' : 'Copy'}
          </button>
        </div>

        {/* Code Content */}
        <pre style={{
          fontFamily: 'var(--font-mono)', fontSize: '0.82rem', lineHeight: 1.7,
          color: '#EDE7DC', padding: '16px 20px', margin: 0, overflowX: 'auto',
          whiteSpace: 'pre'
        }}>
          {lines.map((line, i) => (
            <div key={i}>{highlightLine(line)}</div>
          ))}
        </pre>
      </div>
    </div>
  );
}

export default function IntegrationGuidePage() {
  const [activeTab, setActiveTab] = useState('nodejs');
  const TAB_CONTENT = buildTabContent(INGEST_ORIGIN);
  const content = TAB_CONTENT[activeTab];
  const [endpointCopied, setEndpointCopied] = useState(false);

  const copyEndpoint = async () => {
    try { await navigator.clipboard.writeText(INGEST_ORIGIN); }
    catch { /* ignore */ }
    setEndpointCopied(true);
    setTimeout(() => setEndpointCopied(false), 2000);
  };

  return (
    <div className="page-enter" style={{ minHeight: '100vh', paddingBottom: 40 }}>
      
      {/* ── Page Header ── */}
      <div className="ed-page-head">
        <div className="ed-page-head-top">
          <div className="ed-page-head-eyebrow">§ DEVELOPER · SDK & API INTEGRATION</div>
          <div className="ed-page-head-meta">DOCS V4.2</div>
        </div>
        <h1 className="ed-page-head-title">
          Integration <em>Guide.</em>
        </h1>
        <div className="ed-page-head-dek">
          Connect your web applications, backend microservices, and custom event pipelines directly to TrustFlow's ingestion engine.
        </div>
      </div>

      {/* ── Endpoint Banner Card ── */}
      <div style={{
        marginBottom: 32,
        padding: '20px 24px',
        background: 'var(--bg-elevated)',
        border: '1px solid var(--border-mid)',
        borderRadius: 'var(--radius-lg)',
        boxShadow: 'var(--shadow-sm)',
        display: 'flex', flexDirection: 'column', gap: 12
      }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--accent)', fontWeight: 600, letterSpacing: '0.12em', textTransform: 'uppercase' }}>
            <Terminal size={14} />
            Target Ingest Endpoint
          </div>
          <button onClick={copyEndpoint} className="btn btn-ghost" style={{ fontSize: '0.75rem', padding: '4px 12px' }}>
            {endpointCopied ? <Check size={12} style={{ color: 'var(--accent-green)' }} /> : <Copy size={12} />}
            {endpointCopied ? 'Copied Endpoint' : 'Copy Endpoint'}
          </button>
        </div>

        <div style={{
          display: 'flex', alignItems: 'center', gap: 12,
          background: '#14110F', padding: '10px 16px', borderRadius: 'var(--radius-md)',
          border: '1px solid rgba(20, 17, 15, 0.3)'
        }}>
          <code style={{ fontFamily: 'var(--font-mono)', fontSize: '0.92rem', color: '#60A5FA', fontWeight: 600, letterSpacing: '0.02em', flex: 1, wordBreak: 'break-all' }}>
            {INGEST_ORIGIN}
          </code>
        </div>

        <div style={{ fontFamily: 'var(--font-body)', fontSize: '0.85rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
          Pass this URI as <strong style={{ color: 'var(--text-primary)', fontFamily: 'var(--font-mono)' }}>endpoint</strong> when instantiating the SDK. If omitted, the client SDK defaults to localhost and your security events will not reach your tenant dashboard.
        </div>
      </div>

      {/* ── Tab Switcher ── */}
      <div style={{
        display: 'flex', gap: 8, marginBottom: 28,
        borderBottom: '1px solid var(--border-mid)', paddingBottom: 12
      }}>
        {TABS.map(tab => {
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              style={{
                fontFamily: 'var(--font-body)', fontSize: '0.88rem', fontWeight: 600,
                padding: '8px 20px', cursor: 'pointer',
                borderRadius: 'var(--radius-full)',
                border: isActive ? '1px solid var(--accent)' : '1px solid var(--border-dim)',
                background: isActive ? 'var(--accent)' : 'var(--bg-glass)',
                color: isActive ? '#FFFFFF' : 'var(--text-secondary)',
                letterSpacing: '0.02em',
                transition: 'all 0.2s ease',
                display: 'flex', alignItems: 'center', gap: 8,
                boxShadow: isActive ? 'var(--shadow-glow)' : 'none'
              }}
            >
              <span>{tab.icon}</span>
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* ── Tab Content ── */}
      <div key={activeTab} className="ed-fade" style={{ animation: 'ed-fade-up 0.4s var(--ease-out) both' }}>
        <h2 style={{
          fontFamily: 'var(--font-display)', fontSize: '1.4rem', color: 'var(--text-primary)',
          marginBottom: 20, letterSpacing: '-0.01em'
        }}>
          {content.title}
        </h2>

        {content.sections.map((section, i) => (
          <div key={i} style={{ marginBottom: 32 }}>
            <div style={{
              fontFamily: 'var(--font-mono)', fontSize: '0.72rem',
              color: 'var(--accent)', letterSpacing: '0.14em', textTransform: 'uppercase',
              marginBottom: 6, fontWeight: 600
            }}>
              {section.heading}
            </div>
            {section.description && (
              <div style={{
                fontFamily: 'var(--font-body)', fontSize: '0.9rem',
                color: 'var(--text-secondary)', marginBottom: 12, lineHeight: 1.6
              }}>
                {section.description}
              </div>
            )}
            <CodeBlock code={section.code} />
          </div>
        ))}
      </div>

      {/* ── Footer Note ── */}
      <div style={{
        marginTop: 36, padding: '20px 24px',
        background: 'var(--bg-elevated)', border: '1px solid var(--border-mid)',
        borderRadius: 'var(--radius-lg)', boxShadow: 'var(--shadow-sm)',
        display: 'flex', alignItems: 'flex-start', gap: 16
      }}>
        <Shield size={20} style={{ color: 'var(--accent)', flexShrink: 0, marginTop: 2 }} />
        <div style={{ fontFamily: 'var(--font-body)', fontSize: '0.88rem', color: 'var(--text-secondary)', lineHeight: 1.6 }}>
          <strong style={{ color: 'var(--text-primary)', fontFamily: 'var(--font-mono)', letterSpacing: '0.05em' }}>AUTHENTICATION REQUIREMENT:</strong> You need a valid API key to authenticate telemetry ingest requests. Generate one from the <strong style={{ color: 'var(--accent)' }}>API Keys</strong> page. Live production keys use the format <code style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent-warm)', background: 'rgba(194, 65, 12, 0.1)', padding: '2px 6px', borderRadius: 4 }}>tf_live_*</code>, while sandbox test keys use <code style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent-warm)', background: 'rgba(194, 65, 12, 0.1)', padding: '2px 6px', borderRadius: 4 }}>tp_test_*</code>.
        </div>
      </div>

    </div>
  );
}
