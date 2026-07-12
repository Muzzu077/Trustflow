import React, { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  motion, useScroll, useTransform, useMotionValue, useSpring, useInView,
} from 'framer-motion';
import {
  Shield, ArrowRight, ArrowUpRight, Github, Twitter, Check, Sparkles,
  Cpu, Zap, Radar, Fingerprint, BarChart3, FileSearch, Workflow, Lock,
  ExternalLink, Terminal,
} from 'lucide-react';

import '../design/editorial.css';
import './LandingPage.css';

import CustomCursor    from '../design/CustomCursor';
import ScrollProgress  from '../design/ScrollProgress';
import WireTicker      from '../design/WireTicker';
import KineticStatement from '../design/KineticStatement';
import MagneticButton  from '../design/MagneticButton';

const GITHUB_URL = 'https://github.com/Muzzu077/Threat-Detection-and-Risk-Scoring';

/* ═══════════════════════════════════════════════════════════════════════
   Reveal — scroll-triggered fade-in with staggered children support
   ═══════════════════════════════════════════════════════════════════════ */
const Reveal = ({ children, delay = 0, y = 32, className = '' }) => (
  <motion.div
    initial={{ opacity: 0, y }}
    whileInView={{ opacity: 1, y: 0 }}
    viewport={{ once: true, margin: '-80px' }}
    transition={{ duration: 0.9, delay, ease: [0.22, 1, 0.36, 1] }}
    className={className}
  >
    {children}
  </motion.div>
);

/* ═══════════════════════════════════════════════════════════════════════
   Split-flap counter — for stats. Uses framer-motion to animate a number.
   ═══════════════════════════════════════════════════════════════════════ */
function AnimatedNumber({ value, decimals = 0 }) {
  const ref = useRef(null);
  const inView = useInView(ref, { once: true, margin: '-30% 0px -30% 0px' });
  const [display, setDisplay] = useState(0);

  useEffect(() => {
    if (!inView) return;
    const target = Number(value);
    if (Number.isNaN(target)) { setDisplay(value); return; }
    let raf;
    const t0 = performance.now();
    const dur = 1400;
    const step = (t) => {
      const p = Math.min(1, (t - t0) / dur);
      // easeOutExpo
      const eased = p === 1 ? 1 : 1 - Math.pow(2, -10 * p);
      setDisplay(target * eased);
      if (p < 1) raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [inView, value]);

  const formatted = typeof display === 'number'
    ? display.toLocaleString(undefined, {
        minimumFractionDigits: decimals,
        maximumFractionDigits: decimals,
      })
    : display;

  return <span ref={ref}>{formatted}</span>;
}

/* ═══════════════════════════════════════════════════════════════════════
   Masthead / Navigation
   ═══════════════════════════════════════════════════════════════════════ */
function Masthead() {
  const navigate = useNavigate();
  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 24);
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  return (
    <header className={`ed-masthead ${scrolled ? 'compact' : ''}`}>
      <div className="ed-masthead-line ed-mono">
        <span>VOL. I</span>
        <span>ISSUE 07 · 2026</span>
        <span>MULTI-TENANT · MIT LICENSED</span>
        <span className="live-dot"><span />LIVE</span>
      </div>

      <nav className="ed-nav">
        <div
          className="ed-nav-brand"
          data-cursor="hover"
          data-cursor-label="HOME"
          onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
          role="button"
          tabIndex={0}
        >
          <div className="ed-nav-brand-mark"><Shield size={16} /></div>
          <div className="ed-nav-brand-name ed-hed">TrustFlow</div>
        </div>

        <ul className="ed-nav-links">
          {[
            { n: '01', label: 'Features',   href: '#features' },
            { n: '02', label: 'Process',    href: '#process'  },
            { n: '03', label: 'Signature',  href: '#signature'},
            { n: '04', label: 'Pricing',    href: '#pricing'  },
            { n: '05', label: 'Contact',    href: '#contact'  },
          ].map((l) => (
            <li key={l.label}>
              <a href={l.href} data-cursor="hover">
                <span className="ed-mono">{l.n}</span>
                <span>{l.label}</span>
              </a>
            </li>
          ))}
        </ul>

        <div className="ed-nav-actions">
          <button className="ed-btn ed-btn-ghost" onClick={() => navigate('/login')} data-cursor="hover">
            Log In
          </button>
          <MagneticButton
            className="ed-btn ed-btn-primary"
            data-cursor-label="ENLIST"
            onClick={() => navigate('/register')}
          >
            Get Started <ArrowRight size={14} />
          </MagneticButton>
        </div>
      </nav>
    </header>
  );
}

/* ═══════════════════════════════════════════════════════════════════════
   Hero — editorial front page
   ═══════════════════════════════════════════════════════════════════════ */
function Hero() {
  const navigate = useNavigate();
  const heroRef = useRef(null);

  const { scrollYProgress } = useScroll({
    target: heroRef,
    offset: ['start start', 'end start'],
  });
  const y     = useTransform(scrollYProgress, [0, 1], [0, 120]);
  const scale = useTransform(scrollYProgress, [0, 1], [1, 0.94]);
  const opac  = useTransform(scrollYProgress, [0, 0.9], [1, 0]);

  return (
    <section ref={heroRef} className="ed-hero">
      <div className="ed-hero-metabar">
        <div className="ed-mono">§ FRONT · SECURITY OPERATIONS</div>
        <div className="ed-mono">EDITION · 2026·07·02</div>
      </div>

      <hr className="ed-rule-double" />

      <motion.div className="ed-hero-body" style={{ y, scale, opacity: opac }}>
        <div className="ed-hero-left">
          <div className="ed-hero-side ed-mono">
            <div>ORIGIN</div>
            <div className="ed-hero-side-val">Open Source · MIT</div>
            <div className="ed-hero-side-sep" />
            <div>STACK</div>
            <div className="ed-hero-side-val">FastAPI · React 19 · Postgres 16 · Redis 7</div>
            <div className="ed-hero-side-sep" />
            <div>SHIPS AS</div>
            <div className="ed-hero-side-val">Docker Compose · Dokploy · Kubernetes (Q4)</div>
          </div>
        </div>

        <div className="ed-hero-center">
          <Reveal>
            <h1 className="ed-display ed-hero-head">
              Secure your <br />
              infrastructure <br />
              <em>at the speed <br /> of thought.</em>
            </h1>
          </Reveal>

          <Reveal delay={0.15}>
            <p className="ed-hero-dek ed-dek">
              An open-source, multi-tenant SOC platform. Hybrid signature +
              statistical UEBA + Isolation Forest anomaly detection, MITRE ATT&amp;CK
              mapping, SOAR playbooks, and SOC 2 / ISO 27001 evidence — one
              deployable Docker stack, zero licensing tax.
            </p>
          </Reveal>

          <Reveal delay={0.28}>
            <div className="ed-hero-actions">
              <MagneticButton
                className="ed-btn ed-btn-primary ed-btn-lg"
                data-cursor-label="DEPLOY"
                onClick={() => navigate('/register')}
              >
                Start Deploying <ArrowRight size={16} />
              </MagneticButton>
              <button
                className="ed-btn ed-btn-outline ed-btn-lg"
                data-cursor="hover"
                data-cursor-label="READ ON"
                onClick={() => document.getElementById('features')?.scrollIntoView({ behavior: 'smooth' })}
              >
                <Terminal size={14} /> Explore the Stack
              </button>
            </div>
          </Reveal>
        </div>

        <div className="ed-hero-right">
          <div className="ed-hero-byline ed-mono">
            <div>FILED FROM</div>
            <div className="ed-hero-side-val">Localhost · Everywhere</div>
            <div className="ed-hero-side-sep" />
            <div>MEASURED</div>
            <div className="ed-hero-side-val">
              <AnimatedNumber value={68} />ms end-to-end<br />
              <AnimatedNumber value={20} /> hot-reload rules<br />
              <AnimatedNumber value={15} /> attack classes
            </div>
            <div className="ed-hero-side-sep" />
            <div>NOT CLAIMED</div>
            <div className="ed-hero-side-val" style={{ fontStyle: 'italic', color: 'var(--ed-ink-faint)' }}>
              No 99.99% SLA. No Fortune 500 logos. See <a href="/benchmarks">/benchmarks</a>.
            </div>
          </div>
        </div>
      </motion.div>

      <div className="ed-hero-scrollhint ed-mono">
        <div>SCROLL FOR THE WIRE</div>
        <motion.div
          className="ed-hero-scrollhint-bar"
          animate={{ scaleY: [0.3, 1, 0.3] }}
          transition={{ duration: 2, repeat: Infinity, ease: 'easeInOut' }}
        />
      </div>
    </section>
  );
}

/* ═══════════════════════════════════════════════════════════════════════
   By The Numbers — editorial stats bar
   ═══════════════════════════════════════════════════════════════════════ */
function ByTheNumbers() {
  const stats = [
    { n: 200, prefix: '<', suffix: 'ms', label: 'Playbook Latency',    foot: 'p95 end-to-end on 4 vCPU · 8 GB' },
    { n: 20,                            label: 'Detection Rules',     foot: 'YAML · hot-reloaded on file change', suffix: '' },
    { n: 15,                            label: 'Attack Classes',      foot: 'SQLi · XSS · Ransomware · Reverse-shell …', suffix: '' },
    { n: 4,                             label: 'SIEM Connectors',     foot: 'Splunk HEC · Elastic · Datadog · Webhook', suffix: '' },
  ];
  return (
    <section className="ed-numbers">
      <Reveal>
        <div className="ed-numbers-eyebrow ed-chapter">§ 01 · BY THE NUMBERS</div>
      </Reveal>
      <div className="ed-numbers-grid">
        {stats.map((s, i) => (
          <Reveal key={i} delay={i * 0.08}>
            <div className="ed-number">
              <div className="ed-number-value ed-display">
                {s.prefix || ''}<AnimatedNumber value={s.n} />{s.suffix || ''}
              </div>
              <div className="ed-number-label ed-mono-lg">{s.label}</div>
              <div className="ed-number-foot ed-body">{s.foot}</div>
            </div>
          </Reveal>
        ))}
      </div>
    </section>
  );
}

/* ═══════════════════════════════════════════════════════════════════════
   The Stack — asymmetric feature grid
   ═══════════════════════════════════════════════════════════════════════ */
function TheStack() {
  const cover = {
    icon: Cpu,
    tag: 'COVER',
    title: 'A hybrid engine, not a single black box',
    body: `Three detection layers running in concert on every event: a YAML
signature engine that hot-reloads without a restart, a statistical UEBA
profile keyed to each user, and an Isolation Forest anomaly model catching
what neither can. The result is high coverage without the false-positive
tax of a pure ML classifier.`,
    stats: [
      { k: 'Rules', v: '20 YAML' },
      { k: 'Model', v: 'Isolation Forest' },
      { k: 'UEBA',  v: 'z-score baselines' },
    ],
  };

  const items = [
    {
      icon: Zap,
      tag: 'SOAR',
      title: 'Autonomous response, in milliseconds',
      body: 'IP block, WAF push, rate limit, account lock — 15 conditional playbooks plus a visual custom builder.',
    },
    {
      icon: Radar,
      tag: 'ATTACK GRAPH',
      title: 'Kill-chain topology, live',
      body: 'D3.js by default; Neo4j when your incident volume outgrows a single graph in memory.',
    },
    {
      icon: BarChart3,
      tag: 'COMPLIANCE',
      title: 'SOC 2 · ISO 27001 evidence, generated',
      body: '15 controls, 5 evidence sections, printable audit-ready reports pulled from live data.',
    },
    {
      icon: Fingerprint,
      tag: 'UEBA',
      title: 'Behavioral baselines per user',
      body: 'Hour-of-day, action frequency, failure rate. Z-score threshold triggers on real deviation.',
    },
    {
      icon: FileSearch,
      tag: 'THREAT INTEL',
      title: 'Four feeds, deduplicated in Redis',
      body: 'AbuseIPDB · AlienVault OTX · VirusTotal · STIX/TAXII private feeds. 6-hour cache.',
    },
  ];

  return (
    <section className="ed-stack" id="features">
      <div className="ed-stack-head">
        <Reveal>
          <div className="ed-chapter">§ 02 · THE STACK</div>
        </Reveal>
        <Reveal delay={0.08}>
          <h2 className="ed-hed ed-stack-title">
            Six layers of defense, <em>arranged</em> like a broadsheet.
          </h2>
        </Reveal>
      </div>

      <div className="ed-stack-grid">
        {/* Cover story */}
        <Reveal className="ed-stack-cover">
          <article className="ed-story ed-story-cover" data-cursor="hover" data-cursor-label="READ">
            <div className="ed-story-tag ed-mono">{cover.tag}</div>
            <div className="ed-story-icon"><cover.icon size={22} /></div>
            <h3 className="ed-hed">{cover.title}</h3>
            <p className="ed-body">{cover.body}</p>
            <div className="ed-story-stats">
              {cover.stats.map((s) => (
                <div key={s.k} className="ed-story-stat">
                  <div className="ed-mono">{s.k}</div>
                  <div className="ed-hed">{s.v}</div>
                </div>
              ))}
            </div>
            <div className="ed-story-read ed-mono">
              Read More <ArrowUpRight size={12} />
            </div>
          </article>
        </Reveal>

        {items.map((it, i) => (
          <Reveal key={it.title} delay={0.08 + i * 0.05}>
            <article className="ed-story" data-cursor="hover" data-cursor-label="READ">
              <div className="ed-story-tag ed-mono">{it.tag}</div>
              <div className="ed-story-icon"><it.icon size={18} /></div>
              <h3 className="ed-hed" style={{ fontSize: '1.35rem' }}>{it.title}</h3>
              <p className="ed-body" style={{ fontSize: '0.92rem' }}>{it.body}</p>
            </article>
          </Reveal>
        ))}
      </div>
    </section>
  );
}

/* ═══════════════════════════════════════════════════════════════════════
   Field Manual — how it works
   ═══════════════════════════════════════════════════════════════════════ */
function FieldManual() {
  const steps = [
    { n: '01', title: 'Ship',    body: 'Drop the Node or Python SDK into your app. Every request is captured and batched to the ingest endpoint.' },
    { n: '02', title: 'Detect',  body: '20 rule sets, statistical baselines, and an Isolation Forest evaluate every event with tenant scope.' },
    { n: '03', title: 'Explain', body: 'SHAP-derived feature importance and MITRE technique mapping are attached to every incident.' },
    { n: '04', title: 'Contain', body: 'A conditional playbook fires. IP blocked, account frozen, or a custom step you defined in the builder.' },
  ];

  return (
    <section className="ed-manual" id="process">
      <div className="ed-manual-inner">
        <div className="ed-manual-left">
          <Reveal>
            <div className="ed-chapter">§ 03 · FIELD MANUAL</div>
          </Reveal>
          <Reveal delay={0.08}>
            <h2 className="ed-hed ed-manual-title">
              Four steps. <em>One deploy.</em> No forwarders to babysit.
            </h2>
          </Reveal>
          <Reveal delay={0.15}>
            <div className="ed-terminal">
              <div className="ed-terminal-bar">
                <span className="dot dot-r" />
                <span className="dot dot-y" />
                <span className="dot dot-g" />
                <span className="ed-terminal-file">app.js</span>
              </div>
              <pre className="ed-terminal-body">
{`import { trustFlow } from '@trustflow/node';

app.use(trustFlow({
  apiKey: process.env.TRUSTFLOW_KEY,
  mode: 'autonomous',
}));

// That's it. Every request becomes an event.
// Detection, scoring, and playbooks fire server-side.`}
              </pre>
            </div>
          </Reveal>
        </div>

        <div className="ed-manual-right">
          {steps.map((s, i) => (
            <Reveal key={s.n} delay={i * 0.1}>
              <div className="ed-step">
                <div className="ed-step-num ed-display">{s.n}</div>
                <div>
                  <h4 className="ed-hed" style={{ fontSize: '1.4rem', marginBottom: '0.4rem' }}>{s.title}</h4>
                  <p className="ed-body">{s.body}</p>
                </div>
              </div>
            </Reveal>
          ))}
        </div>
      </div>
    </section>
  );
}

/* ═══════════════════════════════════════════════════════════════════════
   Pricing — editorial chapter numbering
   ═══════════════════════════════════════════════════════════════════════ */
function Pricing() {
  const navigate = useNavigate();
  const [billing, setBilling] = useState('annual');

  const plans = [
    {
      roman: 'I',
      name: 'Community',
      tagline: 'Self-hosted. Open source. Forever.',
      priceMonthly: 0, priceAnnual: 0,
      cta: 'Start Free',
      onClick: () => navigate('/register'),
      features: [
        'Full SOC dashboard, 20+ pages',
        '20 signature rules · UEBA · Isolation Forest',
        '~1M events / month practical',
        'Single tenant, 3 applications',
        'Community support (GitHub)',
      ],
    },
    {
      roman: 'II',
      name: 'Professional',
      tagline: 'For SOC teams that want to sleep.',
      priceMonthly: 299, priceAnnual: 249,
      featured: true,
      cta: 'Start 14-day trial',
      onClick: () => navigate('/register'),
      features: [
        'Everything in Community',
        'Multi-tenant, unlimited applications',
        'Up to 50M events / month',
        'SIEM connectors · SHAP explainability',
        'Threat intel · SOAR playbooks',
        'Email + Slack support · 24h SLA',
      ],
    },
    {
      roman: 'III',
      name: 'Enterprise',
      tagline: 'Compliance, scale, dedicated engineer.',
      priceMonthly: null, priceAnnual: null,
      cta: 'Contact Sales',
      onClick: () => document.getElementById('contact')?.scrollIntoView({ behavior: 'smooth' }),
      features: [
        'Everything in Professional',
        'Unlimited events · Kafka streaming',
        'Neo4j attack graph backend',
        'STIX/TAXII private feeds',
        'SOC 2 / ISO 27001 evidence reports',
        'SSO / SAML, custom RBAC',
        'Dedicated support engineer',
      ],
    },
  ];

  return (
    <section className="ed-pricing" id="pricing">
      <div className="ed-pricing-head">
        <Reveal>
          <div className="ed-chapter">§ 04 · PRICING</div>
        </Reveal>
        <Reveal delay={0.08}>
          <h2 className="ed-hed ed-pricing-title">
            Three chapters. <em>One is free.</em> The rest scale with your SOC.
          </h2>
        </Reveal>

        <Reveal delay={0.15}>
          <div className="ed-pricing-toggle" role="tablist" aria-label="Billing period">
            <button
              role="tab" aria-selected={billing === 'monthly'}
              className={billing === 'monthly' ? 'active' : ''}
              onClick={() => setBilling('monthly')}
              data-cursor="hover"
            >Monthly</button>
            <button
              role="tab" aria-selected={billing === 'annual'}
              className={billing === 'annual' ? 'active' : ''}
              onClick={() => setBilling('annual')}
              data-cursor="hover"
            >Annual <span className="save">− 17%</span></button>
          </div>
        </Reveal>
      </div>

      <div className="ed-pricing-grid">
        {plans.map((p, i) => {
          const price = billing === 'annual' ? p.priceAnnual : p.priceMonthly;
          return (
            <Reveal key={p.name} delay={i * 0.1}>
              <div className={`ed-plan ${p.featured ? 'featured' : ''}`}>
                {p.featured && (
                  <div className="ed-plan-badge ed-mono"><Sparkles size={11} /> MOST POPULAR</div>
                )}
                <div className="ed-plan-roman ed-display">{p.roman}</div>
                <div className="ed-plan-name ed-hed">{p.name}</div>
                <div className="ed-plan-tagline">{p.tagline}</div>

                <div className="ed-plan-price">
                  {price === null ? (
                    <span className="ed-plan-price-val ed-display">Custom</span>
                  ) : price === 0 ? (
                    <>
                      <span className="ed-plan-price-val ed-display">$0</span>
                      <span className="ed-plan-price-unit">forever</span>
                    </>
                  ) : (
                    <>
                      <span className="ed-plan-currency">$</span>
                      <span className="ed-plan-price-val ed-display">{price}</span>
                      <span className="ed-plan-price-unit">/ month</span>
                    </>
                  )}
                </div>
                {price !== null && price > 0 && billing === 'annual' && (
                  <div className="ed-plan-billing ed-mono">BILLED ANNUALLY</div>
                )}

                <MagneticButton
                  className={`ed-btn ${p.featured ? 'ed-btn-primary' : 'ed-btn-outline'} ed-plan-cta`}
                  data-cursor-label="CHOOSE"
                  onClick={p.onClick}
                >
                  {p.cta} <ArrowRight size={14} />
                </MagneticButton>

                <hr className="ed-rule-hair" />

                <ul className="ed-plan-features">
                  {p.features.map((f) => (
                    <li key={f}><Check size={13} /> <span>{f}</span></li>
                  ))}
                </ul>
              </div>
            </Reveal>
          );
        })}
      </div>

      <Reveal delay={0.4}>
        <div className="ed-pricing-foot ed-mono">
          <span>ALL PLANS · SSL · DAILY BACKUPS · CANCEL ANY TIME</span>
          <span className="sep">·</span>
          <a href="#contact" data-cursor="hover">Need a custom quote?</a>
        </div>
      </Reveal>
    </section>
  );
}

/* ═══════════════════════════════════════════════════════════════════════
   CTA — the final word
   ═══════════════════════════════════════════════════════════════════════ */
function FinalWord() {
  const navigate = useNavigate();
  const [email, setEmail] = useState('');
  const onSubmit = (e) => {
    e.preventDefault();
    navigate('/register', { state: { email } });
  };

  return (
    <section className="ed-final" id="contact">
      <Reveal>
        <div className="ed-chapter">§ 05 · THE FINAL WORD</div>
      </Reveal>
      <Reveal delay={0.08}>
        <h2 className="ed-display ed-final-head">
          Ready to <em>stop reading</em> alerts and start closing them?
        </h2>
      </Reveal>
      <Reveal delay={0.16}>
        <p className="ed-dek ed-final-dek">
          Deploy TrustFlow in ten minutes on your own hardware, or drop your
          email — we'll write to you when the hosted tier opens for early access.
        </p>
      </Reveal>
      <Reveal delay={0.24}>
        <form className="ed-final-form" onSubmit={onSubmit}>
          <input
            type="email" required
            value={email} onChange={(e) => setEmail(e.target.value)}
            placeholder="name@company.com"
            data-cursor="hover"
          />
          <MagneticButton
            as="button"
            type="submit"
            className="ed-btn ed-btn-primary"
            data-cursor-label="SEND"
          >
            Get Started <ArrowRight size={14} />
          </MagneticButton>
        </form>
      </Reveal>
    </section>
  );
}

/* ═══════════════════════════════════════════════════════════════════════
   Footer / Colophon
   ═══════════════════════════════════════════════════════════════════════ */
function Colophon() {
  const navigate = useNavigate();
  const link = (path, external) => (e) => {
    if (external) return;
    e.preventDefault();
    navigate(path);
  };

  const cols = [
    {
      title: 'Platform',
      links: [
        { label: 'Features',    href: '#features' },
        { label: 'Process',     href: '#process' },
        { label: 'Pricing',     href: '#pricing' },
        { label: 'Benchmarks',  href: '/benchmarks', internal: true },
      ],
    },
    {
      title: 'Resources',
      links: [
        { label: 'Documentation', href: '/docs', internal: true },
        { label: 'API Reference', href: '/api/v1/docs', external: true },
        { label: 'Status',        href: '/status', internal: true },
        { label: 'GitHub',        href: GITHUB_URL, external: true },
      ],
    },
    {
      title: 'Company',
      links: [
        { label: 'Security',              href: '/security', internal: true },
        { label: 'Privacy',               href: '/privacy', internal: true },
        { label: 'Terms',                 href: '/terms', internal: true },
        { label: 'Responsible Disclosure', href: '/security/disclosure', internal: true },
      ],
    },
  ];

  return (
    <footer className="ed-colophon">
      <hr className="ed-rule-double" />

      <div className="ed-colophon-inner">
        <div className="ed-colophon-brand">
          <div className="ed-nav-brand">
            <div className="ed-nav-brand-mark"><Shield size={16} /></div>
            <div className="ed-nav-brand-name ed-hed">TrustFlow</div>
          </div>
          <p className="ed-body">
            Open-source multi-tenant SOC platform. Hybrid rule + statistical + ML
            detection, SOAR automation, and compliance evidence in one Docker stack.
          </p>
          <div className="ed-colophon-socials">
            <a href={GITHUB_URL} target="_blank" rel="noopener noreferrer" data-cursor="hover" aria-label="GitHub"><Github size={16} /></a>
            <a href="https://twitter.com" target="_blank" rel="noopener noreferrer" data-cursor="hover" aria-label="Twitter"><Twitter size={16} /></a>
          </div>
        </div>

        <div className="ed-colophon-cols">
          {cols.map((c) => (
            <div key={c.title} className="ed-colophon-col">
              <h5 className="ed-mono">{c.title}</h5>
              {c.links.map((l) => (
                <a
                  key={l.label}
                  href={l.href}
                  onClick={l.internal ? link(l.href) : undefined}
                  target={l.external ? '_blank' : undefined}
                  rel={l.external ? 'noopener noreferrer' : undefined}
                  data-cursor="hover"
                >
                  {l.label}
                  {l.external && <ExternalLink size={10} style={{ opacity: 0.5, marginLeft: 4 }} />}
                </a>
              ))}
            </div>
          ))}
        </div>
      </div>

      <div className="ed-colophon-bottom ed-mono">
        <span>© 2026 TRUSTFLOW · SET IN FRAUNCES &amp; INSTRUMENT SANS · MIT LICENSE</span>
      </div>
    </footer>
  );
}

/* ═══════════════════════════════════════════════════════════════════════
   Root
   ═══════════════════════════════════════════════════════════════════════ */
export default function LandingPage() {
  // Apply the editorial theme to <body> only while this page is mounted.
  useEffect(() => {
    document.body.classList.add('ed-theme');
    return () => document.body.classList.remove('ed-theme');
  }, []);

  return (
    <div className="ed-root">
      <CustomCursor />
      <ScrollProgress />

      <Masthead />
      <Hero />
      <WireTicker />
      <ByTheNumbers />
      <TheStack />
      <FieldManual />

      {/* Signature moment — pinned kinetic statement */}
      <div id="signature">
        <KineticStatement
          eyebrow="§ INTERSTITIAL · A NOTE FROM THE EDITORS"
          words={["We don't", 'blink.', 'We', 'block.']}
          footnote="The median SOC sees an alert about 4 seconds after a breach begins. TrustFlow's built-in playbooks act in 68 milliseconds — measured, not marketed."
        />
      </div>

      <Pricing />
      <FinalWord />
      <Colophon />
    </div>
  );
}
