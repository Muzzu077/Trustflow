import React, { useMemo } from 'react';
import { motion } from 'framer-motion';

/**
 * Editorial wire ticker — two rows of horizontally scrolling faux-live
 * threat headlines. Feels like Bloomberg terminal meets Reuters wire.
 * Purely decorative (no data), but reads as authentic security ops noise.
 */

// Rotating pool of wire items so each mount picks a fresh order without
// looking scripted. Keep intentionally varied.
const POOL = [
  { tag: 'RULE',   text: 'SQL_INJECTION detected · CN 122.4.11.9 · risk 89 · SOAR:block_ip', tone: 'hot' },
  { tag: 'UEBA',   text: 'anomalous login rate · svc.deploy@corp · z-score 4.2 · investigate', tone: 'warn' },
  { tag: 'INTEL',  text: 'AbuseIPDB match · 45.33.22.11 · confidence 98% · tor exit', tone: 'hot' },
  { tag: 'RULE',   text: 'edr_mimikatz.yaml triggered · WIN-DC01 · pid 4812 · sha256 4a8a08…', tone: 'hot' },
  { tag: 'FEED',   text: 'STIX bundle refreshed · 1,204 new IOCs · cached 6h', tone: 'ok' },
  { tag: 'SOAR',   text: 'playbook exec:block-ip-24h · rule#7 · 1.2.3.4 · 68ms', tone: 'ok' },
  { tag: 'RULE',   text: 'xss_reflected · GET /search?q=<img src=x> · risk 61', tone: 'warn' },
  { tag: 'UEBA',   text: 'baseline updated · 412 profiles · 7.1MB → redis', tone: 'ok' },
  { tag: 'INTEL',  text: 'OTX pulse · APT-38 IOCs added · 92 indicators', tone: 'warn' },
  { tag: 'RULE',   text: 'brute_force_ssh · 214 attempts / 60s · src 91.240.118.202', tone: 'hot' },
  { tag: 'SIEM',   text: 'Splunk HEC fwd ack 200 · batch 4128 · lag 40ms', tone: 'ok' },
  { tag: 'RULE',   text: 'directory_traversal · /../../etc/passwd · 78 risk · block', tone: 'hot' },
  { tag: 'CASE',   text: 'case #INC-2871 opened · analyst @maya · sev high', tone: 'warn' },
  { tag: 'RULE',   text: 'credential_stuffing · 4218 pw variants · src US 172.16.4.9', tone: 'hot' },
  { tag: 'SOAR',   text: 'playbook exec:notify-slack · #soc-alerts · 22ms', tone: 'ok' },
  { tag: 'FEED',   text: 'URLhaus refreshed · 8,014 rows · 340ms', tone: 'ok' },
  { tag: 'UEBA',   text: 'off-hours file access · alice@corp · resource /finance/*', tone: 'warn' },
  { tag: 'RULE',   text: 'edr_ransomware · vssadmin delete shadows · host FIN-WKS-14', tone: 'hot' },
];

function pickRow(seed) {
  // Simple deterministic shuffle so top and bottom rows are visibly different.
  const arr = [...POOL];
  let m = arr.length;
  let s = seed;
  while (m) {
    s = (s * 9301 + 49297) % 233280;
    const i = Math.floor((s / 233280) * m);
    m--;
    [arr[m], arr[i]] = [arr[i], arr[m]];
  }
  return arr;
}

function WireItem({ tag, text, tone }) {
  return (
    <span className="wire-item" data-tone={tone}>
      <span className="wire-tag">{tag}</span>
      <span className="wire-text">{text}</span>
      <span className="wire-sep" aria-hidden="true">✦</span>
    </span>
  );
}

function Row({ items, reverse, duration }) {
  const doubled = [...items, ...items]; // seamless loop
  return (
    <div className={`wire-row ${reverse ? 'reverse' : ''}`}>
      <motion.div
        className="wire-track"
        animate={{ x: reverse ? ['-50%', '0%'] : ['0%', '-50%'] }}
        transition={{ duration, ease: 'linear', repeat: Infinity }}
      >
        {doubled.map((item, i) => (
          <WireItem key={`${item.tag}-${i}`} {...item} />
        ))}
      </motion.div>
    </div>
  );
}

export default function WireTicker() {
  const top = useMemo(() => pickRow(7), []);
  const bot = useMemo(() => pickRow(19), []);

  return (
    <section className="ed-wire" aria-label="Live security operations wire">
      <div className="wire-eyebrow">
        <span className="wire-eyebrow-dot" />
        <span>ILLUSTRATIVE TELEMETRY SAMPLE · NOT LIVE DATA</span>
        <span className="wire-eyebrow-spacer" />
        <span className="wire-eyebrow-time">UTC · MULTI-TENANT</span>
      </div>
      <Row items={top} reverse={false} duration={70} />
      <Row items={bot} reverse={true}  duration={90} />
    </section>
  );
}
