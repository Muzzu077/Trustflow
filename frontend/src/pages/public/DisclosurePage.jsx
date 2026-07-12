import React from 'react';
import PublicLayout from './PublicLayout';

export default function DisclosurePage() {
  return (
    <PublicLayout
      eyebrow="Security"
      title="Responsible Disclosure"
      subtitle="How to report a vulnerability in TrustFlow safely and get credit."
    >
      <div className="pub-callout">
        <strong>Please don't open a public GitHub issue for security bugs.</strong> Use the private
        channels below so we can patch before disclosure.
      </div>

      <h2>Scope</h2>
      <ul>
        <li>The TrustFlow codebase (this repository).</li>
        <li>The hosted marketing/demo site at <code>trustflow.welocalhost.com</code>.</li>
        <li>SDKs published to npm and PyPI.</li>
      </ul>

      <h2>Out of scope</h2>
      <ul>
        <li>Denial-of-service, volumetric attacks, or resource exhaustion.</li>
        <li>Social engineering of TrustFlow employees or customers.</li>
        <li>Findings from automated scanners without a working proof-of-concept.</li>
        <li>Third-party services we depend on (report to them directly).</li>
      </ul>

      <h2>How to report</h2>
      <ol>
        <li>Email <a href="mailto:security@trustflow.dev">security@trustflow.dev</a> with the vulnerability details, reproduction steps, and your recommended severity.</li>
        <li>Optional: encrypt with our PGP key (fingerprint published in <a href="/.well-known/security.txt">/.well-known/security.txt</a>).</li>
        <li>Give us reasonable time to fix — see SLAs below — before public disclosure.</li>
      </ol>

      <h2>Our SLAs</h2>
      <table className="pub-table">
        <thead><tr><th>Severity</th><th>First response</th><th>Fix or mitigation</th></tr></thead>
        <tbody>
          <tr><td>Critical (RCE, auth bypass, tenant cross-contamination)</td><td>24h</td><td>7 days</td></tr>
          <tr><td>High (privilege escalation, sensitive data disclosure)</td><td>72h</td><td>30 days</td></tr>
          <tr><td>Medium</td><td>5 business days</td><td>60 days</td></tr>
          <tr><td>Low / informational</td><td>10 business days</td><td>90 days or next release</td></tr>
        </tbody>
      </table>

      <h2>Recognition</h2>
      <p>
        We maintain a security acknowledgements page. If you'd like public credit, tell us how you
        want to be named (handle, real name, org). We do not currently pay bug bounties, but Enterprise
        customers can sponsor targeted engagements — email <a href="mailto:security@trustflow.dev">security@trustflow.dev</a>.
      </p>

      <h2>Safe harbor</h2>
      <p>
        If you make a good-faith effort to comply with this policy, we won't pursue legal action, ask
        law enforcement to investigate you, or terminate your account for the research activity itself.
        Please stay within scope, don't exfiltrate data beyond a minimum proof-of-concept, and give us
        reasonable time to remediate before public disclosure.
      </p>
    </PublicLayout>
  );
}
