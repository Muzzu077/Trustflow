import React from 'react';
import PublicLayout from './PublicLayout';

export default function PrivacyPage() {
  return (
    <PublicLayout
      eyebrow="Legal"
      title="Privacy Policy"
      subtitle="Last updated: July 2, 2026"
    >
      <div className="pub-callout">
        <strong>Summary.</strong> TrustFlow is a self-hostable SOC platform. When you self-host,
        no data leaves your infrastructure. This policy applies to the hosted marketing site
        (<code>trustflow.welocalhost.com</code>) and to the Professional / Enterprise hosted tier when offered.
      </div>

      <h2>1. What data we collect</h2>
      <p>The categories of data TrustFlow processes depend on how you use it.</p>

      <h3>1.1 Marketing site</h3>
      <ul>
        <li><strong>Contact form submissions</strong> — email address, and any content you send us.</li>
        <li><strong>Server logs</strong> — IP address, user agent, requested paths, timestamps. Retained 30 days for security & abuse detection.</li>
      </ul>

      <h3>1.2 Self-hosted deployments</h3>
      <p>
        TrustFlow does not phone home. All log events, incidents, users, and API keys stay in your
        own PostgreSQL and Redis instances. We collect no telemetry from self-hosted installs.
      </p>

      <h3>1.3 Hosted tier (Professional / Enterprise)</h3>
      <ul>
        <li><strong>Account data</strong> — email, hashed password (bcrypt), display name, role, MFA seed.</li>
        <li><strong>Tenant data</strong> — applications you register, API keys (SHA-256 hashed at rest), notification preferences.</li>
        <li><strong>Event &amp; incident data</strong> — the security telemetry your SDK sends us. Retained per your plan's retention window (default 30 days, configurable up to 365).</li>
        <li><strong>Billing data</strong> — processed by our payment provider (Stripe). We do not store card numbers.</li>
      </ul>

      <h2>2. How we use your data</h2>
      <ul>
        <li>To provide, secure, and improve the service.</li>
        <li>To send transactional emails (incident alerts, password resets, billing receipts).</li>
        <li>To comply with legal obligations (subpoenas, tax reporting).</li>
      </ul>
      <p>We do <strong>not</strong> sell your data, share it with advertisers, or use it to train third-party AI models.</p>

      <h2>3. Where data is stored</h2>
      <p>
        Hosted-tier data is stored in the region you select at signup (currently EU-Central-1 or
        US-East-1). Backups are encrypted at rest with AES-256 and kept for 7 days.
      </p>

      <h2>4. Sub-processors</h2>
      <table className="pub-table">
        <thead><tr><th>Sub-processor</th><th>Purpose</th><th>Region</th></tr></thead>
        <tbody>
          <tr><td>Hetzner Cloud</td><td>Compute &amp; database hosting</td><td>EU / US</td></tr>
          <tr><td>Stripe</td><td>Payment processing</td><td>Global</td></tr>
          <tr><td>Postmark</td><td>Transactional email delivery</td><td>US</td></tr>
          <tr><td>OpenRouter</td><td>AI incident summaries (opt-in)</td><td>US</td></tr>
        </tbody>
      </table>

      <h2>5. Your rights (GDPR / CCPA)</h2>
      <p>You can request access, correction, export, or deletion of your personal data at any time. Email <a href="mailto:privacy@trustflow.dev">privacy@trustflow.dev</a>; we respond within 30 days.</p>

      <h2>6. Cookies</h2>
      <p>
        The marketing site uses <strong>no third-party trackers, no analytics cookies, no ad pixels</strong>.
        The dashboard stores your access token in <code>localStorage</code> (not a cookie) so you don't have to log in on every page load.
      </p>

      <h2>7. Contact</h2>
      <p>
        Privacy questions: <a href="mailto:privacy@trustflow.dev">privacy@trustflow.dev</a>.
        Data protection officer: to be appointed once we exceed 250 hosted-tier customers, per GDPR Article 37.
      </p>
    </PublicLayout>
  );
}
