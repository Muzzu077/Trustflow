import React from 'react';
import PublicLayout from './PublicLayout';

export default function TermsPage() {
  return (
    <PublicLayout
      eyebrow="Legal"
      title="Terms of Service"
      subtitle="Last updated: July 2, 2026"
    >
      <div className="pub-callout">
        <strong>TL;DR.</strong> The open-source software is under the MIT License — do what you want.
        The hosted tier and this website are governed by the terms below.
      </div>

      <h2>1. Acceptance</h2>
      <p>By creating an account or using the hosted service, you agree to these Terms and to our <a href="/privacy">Privacy Policy</a>.</p>

      <h2>2. The Community edition (open source)</h2>
      <p>
        The TrustFlow source code is licensed under the <strong>MIT License</strong>. You may use,
        modify, distribute, and self-host it commercially without paying us. See the <code>LICENSE</code>
        file in the repository. This section supersedes any conflicting term below <em>with respect to the source code only</em>.
      </p>

      <h2>3. The hosted service (Professional / Enterprise)</h2>

      <h3>3.1 Your account</h3>
      <p>You are responsible for keeping your credentials, API keys, and MFA seeds secret. Any activity under your account is your responsibility. Contact <a href="mailto:security@trustflow.dev">security@trustflow.dev</a> immediately if you suspect compromise.</p>

      <h3>3.2 Acceptable use</h3>
      <p>You may not use the hosted service to:</p>
      <ul>
        <li>Attempt to gain unauthorized access to any system.</li>
        <li>Send us data you don't have the legal right to process.</li>
        <li>Reverse-engineer proprietary components of the hosted tier (this does not apply to the OSS source code).</li>
        <li>Resell the service without a written reseller agreement.</li>
      </ul>

      <h3>3.3 Fees &amp; billing</h3>
      <p>
        Prices are shown on the <a href="/#pricing">pricing page</a>. Plans are billed monthly or annually
        in advance. Annual plans are non-refundable after the first 14 days. You can cancel at any time;
        cancellation takes effect at the end of your current billing period.
      </p>

      <h3>3.4 Service level (Professional &amp; Enterprise)</h3>
      <p>
        We target <strong>99.9%</strong> monthly uptime for the API and dashboard. If we miss it in a
        calendar month, you get a pro-rata credit against your next invoice. Uptime is measured against
        our public <a href="/status">status page</a>. Community edition (self-hosted) carries no SLA.
      </p>

      <h2>4. Data ownership</h2>
      <p>You own everything you ingest into TrustFlow. We claim no license to your event data other than what is strictly necessary to operate the service. On termination we delete your data within 30 days unless you request an export first.</p>

      <h2>5. Warranties &amp; liability</h2>
      <p>
        The service is provided "as is". To the extent permitted by law we disclaim all implied
        warranties. Our aggregate liability under these Terms is capped at the fees you paid in the
        12 months preceding the claim. Nothing in these Terms limits liability for gross negligence,
        wilful misconduct, or matters that cannot be limited by law.
      </p>

      <h2>6. Termination</h2>
      <p>You may terminate at any time from the dashboard. We may suspend or terminate for breach of Section 3.2 (acceptable use), non-payment beyond 14 days, or if required by law.</p>

      <h2>7. Governing law</h2>
      <p>These Terms are governed by the laws of the jurisdiction where the operator of TrustFlow is domiciled. Disputes are resolved in the local courts of that jurisdiction.</p>

      <h2>8. Changes</h2>
      <p>We'll email you at least 30 days before any material change. Continued use after the effective date is acceptance.</p>

      <h2>9. Contact</h2>
      <p>Legal notices: <a href="mailto:legal@trustflow.dev">legal@trustflow.dev</a>.</p>
    </PublicLayout>
  );
}
