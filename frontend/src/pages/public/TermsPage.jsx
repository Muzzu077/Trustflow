import React from 'react';
import PublicLayout from './PublicLayout';

export default function TermsPage() {
  return (
    <PublicLayout
      eyebrow="Legal"
      title="Terms of Service"
      subtitle="Last updated: December 29, 2026"
    >
      <div className="pub-callout">
        <strong>Summary.</strong> TrustFlow software, platform services, and SDKs are proprietary.
        Use requires an active subscription or written license from TrustFlow.
      </div>

      <h2>1. Acceptance</h2>
      <p>By creating an account, downloading our SDKs, or using the TrustFlow service, you agree to these Terms and to our <a href="/privacy">Privacy Policy</a>.</p>

      <h2>2. Proprietary License &amp; Grant</h2>
      <p>
        All TrustFlow software, source code, documentation, and SDK packages are the proprietary property
        of TrustFlow. All rights not expressly granted are reserved. See the <code>LICENSE</code> file
        for full license terms.
      </p>
      <p>
        Subject to your active subscription and compliance with these Terms, TrustFlow grants you a
        limited, non-exclusive, non-transferable, revocable license to access the platform and integrate
        the SDKs solely to transmit telemetry from your authorized applications to your TrustFlow tenant.
      </p>

      <h2>3. Service Accounts &amp; Usage</h2>

      <h3>3.1 Your account</h3>
      <p>You are responsible for keeping your credentials, API keys, and MFA seeds secret. Any activity under your account is your responsibility. Contact <a href="mailto:security@trustflow.dev">security@trustflow.dev</a> immediately if you suspect compromise.</p>

      <h3>3.2 Acceptable use</h3>
      <p>You may not:</p>
      <ul>
        <li>Attempt to gain unauthorized access to any system or bypass tenant isolation.</li>
        <li>Send us data you do not have the legal right to process.</li>
        <li>Copy, redistribute, sublicense, sell, or reverse-engineer the software, hosted service, or SDKs.</li>
        <li>Resell the service without a written reseller agreement.</li>
      </ul>

      <h3>3.3 Fees &amp; billing</h3>
      <p>
        Prices are shown on the <a href="/#pricing">pricing page</a>. Paid plans are billed monthly or
        annually in advance. You can cancel at any time; cancellation takes effect at the end of your
        current billing period.
      </p>

      <h3>3.4 Service availability</h3>
      <p>
        Hosted availability targets are described on our <a href="/status">status page</a>. Written
        service-level credits apply only where expressly included in a signed order form or Enterprise agreement.
      </p>

      <h2>4. Data ownership</h2>
      <p>You own the telemetry and event data you ingest into TrustFlow. We claim no license to your event data other than what is strictly necessary to operate and secure the service. On termination we delete your data within 30 days unless you request an export first or retention is required by law.</p>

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
      <p>We will notify you at least 30 days before any material change. Continued use after the effective date constitutes acceptance.</p>

      <h2>9. Contact</h2>
      <p>Legal notices: <a href="mailto:legal@trustflow.dev">legal@trustflow.dev</a>.</p>
    </PublicLayout>
  );
}
