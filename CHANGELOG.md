# Changelog

All notable changes to TrustFlow are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Public marketing surface: `/privacy`, `/terms`, `/security`, `/security/disclosure`, `/docs`, `/benchmarks`, `/status`, `/roadmap` pages, all sharing the Warm Zinc Editorial theme.
- Landing page pricing section with 3 tiers (Community / Professional / Enterprise), monthly/annual toggle, and featured card.
- `/api/v1/*` versioned alias for all `/api/*` endpoints (non-breaking).
- Prometheus-style `/metrics` endpoint exposing request counts, latencies, ingest throughput, and Redis + DB health.
- `/.well-known/security.txt` for coordinated disclosure.
- `CHANGELOG.md` (this file) and `ROADMAP.md`.
- Route-based code splitting via `React.lazy()` for the authenticated dashboard — landing visitors no longer download the ML Lab / Attack Graph bundles.

### Changed
- Replaced landing hero stats (`1.2B threats analyzed`, `97.2% ML accuracy`, `99.99% SLA`, `140K events/sec`) with defensible facts (`<200ms playbook`, `17 detection rules`, `15 attack classes`, `4 SIEM connectors`).
- Removed "Trusted by Fortune 500 / Gov Agencies" trust-washing badges. Replaced with the actual tech stack we build on.
- Footer links now point to real destinations (GitHub, Privacy, Terms, Security, Docs, Status) instead of `#`.
- CTA email form now navigates to `/register` with the email prefilled instead of the previous `setTimeout` fake success.
- Copy: "Neural ensemble analyzes each event across 15 threat vectors with 97.2% accuracy" → truthful description of the hybrid rule + Isolation Forest + UEBA pipeline.

### Fixed
- Broken footer links (`href="#"`) that failed accessibility and looked unprofessional.

## [1.0.0-mvp] — 2026-06-30

### Added
- Multi-tenant SOC dashboard with 20+ pages: incidents, investigation, attack graph, ML lab, ML metrics, threat intel, threat hunting, playbooks, playbook builder, notifications, applications, API keys, integration guide, admin users, compliance, EDR, assets, cases, copilot, detection lab.
- Hybrid detection engine: 17 hot-reloaded YAML rules + Isolation Forest anomaly model + UEBA statistical baselines.
- Node.js (Express middleware) and Python SDKs for event ingestion.
- JWT authentication with refresh token rotation, blacklist, MFA (TOTP + QR).
- API key management with SHA-256 hashing at rest, Redis sliding-window rate limiting.
- SOAR: 15 built-in conditional playbooks + visual custom playbook builder (7 step types).
- SIEM export connectors: Splunk HEC, Elasticsearch, Datadog, generic CEF webhook.
- Threat intel: AbuseIPDB, AlienVault OTX, VirusTotal, OSINT feeds, optional STIX/TAXII.
- Alert channels: Telegram, WhatsApp (Twilio), Slack, Email (SMTP), generic webhook.
- MITRE ATT&CK technique mapping (15+ techniques with mitigations).
- SOC 2 / ISO 27001 evidence report generator with 15 controls.
- SHAP explainability for individual predictions.
- AI-generated incident summaries via OpenRouter (Llama-3.3-70B class).
- Attack graph: NetworkX + D3.js by default, Neo4j opt-in for scale.
- Real-time WebSocket live-feed for new events.
- Detection validation lab: replay canonical attack payloads (Mimikatz, encoded PowerShell, reverse shell, ransomware) against your rules.
- 5-service Docker Compose stack (Postgres/TimescaleDB, Redis, API, worker, frontend/nginx) with healthchecks.
- Dokploy deployment recipe.
- CI: GitHub Actions with ruff lint + pytest + Vite build + Docker smoke build.

### Security
- `JWT_SECRET_KEY` and `POSTGRES_PASSWORD` are mandatory — the API refuses to boot without them.
- All API keys are stored as SHA-256 hashes.
- Every ORM query is scoped by `tenant_id` + `application_id`.

[Unreleased]: https://github.com/Muzzu077/Threat-Detection-and-Risk-Scoring/compare/v1.0.0-mvp...HEAD
[1.0.0-mvp]: https://github.com/Muzzu077/Threat-Detection-and-Risk-Scoring/releases/tag/v1.0.0-mvp
