# TrustFlow Roadmap

This is the public roadmap. It's also rendered in the dashboard at `/roadmap`.
Dates are earnest signals — they slip. Priorities are chosen by number of user
asks weighted by whether the item unblocks a self-hoster from adopting the platform.

Have a request? Open a [GitHub Discussion](https://github.com/Muzzu077/Threat-Detection-and-Risk-Scoring/discussions)
or email `hello@trustflow.dev`.

## ✅ Shipped

- Multi-tenant SOC dashboard, 20+ pages
- Hybrid detection engine: 17 YAML rules + Isolation Forest + UEBA
- Node.js and Python SDKs
- JWT + MFA + refresh-token rotation
- SOAR: 15 built-in + visual custom playbook builder
- MITRE ATT&CK mapping + attack graph (NetworkX / Neo4j)
- SIEM connectors: Splunk HEC, Elastic, Datadog, Webhook
- SOC 2 / ISO 27001 evidence report generator
- Docker Compose + Dokploy deployment
- Public Privacy, Terms, Security, Docs, Benchmarks, Status pages
- `/api/v1` versioned API + Prometheus `/metrics`

## 🚧 In progress (Q3 2026)

- Full decomposition of `api/main.py` into per-domain routers
- Prometheus `/metrics` endpoint + Grafana dashboards
- Sentry error tracking integration
- `React.lazy()` code-splitting for landing bundle
- Redis caching layer for dashboard KPIs
- CHANGELOG automation via `release-please`

## 📅 Planned (Q4 2026)

- Kubernetes Helm chart
- Celery-based background workers (notifications, reports, threat intel refresh)
- SAML / OIDC single sign-on
- Custom RBAC roles beyond admin/user
- Public SOC 2 Type I audit
- PagerDuty + Opsgenie alert connectors

## 🔭 Planned (Q1 2027)

- Managed hosted tier general availability
- SOC 2 Type II attestation
- Long-term event storage tier (S3 + Parquet)
- Anomaly model auto-retraining from analyst feedback loop
- Native mobile app (iOS/Android) for on-call triage

## ❌ Explicitly not building

- Windows agents — the SDK is HTTP; deploy TrustFlow behind whatever agent you already have.
- MSSP-style multi-customer portal — the multi-tenant model already covers this.
- No-code rule builder — YAML is the source of truth and stays that way.
