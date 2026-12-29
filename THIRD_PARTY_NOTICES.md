# Third-Party Notices

TrustFlow is proprietary software (see [LICENSE](LICENSE)). It incorporates or
connects to the third-party software components listed below, each of which
remains licensed under its own terms.

> Note: Versions reflect the environment inspected during repository hardening
> and should be regenerated automatically from lockfiles prior to commercial release.
> Legal review is recommended before external distribution.

## Backend Dependencies (Python)

| Package | Version | License |
|---|---|---|
| `fastapi` | 0.168.3 | MIT |
| `sqlalchemy` | 2.0.51 | MIT |
| `uvicorn` | 0.54.0 | BSD-3-Clause |
| `pydantic` | 2.14.4 | MIT |
| `psycopg2-binary` | 2.9.12 | **LGPL with exceptions** (attribution & dynamic linking/notice obligations apply) |
| `redis` | 8.0.1 | MIT |
| `PyJWT` | 2.13.0 | MIT |
| `bcrypt` | 5.0.0 | Apache-2.0 |
| `pyotp` | 2.10.0 | MIT |
| `scikit-learn` | 1.9.0 | BSD-3-Clause |
| `pandas` | 3.0.3 | BSD-3-Clause |
| `numpy` | 2.4.6 | BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0 |
| `requests` | 2.34.2 | Apache-2.0 |
| `PyYAML` | 6.0.3 | MIT |
| `alembic` | 1.18.5 | MIT |
| `dnspython` | 2.8.0 | ISC |
| `reportlab` | 5.0.0 | BSD |
| `defusedxml` | 0.7.1 | PSFL |
| `hdbscan` | 0.8.44 | BSD |
| `networkx` | 3.6.1 | BSD-3-Clause |
| `shap` | 0.52.0 | MIT |
| `aiokafka` | 0.14.0 | Apache-2.0 |
| `neo4j` | 6.2.0 | Apache-2.0 AND Python-2.0 |
| `taxii2-client` | 2.3.0 | BSD |
| `stix2` | 3.0.2 | BSD |
| `watchdog` | 6.0.0 | Apache-2.0 |
| `qrcode` | 8.2 | BSD |

## Frontend Direct Dependencies (Node.js)

| Package | Version | License |
|---|---|---|
| `axios` | 1.16.0 | MIT |
| `d3` | 7.9.0 | ISC |
| `framer-motion` | 12.34.5 | MIT |
| `lucide-react` | 0.576.0 | ISC |
| `react` | 19.2.4 | MIT |
| `react-dom` | 19.2.4 | MIT |
| `react-is` | 19.2.4 | MIT |
| `react-router-dom` | 7.13.1 | MIT |
| `recharts` | 3.7.0 | MIT |

## Infrastructure / Container Images

| Component | Image / Tag | License |
|---|---|---|
| TimescaleDB (PostgreSQL 16) | `timescale/timescaledb:2.15.2-pg16` | **Timescale License (TSL)** — source-available, non-OSI. Permitted for internal/SaaS use; offering a competing managed database-as-a-service is restricted. |
| PostgreSQL | 16 | PostgreSQL License |
| Redis | `redis:7-alpine` | RSALv2 / SSPLv1 (Redis 7.4+) or BSD-3-Clause (verify exact image tag digest before commercial hosting) |
| Nginx | Alpine | 2-Clause BSD |

## Notes on License Hygiene

- `gsap` (proprietary / restricted commercial license) was uninstalled in Milestone 1.
- The `trustflow-sdk` npm package (`1.0.0`) was previously published under MIT; future SDK releases in this repository are marked `UNLICENSED` / `Proprietary` (see `sdk/node/LICENSE` and `sdk/python/LICENSE`). Prior published releases cannot be retroactively relicensed.
