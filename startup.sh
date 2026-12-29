#!/bin/bash
set -e
# Startup order:
#   1. Repair schema (idempotent column checks for legacy DBs)
#   2. Bootstrap admin if ADMIN_EMAIL / ADMIN_PASSWORD env vars are set
#   3. Exec uvicorn as PID 1 (uses run:app entry point)

python -m src.schema_repair || true

if [ -n "$ADMIN_EMAIL" ] && [ -n "$ADMIN_PASSWORD" ]; then
    python -m src.bootstrap_admin --email "$ADMIN_EMAIL" --password "$ADMIN_PASSWORD" --force || true
fi

exec uvicorn run:app --host 0.0.0.0 --port 8000 --workers "${UVICORN_WORKERS:-1}"
