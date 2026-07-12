#!/bin/bash
# Startup order:
#   1. Repair schema (add columns models declare but old DB lacks — idempotent)
#   2. Bootstrap admin if ADMIN_EMAIL / ADMIN_PASSWORD env vars are set
#   3. Exec uvicorn as PID 1
#
# `|| true` guards keep uvicorn coming up even if the pre-steps trip.

python -m src.schema_repair || true

if [ -n "$ADMIN_EMAIL" ] && [ -n "$ADMIN_PASSWORD" ]; then
    python -m src.bootstrap_admin --email "$ADMIN_EMAIL" --password "$ADMIN_PASSWORD" --force || true
fi

exec uvicorn api.main:app --host 0.0.0.0 --port 8000
