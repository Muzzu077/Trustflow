"""
TrustFlow — Background Ingest Worker

Consumes SDK events from the Redis Stream (XREADGROUP), runs the full
pipeline (threat analysis -> UEBA -> persistence -> incident response) via
src.event_pipeline.process_sdk_event, publishes live payloads to the
`trustflow:live` pub/sub channel for the API's WebSocket bridge, and ACKs.

Also consumes the jobs stream for background jobs (ML retrain checks).

Crash recovery: XAUTOCLAIM reclaims entries left pending > 60s by a dead
worker, giving at-least-once delivery (possible duplicate events on crash
mid-batch — acceptable for log data).

Run: python -m src.ingest_worker
"""
import json
import os
import socket
import sys
import time

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), "..", ".env"))

from src import ingest_queue
from src.ingest_queue import INGEST_STREAM, JOBS_STREAM, CONSUMER_GROUP

CONSUMER_NAME = f"worker-{socket.gethostname()}-{os.getpid()}"
CLAIM_IDLE_MS = 60_000
READ_BLOCK_MS = 5_000
READ_COUNT = 50


def _handle_ingest_entry(fields: dict, db) -> None:
    from src.event_pipeline import process_sdk_event
    data = json.loads(fields.get("payload", "{}"))
    ev = data.get("event") or {}
    tenant_id = data.get("tenant_id")
    application_id = data.get("application_id")
    event_id, incident_id, live_payload = process_sdk_event(
        ev, tenant_id=tenant_id, application_id=application_id, db=db,
    )
    if live_payload:
        ingest_queue.publish_live({"tenant_id": tenant_id, "payload": live_payload})


def _handle_job_entry(fields: dict, db) -> None:
    data = json.loads(fields.get("payload", "{}"))
    jtype = data.get("type", "")
    if jtype == "retrain_check":
        from src.retraining import should_retrain, run_retraining
        if should_retrain():
            run_retraining()
    elif jtype == "retrain_force":
        from src.retraining import run_retraining
        run_retraining(force=True)
    elif jtype == "asm_scan":
        scan_id = data.get("scan_id")
        target_domain = data.get("target_domain")
        tenant_id = data.get("tenant_id")
        if scan_id and target_domain:
            from src.attack_surface.orchestrator import AsmOrchestrator
            import threading
            # Run the scan in a background thread to prevent blocking the stream listener
            t = threading.Thread(
                target=AsmOrchestrator.run_scan,
                args=(scan_id, target_domain, tenant_id),
                name=f"asm-scan-worker-{scan_id}"
            )
            t.daemon = True
            t.start()



_HANDLERS = {
    INGEST_STREAM: _handle_ingest_entry,
    JOBS_STREAM: _handle_job_entry,
}


def process_pending(once: bool = False) -> int:
    """Main consume loop. With once=True, does a single non-blocking pass
    (used by tests) and returns the number of entries processed."""
    from src.database import db

    c = ingest_queue.get_client()
    if c is None:
        if once:
            return 0
        raise RuntimeError("Redis unavailable — ingest worker cannot start")

    for stream in _HANDLERS:
        ingest_queue.ensure_group(stream)

    processed = 0
    last_claim = 0.0
    while True:
        # Reclaim entries stuck pending on dead consumers
        now = time.time()
        if now - last_claim > 30 or once:
            last_claim = now
            for stream, handler in _HANDLERS.items():
                try:
                    _, claimed, *_ = c.xautoclaim(
                        stream, CONSUMER_GROUP, CONSUMER_NAME,
                        min_idle_time=CLAIM_IDLE_MS, start_id="0", count=READ_COUNT,
                    )
                    for entry_id, fields in claimed:
                        _process_one(c, stream, handler, entry_id, fields, db)
                        processed += 1
                except Exception:
                    pass

        try:
            resp = c.xreadgroup(
                CONSUMER_GROUP, CONSUMER_NAME,
                {s: ">" for s in _HANDLERS},
                count=READ_COUNT,
                block=0 if once else READ_BLOCK_MS,
            )
        except Exception:
            if once:
                return processed
            # Re-ensure consumer groups if deleted or connection lost
            for stream in _HANDLERS:
                try:
                    ingest_queue.ensure_group(stream)
                except Exception:
                    pass
            time.sleep(2)
            continue

        for stream, entries in (resp or []):
            handler = _HANDLERS.get(stream)
            if handler is None:
                continue
            for entry_id, fields in entries:
                _process_one(c, stream, handler, entry_id, fields, db)
                processed += 1

        if once:
            return processed


DLQ_STREAM = os.getenv("INGEST_DLQ_STREAM", f"{INGEST_STREAM}:dlq")
MAX_RETRIES = int(os.getenv("INGEST_MAX_RETRIES", "3"))


def _process_one(c, stream, handler, entry_id, fields, db) -> None:
    try:
        handler(fields, db)
        try:
            c.xack(stream, CONSUMER_GROUP, entry_id)
        except Exception:
            pass
    except Exception as e:
        print(f"[worker] {stream} entry {entry_id} failed: {e}", flush=True)
        retry_key = f"tf:retry:{stream}:{entry_id}"
        try:
            attempts = int(c.incr(retry_key))
            c.expire(retry_key, 3600)
        except Exception:
            attempts = MAX_RETRIES
        if attempts >= MAX_RETRIES:
            try:
                c.xadd(DLQ_STREAM, {
                    "source_stream": stream,
                    "entry_id": str(entry_id),
                    "error": str(e)[:500],
                    "payload": fields.get("payload", "{}"),
                }, maxlen=10000, approximate=True)
                c.delete(retry_key)
                c.xack(stream, CONSUMER_GROUP, entry_id)
            except Exception:
                pass


def main():
    print(f"[worker] starting consumer {CONSUMER_NAME} on "
          f"{INGEST_STREAM} + {JOBS_STREAM}", flush=True)
    while True:
        try:
            process_pending()
        except Exception as e:
            print(f"[worker] loop crashed: {e} — retrying in 5s", flush=True)
            time.sleep(5)


if __name__ == "__main__":
    main()
