"""
TrustFlow — Async Ingest Queue (Redis Streams)

Redis Streams + consumer groups give at-least-once delivery: a worker crash
mid-batch leaves the entries pending, and XAUTOCLAIM lets a healthy worker
reclaim them. Chosen over LPUSH/BRPOP, which loses popped-but-unprocessed
messages on crash.

Fail-open: enqueue_batch returns False on any Redis error, and the ingest
endpoint falls back to inline (synchronous) processing.
"""
import json
import os

from src import redis_cache

INGEST_STREAM = os.getenv("INGEST_STREAM", "trustflow:ingest")
JOBS_STREAM = os.getenv("JOBS_STREAM", "trustflow:jobs")
LIVE_CHANNEL = "trustflow:live"
CONSUMER_GROUP = "trustflow-workers"
STREAM_MAXLEN = int(os.getenv("INGEST_STREAM_MAXLEN", "100000"))


def get_client():
    return redis_cache._get_client()


def enqueue_batch(events: list, tenant_id: int, application_id) -> bool:
    """XADD each event to the ingest stream. Returns False on any failure
    so the caller can fall back to inline processing (no events lost)."""
    c = get_client()
    if c is None:
        return False
    try:
        pipe = c.pipeline()
        for ev in events:
            pipe.xadd(
                INGEST_STREAM,
                {"payload": json.dumps({
                    "event": ev,
                    "tenant_id": tenant_id,
                    "application_id": application_id,
                })},
                maxlen=STREAM_MAXLEN,
                approximate=True,
            )
        pipe.execute()
        return True
    except Exception:
        return False


try_enqueue_sdk_batch = enqueue_batch



def enqueue_job(job_type: str, payload: dict = None) -> bool:
    """Best-effort enqueue of a background job (e.g. retrain_check)."""
    c = get_client()
    if c is None:
        return False
    try:
        c.xadd(
            JOBS_STREAM,
            {"payload": json.dumps({"type": job_type, **(payload or {})})},
            maxlen=10000,
            approximate=True,
        )
        return True
    except Exception:
        return False


def queue_depth() -> dict:
    """Return {queued, pending} for the ingest stream, zeros if Redis is down."""
    c = get_client()
    if c is None:
        return {"queued": 0, "pending": 0, "available": False}
    try:
        queued = c.xlen(INGEST_STREAM)
        pending = 0
        try:
            info = c.xpending(INGEST_STREAM, CONSUMER_GROUP)
            pending = info.get("pending", 0) if isinstance(info, dict) else 0
        except Exception:
            pass  # group may not exist yet
        return {"queued": queued, "pending": pending, "available": True}
    except Exception:
        return {"queued": 0, "pending": 0, "available": False}


def ensure_group(stream: str) -> bool:
    """Create the consumer group if missing (id=0 so existing entries are seen)."""
    c = get_client()
    if c is None:
        return False
    try:
        c.xgroup_create(stream, CONSUMER_GROUP, id="0", mkstream=True)
        return True
    except Exception as e:
        # BUSYGROUP = already exists, which is fine
        if "BUSYGROUP" in str(e):
            return True
        return False


def publish_live(payload: dict) -> bool:
    """Publish a live-feed payload for the API's WebSocket bridge."""
    c = get_client()
    if c is None:
        return False
    try:
        c.publish(LIVE_CHANNEL, json.dumps(payload))
        return True
    except Exception:
        return False
