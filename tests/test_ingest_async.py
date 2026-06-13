"""
Tests for Phase 2 async ingest:
- /api/v1/ingest enqueues to a Redis Stream and returns 202 when Redis is up
- the worker's process_pending(once=True) drains the stream into the DB
- Redis-down fallback processes inline and returns 200
- /api/ingest/queue-status reports mode + depth
"""
import json

import pytest
import fakeredis
from fastapi.testclient import TestClient

from src import ingest_queue
from src.ingest_queue import INGEST_STREAM, CONSUMER_GROUP


@pytest.fixture()
def fake_redis(monkeypatch):
    r = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(ingest_queue, "get_client", lambda: r)
    return r


@pytest.fixture()
def client(test_db, monkeypatch):
    import api.main as api_main
    monkeypatch.setattr(api_main, "db", test_db)
    return TestClient(api_main.app, raise_server_exceptions=False)


@pytest.fixture()
def api_key(client):
    resp = client.post("/api/auth/register", json={
        "email": "ingest-async@example.com",
        "password": "GoodPass123",
    })
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    resp = client.post("/api/keys", json={"name": "async"},
                       headers={"Authorization": f"Bearer {token}"})
    return resp.json()["key"], token


_EVENT = {
    "timestamp": "2024-01-15T10:30:00Z",
    "user": "john",
    "ip": "10.0.0.1",
    "action": "GET",
    "status": "success",
    "resource": "/dashboard",
}


class TestAsyncEnqueue:
    def test_ingest_returns_202_and_enqueues(self, client, api_key, fake_redis):
        key, _ = api_key
        resp = client.post("/api/v1/ingest", json={"events": [_EVENT]},
                           headers={"X-API-Key": key})
        assert resp.status_code == 202
        data = resp.json()
        assert data["queued"] is True
        assert data["stored"] is False
        assert data["accepted"] == 1
        assert fake_redis.xlen(INGEST_STREAM) == 1
        payload = json.loads(fake_redis.xrange(INGEST_STREAM)[0][1]["payload"])
        assert payload["event"]["user"] == "john"
        assert payload["tenant_id"] is not None

    def test_worker_drains_stream(self, client, api_key, fake_redis, test_db, monkeypatch):
        key, token = api_key
        client.post("/api/v1/ingest", json={"events": [_EVENT]},
                    headers={"X-API-Key": key})
        assert fake_redis.xlen(INGEST_STREAM) == 1

        import src.database
        monkeypatch.setattr(src.database, "db", test_db)
        from src.ingest_worker import process_pending
        processed = process_pending(once=True)
        assert processed == 1

        # Event landed in the DB
        resp = client.get("/api/events", headers={"Authorization": f"Bearer {token}"})
        users = [e["user"] for e in resp.json()["data"]]
        assert "john" in users

        # Entry was ACKed — nothing pending
        info = fake_redis.xpending(INGEST_STREAM, CONSUMER_GROUP)
        assert (info.get("pending", 0) if isinstance(info, dict) else 0) == 0

    def test_worker_publishes_live_payload(self, client, api_key, fake_redis, test_db, monkeypatch):
        key, _ = api_key
        client.post("/api/v1/ingest", json={"events": [_EVENT]},
                    headers={"X-API-Key": key})

        published = []
        monkeypatch.setattr(ingest_queue, "publish_live",
                            lambda payload: published.append(payload) or True)
        import src.database
        monkeypatch.setattr(src.database, "db", test_db)
        from src.ingest_worker import process_pending
        process_pending(once=True)

        assert len(published) == 1
        assert published[0]["payload"]["type"] == "new_event"
        assert published[0]["payload"]["data"]["user"] == "john"


class TestSyncFallback:
    def test_redis_down_processes_inline(self, client, api_key, monkeypatch):
        monkeypatch.setattr(ingest_queue, "get_client", lambda: None)
        key, token = api_key
        resp = client.post("/api/v1/ingest", json={"events": [_EVENT]},
                           headers={"X-API-Key": key})
        assert resp.status_code == 200
        data = resp.json()
        assert data["stored"] is True
        assert data["accepted"] == 1

        resp = client.get("/api/events", headers={"Authorization": f"Bearer {token}"})
        users = [e["user"] for e in resp.json()["data"]]
        assert "john" in users


class TestQueueStatus:
    def test_status_async_mode(self, client, api_key, fake_redis):
        key, token = api_key
        client.post("/api/v1/ingest", json={"events": [_EVENT, _EVENT]},
                    headers={"X-API-Key": key})
        resp = client.get("/api/ingest/queue-status",
                          headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["mode"] == "async"
        assert data["queued"] == 2

    def test_status_sync_fallback(self, client, api_key, monkeypatch):
        monkeypatch.setattr(ingest_queue, "get_client", lambda: None)
        _, token = api_key
        resp = client.get("/api/ingest/queue-status",
                          headers={"Authorization": f"Bearer {token}"})
        assert resp.json()["mode"] == "sync-fallback"

    def test_status_requires_auth(self, client):
        resp = client.get("/api/ingest/queue-status")
        assert resp.status_code == 401
