"""
Tests for api/main.py — FastAPI endpoint integration tests.
Uses TestClient with an isolated in-memory database.
"""
import pytest
import sys
import os
import json

# Ensure project root is on path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.database import Base, Database, User, ApiKey


class _InMemoryDB(Database):
    """In-memory DB for endpoint tests."""
    __test__ = False  # don't let pytest mistake this for a test case
    def __init__(self):
        self.engine = create_engine(
            "sqlite:///:memory:",
            echo=False,
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)

    def _migrate_tenant_columns(self):
        pass


@pytest.fixture(autouse=True)
def patch_db(monkeypatch):
    """Replace the global db singleton with an in-memory version for all endpoint tests."""
    tdb = _InMemoryDB()

    import src.database
    monkeypatch.setattr(src.database, "db", tdb)
    import src.auth
    monkeypatch.setattr(src.auth, "db", tdb)
    import src.api_keys
    monkeypatch.setattr(src.api_keys, "db", tdb)

    # Patch `db` inside api.main BEFORE importing the app
    # We need to reload api.main to pick up patched db
    import api.main as api_main
    monkeypatch.setattr(api_main, "db", tdb)

    try:
        import src.attack_surface.orchestrator as orchestrator
        monkeypatch.setattr(orchestrator, "db", tdb)
    except Exception:
        pass

    return tdb


@pytest.fixture()
def client(patch_db):
    """Create a TestClient for the FastAPI app."""
    from api.main import app
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture()
def registered_user(client):
    """Register a user and return (user_data, tokens)."""
    resp = client.post("/api/auth/register", json={
        "email": "testuser@example.com",
        "password": "securepass123",
        "display_name": "Test User",
    })
    assert resp.status_code == 200
    data = resp.json()
    return data


@pytest.fixture()
def auth_headers(registered_user):
    """Return Authorization headers for the registered user."""
    return {"Authorization": f"Bearer {registered_user['access_token']}"}


# ─── Auth Endpoints ──────────────────────────────────────────────────────────

class TestAuthRegister:
    def test_register_success(self, client):
        resp = client.post("/api/auth/register", json={
            "email": "new@example.com",
            "password": "pass12345",
            "display_name": "New User",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert "refresh_token" in data
        assert data["user"]["email"] == "new@example.com"
        assert data["user"]["display_name"] == "New User"
        assert data["user"]["role"] == "user"

    def test_register_short_password(self, client):
        resp = client.post("/api/auth/register", json={
            "email": "short@x.com",
            "password": "12345",
        })
        assert resp.status_code == 400

    def test_register_duplicate_email(self, client, registered_user):
        resp = client.post("/api/auth/register", json={
            "email": "testuser@example.com",
            "password": "another123",
        })
        assert resp.status_code == 409

    def test_register_missing_fields(self, client):
        resp = client.post("/api/auth/register", json={"email": "x@y.com"})
        assert resp.status_code == 422  # Pydantic validation


class TestAuthLogin:
    def test_login_success(self, client, registered_user):
        resp = client.post("/api/auth/login", json={
            "email": "testuser@example.com",
            "password": "securepass123",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert data["user"]["email"] == "testuser@example.com"

    def test_login_wrong_password(self, client, registered_user):
        resp = client.post("/api/auth/login", json={
            "email": "testuser@example.com",
            "password": "wrongpass",
        })
        assert resp.status_code == 401

    def test_login_nonexistent_user(self, client):
        resp = client.post("/api/auth/login", json={
            "email": "nobody@example.com",
            "password": "whatever",
        })
        assert resp.status_code == 401


class TestAuthMe:
    def test_me_authenticated(self, client, auth_headers):
        resp = client.get("/api/auth/me", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.json()["user"]["email"] == "testuser@example.com"

    def test_me_no_token(self, client):
        resp = client.get("/api/auth/me")
        assert resp.status_code == 401

    def test_me_bad_token(self, client):
        resp = client.get("/api/auth/me", headers={"Authorization": "Bearer garbage"})
        assert resp.status_code == 401


class TestAuthRefresh:
    def test_refresh_success(self, client, registered_user):
        resp = client.post("/api/auth/refresh", json={
            "refresh_token": registered_user["refresh_token"],
        })
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert "refresh_token" in data

    def test_refresh_invalid_token(self, client):
        resp = client.post("/api/auth/refresh", json={
            "refresh_token": "not.a.real.token",
        })
        assert resp.status_code == 401


class TestAuthLogout:
    def test_logout_success(self, client, registered_user):
        resp = client.post("/api/auth/logout", json={
            "refresh_token": registered_user["refresh_token"],
        })
        assert resp.status_code == 200
        assert resp.json()["success"] is True

    def test_refresh_after_logout_fails(self, client, registered_user):
        client.post("/api/auth/logout", json={
            "refresh_token": registered_user["refresh_token"],
        })
        resp = client.post("/api/auth/refresh", json={
            "refresh_token": registered_user["refresh_token"],
        })
        assert resp.status_code == 401


# ─── API Key Endpoints ───────────────────────────────────────────────────────

class TestApiKeyEndpoints:
    def test_create_key(self, client, auth_headers):
        resp = client.post("/api/keys", json={"name": "My Key"}, headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["key"].startswith("tf_live_")
        assert data["name"] == "My Key"
        assert "prefix" in data

    def test_list_keys(self, client, auth_headers):
        client.post("/api/keys", json={"name": "Key1"}, headers=auth_headers)
        client.post("/api/keys", json={"name": "Key2"}, headers=auth_headers)
        resp = client.get("/api/keys", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()["data"]
        assert len(data) == 2
        # Full key should NOT be returned in list
        for k in data:
            assert "key" not in k
            assert "prefix" in k

    def test_revoke_key(self, client, auth_headers):
        create_resp = client.post("/api/keys", json={"name": "ToRevoke"}, headers=auth_headers)
        key_id = create_resp.json()["id"]

        resp = client.delete(f"/api/keys/{key_id}", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.json()["success"] is True

        # Verify it shows as inactive
        list_resp = client.get("/api/keys", headers=auth_headers)
        keys = list_resp.json()["data"]
        revoked = [k for k in keys if k["id"] == key_id][0]
        assert revoked["is_active"] is False

    def test_revoke_nonexistent_key(self, client, auth_headers):
        resp = client.delete("/api/keys/99999", headers=auth_headers)
        assert resp.status_code == 404

    def test_create_key_no_auth(self, client):
        resp = client.post("/api/keys", json={"name": "x"})
        assert resp.status_code == 401


# ─── SDK Ingest Endpoint ─────────────────────────────────────────────────────

class TestSDKIngest:
    def _create_api_key(self, client, auth_headers):
        resp = client.post("/api/keys", json={"name": "SDK"}, headers=auth_headers)
        return resp.json()["key"]

    def test_ingest_success(self, client, auth_headers):
        api_key = self._create_api_key(client, auth_headers)
        resp = client.post("/api/v1/ingest",
            json={"events": [{
                "timestamp": "2024-01-15T10:30:00Z",
                "user": "john",
                "ip": "10.0.0.1",
                "action": "GET",
                "status": "success",
                "resource": "/dashboard",
            }]},
            headers={"X-API-Key": api_key},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["accepted"] == 1
        assert data["stored"] is True

    def test_ingest_empty_batch(self, client, auth_headers):
        api_key = self._create_api_key(client, auth_headers)
        resp = client.post("/api/v1/ingest",
            json={"events": []},
            headers={"X-API-Key": api_key},
        )
        assert resp.status_code == 400

    def test_ingest_no_api_key(self, client):
        resp = client.post("/api/v1/ingest", json={"events": [
            {"timestamp": "2024-01-01T00:00:00Z", "user": "x", "ip": "1.1.1.1",
             "action": "a", "status": "s", "resource": "r"}
        ]})
        assert resp.status_code == 401

    def test_ingest_invalid_api_key(self, client):
        resp = client.post("/api/v1/ingest",
            json={"events": [
                {"timestamp": "2024-01-01T00:00:00Z", "user": "x", "ip": "1.1.1.1",
                 "action": "a", "status": "s", "resource": "r"}
            ]},
            headers={"X-API-Key": "tf_live_invalid_key_here"},
        )
        assert resp.status_code == 401

    def test_ingest_over_1000_events(self, client, auth_headers):
        api_key = self._create_api_key(client, auth_headers)
        events = [{"timestamp": "2024-01-01T00:00:00Z", "user": "x", "ip": "1.1.1.1",
                    "action": "a", "status": "s", "resource": "r"}] * 1001
        resp = client.post("/api/v1/ingest",
            json={"events": events},
            headers={"X-API-Key": api_key},
        )
        assert resp.status_code == 400


# ─── Protected Data Endpoints ────────────────────────────────────────────────

class TestProtectedEndpoints:
    """Ensure all data endpoints require authentication."""

    PROTECTED_GETS = [
        "/api/events",
        "/api/stats",
        "/api/incidents",
        "/api/metrics/mttd-mttr",
        "/api/attack-graph",
        "/api/attack-chains",
        "/api/ml-metrics",
        "/api/threat-intel/known-bad",
        "/api/geo-distribution",
        "/api/mitre/techniques",
        "/api/explainability",
        "/api/prediction",
        "/api/events/mitre",
        "/api/ueba/profiles",
        "/api/feedback/stats",
        "/api/model/drift",
        "/api/adversarial/results",
        "/api/playbooks",
        "/api/osint/feeds",
        "/api/telegram/status",
        "/api/keys",
    ]

    @pytest.mark.parametrize("endpoint", PROTECTED_GETS)
    def test_get_requires_auth(self, client, endpoint):
        resp = client.get(endpoint)
        assert resp.status_code == 401, f"{endpoint} should require auth"

    def test_events_with_auth(self, client, auth_headers):
        resp = client.get("/api/events", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "data" in data
        assert "total" in data

    def test_stats_with_auth(self, client, auth_headers):
        resp = client.get("/api/stats", headers=auth_headers)
        assert resp.status_code == 200
        assert "total_events" in resp.json()

    def test_incidents_with_auth(self, client, auth_headers):
        resp = client.get("/api/incidents", headers=auth_headers)
        assert resp.status_code == 200

    def test_incident_not_found(self, client, auth_headers):
        resp = client.get("/api/incidents/99999", headers=auth_headers)
        assert resp.status_code == 404


# ─── Public Routes ────────────────────────────────────────────────────────────

class TestPublicRoutes:
    def test_root(self, client):
        resp = client.get("/")
        assert resp.status_code == 200
        assert "online" in resp.json()["status"]

    def test_health(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "healthy"


# ─── Attack Surface Management Endpoints ─────────────────────────────────────

class TestAttackSurfaceEndpoints:
    def test_trigger_scan_validation_and_success(self, client, auth_headers, monkeypatch):
        import src.net_safety as net_safety
        monkeypatch.setattr(net_safety, "resolve_public_ips", lambda host: (True, ["93.184.216.34"], "ok"))
        # 1. Invalid domain check
        resp = client.post("/api/attack-surface/scan", json={"target_domain": ""}, headers=auth_headers)
        assert resp.status_code == 400
        assert "non-empty" in resp.json()["detail"].lower()

        # 2. Success scan trigger (returns scan ID)
        resp = client.post("/api/attack-surface/scan", json={"target_domain": "example.com"}, headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["success"] is True
        assert "scan_id" in data
        assert data["message"] == "Scan enqueued"

        # 3. Retrieve scans
        resp_scans = client.get("/api/attack-surface/scans", headers=auth_headers)
        assert resp_scans.status_code == 200
        scans_data = resp_scans.json()["data"]
        assert len(scans_data) > 0
        assert scans_data[0]["target_domain"] == "example.com"

    def test_get_scan_details_and_not_found(self, client, auth_headers, monkeypatch):
        import src.net_safety as net_safety
        monkeypatch.setattr(net_safety, "resolve_public_ips", lambda host: (True, ["93.184.216.34"], "ok"))
        # 1. Not found check
        resp = client.get("/api/attack-surface/scans/99999", headers=auth_headers)
        assert resp.status_code == 404

        # 2. Create scan
        resp_trigger = client.post("/api/attack-surface/scan", json={"target_domain": "test-details.com"}, headers=auth_headers)
        scan_id = resp_trigger.json()["scan_id"]

        # 3. Get scan details
        resp_details = client.get(f"/api/attack-surface/scans/{scan_id}", headers=auth_headers)
        assert resp_details.status_code == 200
        details_data = resp_details.json()
        assert details_data["data"]["id"] == scan_id
        assert "assets" in details_data
        assert "findings" in details_data

    def test_get_assets_and_findings(self, client, auth_headers):
        # Assets GET
        resp_assets = client.get("/api/attack-surface/assets", headers=auth_headers)
        assert resp_assets.status_code == 200
        assert "data" in resp_assets.json()

        # Findings GET
        resp_findings = client.get("/api/attack-surface/findings", headers=auth_headers)
        assert resp_findings.status_code == 200
        assert "data" in resp_findings.json()

    def test_schedule_management(self, client, auth_headers):
        # 1. Trigger schedule creation
        resp = client.post("/api/attack-surface/schedule", json={"target_domain": "sched.com", "frequency": "daily"}, headers=auth_headers)
        assert resp.status_code == 200
        sched_data = resp.json()["data"]
        assert sched_data["target_domain"] == "sched.com"
        assert sched_data["frequency"] == "daily"
        sched_id = sched_data["id"]

        # 2. Invalid frequency check
        resp_bad = client.post("/api/attack-surface/schedule", json={"target_domain": "sched.com", "frequency": "yearly"}, headers=auth_headers)
        assert resp_bad.status_code == 400

        # 3. Retrieve schedules
        resp_list = client.get("/api/attack-surface/schedules", headers=auth_headers)
        assert resp_list.status_code == 200
        schedules = resp_list.json()["data"]
        assert any(s["id"] == sched_id for s in schedules)

        # 4. Delete schedule
        resp_del = client.delete(f"/api/attack-surface/schedules/{sched_id}", headers=auth_headers)
        assert resp_del.status_code == 200
        assert resp_del.json()["success"] is True

        # 5. Delete non-existent schedule
        resp_del_bad = client.delete(f"/api/attack-surface/schedules/{sched_id}", headers=auth_headers)
        assert resp_del_bad.status_code == 404

    def test_report_generation(self, client, auth_headers, monkeypatch):
        import src.net_safety as net_safety
        monkeypatch.setattr(net_safety, "resolve_public_ips", lambda host: (True, ["93.184.216.34"], "ok"))
        # 1. Non-existent scan report
        resp_bad = client.get("/api/attack-surface/scans/99999/report?format=pdf", headers=auth_headers)
        assert resp_bad.status_code == 404

        # 2. Bad format check
        resp_bad_format = client.get("/api/attack-surface/scans/99999/report?format=csv", headers=auth_headers)
        assert resp_bad_format.status_code == 400

        # 3. Create scan and test report formats
        resp_trigger = client.post("/api/attack-surface/scan", json={"target_domain": "report-test.com"}, headers=auth_headers)
        scan_id = resp_trigger.json()["scan_id"]

        # PDF Report
        resp_pdf = client.get(f"/api/attack-surface/scans/{scan_id}/report?format=pdf", headers=auth_headers)
        assert resp_pdf.status_code == 200
        assert "application/pdf" in resp_pdf.headers["content-type"]
        assert "Content-Disposition" in resp_pdf.headers
        assert len(resp_pdf.content) > 0

        # HTML Report
        resp_html = client.get(f"/api/attack-surface/scans/{scan_id}/report?format=html", headers=auth_headers)
        assert resp_html.status_code == 200
        assert "text/html" in resp_html.headers["content-type"]
        assert len(resp_html.content) > 0

        # JSON Report
        resp_json = client.get(f"/api/attack-surface/scans/{scan_id}/report?format=json", headers=auth_headers)
        assert resp_json.status_code == 200
        assert "application/json" in resp_json.headers["content-type"]
        assert "metadata" in resp_json.json()

    def test_security_timeline(self, client, auth_headers):
        # 1. Access security timeline endpoint
        resp = client.get("/api/security-timeline", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()["data"]
        assert isinstance(data, list)
        
        # 2. Check structure if findings/events exist
        for item in data:
            assert "timestamp" in item
            assert "phase" in item
            assert item["phase"] in ("before", "during", "after")
            assert "title" in item
            assert "description" in item
            assert "severity" in item
            assert "risk_score" in item
            assert "meta" in item

