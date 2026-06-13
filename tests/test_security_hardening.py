"""
Tests for Phase 1 security hardening:
- password policy on /api/auth/register
- per-IP rate limiting on auth endpoints (Redis-backed, fail-open)
- SSRF guard for custom playbook webhooks
"""
import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(test_db, monkeypatch):
    import api.main as api_main
    monkeypatch.setattr(api_main, "db", test_db)
    return TestClient(api_main.app, raise_server_exceptions=False)


class TestPasswordPolicy:
    @pytest.mark.parametrize("password", [
        "short1",        # < 8 chars
        "12345678",      # no letter
        "abcdefgh",      # no digit
        "",              # empty
    ])
    def test_weak_passwords_rejected(self, client, password):
        resp = client.post("/api/auth/register", json={
            "email": f"weak-{len(password)}@example.com",
            "password": password,
        })
        assert resp.status_code == 400

    def test_strong_password_accepted(self, client):
        resp = client.post("/api/auth/register", json={
            "email": "strong@example.com",
            "password": "GoodPass123",
        })
        assert resp.status_code == 200


class TestAuthRateLimit:
    def test_login_rate_limited(self, client, monkeypatch):
        from src import redis_cache
        monkeypatch.setattr(redis_cache, "incr_with_window", lambda key, window: 999)
        resp = client.post("/api/auth/login", json={
            "email": "x@y.com", "password": "whatever123",
        })
        assert resp.status_code == 429
        assert "Retry-After" in resp.headers

    def test_register_rate_limited(self, client, monkeypatch):
        from src import redis_cache
        monkeypatch.setattr(redis_cache, "incr_with_window", lambda key, window: 999)
        resp = client.post("/api/auth/register", json={
            "email": "rl@y.com", "password": "GoodPass123",
        })
        assert resp.status_code == 429

    def test_fail_open_without_redis(self, client, monkeypatch):
        # incr_with_window returns 0 when Redis is unavailable -> no limiting
        from src import redis_cache
        monkeypatch.setattr(redis_cache, "incr_with_window", lambda key, window: 0)
        resp = client.post("/api/auth/login", json={
            "email": "nobody@example.com", "password": "whatever123",
        })
        assert resp.status_code == 401  # normal auth failure, not 429


class TestWebhookSSRFGuard:
    def _patch_resolver(self, monkeypatch, addresses):
        import socket
        def fake_getaddrinfo(host, port, *args, **kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, 0)) for addr in addresses]
        monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    @pytest.mark.parametrize("url", [
        "file:///etc/passwd",
        "ftp://example.com/x",
        "gopher://example.com",
        "not a url at all://",
    ])
    def test_bad_schemes_rejected(self, url):
        from src.playbook_runner import _is_url_allowed
        allowed, _ = _is_url_allowed(url)
        assert allowed is False

    @pytest.mark.parametrize("addr", [
        "127.0.0.1",       # loopback
        "10.0.0.5",        # RFC1918
        "192.168.1.10",    # RFC1918
        "172.16.0.1",      # RFC1918
        "169.254.169.254", # cloud metadata / link-local
        "0.0.0.0",         # unspecified
    ])
    def test_private_addresses_rejected(self, monkeypatch, addr):
        from src.playbook_runner import _is_url_allowed
        self._patch_resolver(monkeypatch, [addr])
        allowed, reason = _is_url_allowed("http://internal.example.com/hook")
        assert allowed is False
        assert "blocked" in reason

    def test_public_address_allowed(self, monkeypatch):
        from src.playbook_runner import _is_url_allowed
        self._patch_resolver(monkeypatch, ["93.184.216.34"])
        allowed, reason = _is_url_allowed("https://hooks.example.com/notify")
        assert allowed is True

    def test_unresolvable_host_rejected(self, monkeypatch):
        import socket
        from src.playbook_runner import _is_url_allowed
        def boom(host, port, *args, **kwargs):
            raise socket.gaierror("no such host")
        monkeypatch.setattr(socket, "getaddrinfo", boom)
        allowed, _ = _is_url_allowed("http://does-not-exist.invalid/")
        assert allowed is False

    def test_webhook_step_blocks_private_url(self, monkeypatch):
        from src.playbook_runner import _exec_step
        self._patch_resolver(monkeypatch, ["169.254.169.254"])
        result = _exec_step(
            {"type": "run_webhook", "params": {"url": "http://metadata.internal/latest"}},
            {"ip": "1.2.3.4", "user": "x"}, incident_id=1, db=None, prefs=None,
        )
        assert result["status"] == "failed"
        assert "blocked" in result["message"]
