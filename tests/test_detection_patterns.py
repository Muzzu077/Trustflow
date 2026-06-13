"""
Tests for the regex/heuristic detection engine in src/event_pipeline.py.
Each attack class the engine claims to cover gets a crafted payload asserting
both the predicted attack_type and the severity tier of the risk score.
Includes the stateful brute-force case (5th failed login within 5 minutes,
seeded through a real in-memory DB).
"""
from datetime import datetime, timedelta

import pytest

from src.event_pipeline import _analyze_sdk_event

HIGH = (66.0, 100.0)
MEDIUM = (31.0, 65.0)
LOW = (1.0, 30.0)


class _NoHistoryDB:
    """DB stub whose brute-force lookup always finds zero prior failures."""
    class _S:
        def query(self, *a, **k):
            return self

        def filter(self, *a, **k):
            return self

        def count(self):
            return 0

        def close(self):
            pass

    def Session(self):
        return self._S()


@pytest.mark.parametrize("action,status,resource,expected_type,tier", [
    # HIGH severity (66-100)
    ("GET",  "failure", "/search?q=1 UNION SELECT password FROM users", "sql_injection", HIGH),
    ("GET",  "failure", "/items?id=1' OR '1'='1",                       "sql_injection", HIGH),
    ("POST", "failure", "/login?u=admin'; DROP TABLE users",            "sql_injection", HIGH),
    ("GET",  "failure", "/ping?host=8.8.8.8; cat /etc/passwd",          "command_injection", HIGH),
    ("GET",  "failure", "/exec?cmd=`whoami`",                           "command_injection", HIGH),
    ("POST", "success", "/upload/shell.php",                            "malware_upload", HIGH),
    ("POST", "success", "/files/c99.php",                               "malware_upload", HIGH),
    ("GET",  "success", "/export/all?format=csv",                       "data_exfiltration", HIGH),
    ("GET",  "success", "/api/dump",                                    "data_exfiltration", HIGH),
    ("PUT",  "failure", "/api/users/role",                              "privilege_escalation", HIGH),
    ("POST", "failure", "/admin/promote?user=eve",                      "privilege_escalation", HIGH),
    # MEDIUM severity (31-65)
    ("GET",  "success", "/comment?text=<script>alert(1)</script>",      "xss", MEDIUM),
    ("GET",  "success", "/q?x=%3Cscript%3Ealert(1)%3C/script%3E",       "xss", MEDIUM),  # URL-encoded
    ("GET",  "failure", "/files?path=../../etc/passwd",                 "directory_traversal", MEDIUM),
    ("GET",  "failure", "/fetch?url=http://169.254.169.254/meta-data",  "ssrf", MEDIUM),
    ("GET",  "failure", "/.env",                                        "port_scan", MEDIUM),
    ("GET",  "failure", "/wp-admin",                                    "port_scan", MEDIUM),
    # LOW / normal traffic
    ("GET",  "success", "/products/42",                                 "normal", LOW),
    ("POST", "success", "/api/orders",                                  "normal", LOW),
])
def test_payload_classification(action, status, resource, expected_type, tier):
    result = _analyze_sdk_event(action, status, resource, "203.0.113.9", db=_NoHistoryDB())
    assert result["attack_type"] == expected_type
    lo, hi = tier
    assert lo <= result["risk_score"] <= hi, (
        f"risk {result['risk_score']} outside tier [{lo}, {hi}] for {expected_type}"
    )


@pytest.mark.parametrize("action_field,expected_type", [
    ("GET sql_injection",     "sql_injection"),
    ("POST xss_stored",       "xss"),
    ("GET command_injection", "command_injection"),
    ("POST file_upload",      "malware_upload"),
    ("GET file_inclusion",    "directory_traversal"),
])
def test_action_based_classification(action_field, expected_type):
    """Shippers embed the attack type in the action field — must be honored."""
    result = _analyze_sdk_event(action_field, "failure", "/anything", "198.51.100.7",
                                db=_NoHistoryDB())
    assert result["attack_type"] == expected_type


class TestBruteForceStateful:
    def _seed_failures(self, test_db, ip, n):
        base = {
            "user": "victim", "role": "user", "ip": ip, "action": "login",
            "status": "failure", "resource": "/login", "anomaly_score": 0.1,
            "risk_score": 15.0, "time_risk": 0, "role_risk": 0, "resource_risk": 0,
            "explanation": "failed login", "attack_type": "normal",
            "ml_confidence": 0.0, "country": "US", "threat_intel_score": 0.0,
            "threat_intel_reason": "", "response_actions": "", "tenant_id": None,
        }
        for i in range(n):
            ev = dict(base)
            ev["timestamp"] = datetime.utcnow() - timedelta(seconds=30 * (i + 1))
            test_db.insert_event(ev)

    def test_fifth_failed_login_flags_brute_force(self, test_db):
        ip = "203.0.113.66"
        self._seed_failures(test_db, ip, 4)
        result = _analyze_sdk_event("login", "failure", "/login", ip, db=test_db)
        assert result["attack_type"] == "brute_force"
        assert result["risk_score"] >= 66.0

    def test_first_failed_login_stays_normal(self, test_db):
        result = _analyze_sdk_event("login", "failure", "/login", "203.0.113.77", db=test_db)
        assert result["attack_type"] == "normal"
        assert result["risk_score"] <= 30.0

    def test_old_failures_do_not_count(self, test_db):
        """Failures older than the 5-minute window must not trigger brute force."""
        ip = "203.0.113.88"
        base_ts = datetime.utcnow() - timedelta(minutes=30)
        for i in range(6):
            test_db.insert_event({
                "timestamp": base_ts - timedelta(seconds=i), "user": "victim",
                "role": "user", "ip": ip, "action": "login", "status": "failure",
                "resource": "/login", "anomaly_score": 0.1, "risk_score": 15.0,
                "time_risk": 0, "role_risk": 0, "resource_risk": 0,
                "explanation": "old failure", "attack_type": "normal",
                "ml_confidence": 0.0, "country": "US", "threat_intel_score": 0.0,
                "threat_intel_reason": "", "response_actions": "", "tenant_id": None,
            })
        result = _analyze_sdk_event("login", "failure", "/login", ip, db=test_db)
        assert result["attack_type"] == "normal"
