"""
TrustFlow — Shared SDK Event Pipeline

The full per-event ingestion pipeline (threat analysis → UEBA → persistence →
incident response) extracted from api/main.py so it can run either inline in
the API (sync fallback) or in the background ingest worker (async path).

`process_sdk_event` is synchronous and does NOT broadcast to WebSockets —
it returns the `live_payload` dict so the caller (API endpoint or worker)
decides how to deliver it to live subscribers.
"""
import json
import os
import random as _random
import re as _re
from datetime import datetime, timedelta
from urllib.parse import unquote as _url_decode

from src.ueba import analyze_event_ueba
from utils.gemini_client import generate_security_summary
from utils.alert_dispatcher import dispatch_alert, dispatch_alert_for_user


def _get_db():
    """Resolve the global db dynamically so test monkeypatching works."""
    from src import database as _database
    return _database.db


def _parse_sdk_timestamp(ts_str: str):
    """Parse an ISO timestamp string into a datetime. Tolerates Z suffix and various formats."""
    if not ts_str:
        return datetime.utcnow()
    ts_str = ts_str.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(ts_str)
        if dt.tzinfo:
            dt = dt.replace(tzinfo=None)  # store as naive UTC
        return dt
    except Exception:
        return datetime.utcnow()


def _map_http_status(status_str: str) -> str:
    """Normalize status values from SDK."""
    s = str(status_str).lower().strip()
    if s in ("success", "ok", "200", "201", "204", "301", "302"):
        return "success"
    if s in ("failure", "error", "fail", "denied"):
        return "failure"
    # If it looks like a numeric status code
    try:
        code = int(s)
        return "success" if 200 <= code < 400 else "failure"
    except ValueError:
        return s


# Patterns for lightweight threat detection on SDK-ingested events
# Severity tiers: LOW (1-30), MEDIUM (31-65), HIGH (66-100)
_THREAT_PATTERNS = {
    # ── HIGH severity (risk 66-100) — critical attacks ────────────────────────
    "sql_injection": {
        "patterns": [r"['\"].*OR.*['\"]", r"UNION\s+SELECT", r"--\s*$", r"1\s*=\s*1", r"DROP\s+TABLE", r";\s*DELETE", r";\s*INSERT", r"SLEEP\(", r"BENCHMARK\("],
        "risk": 78, "confidence": 0.85,
    },
    "command_injection": {
        "patterns": [r";\s*cat\b", r";\s*ls\b", r"\|\s*cat\b", r"&&\s*rm\b", r"`whoami`", r"\$\(id\)", r"\|\s*nc\s", r";\s*wget\s", r";\s*curl\s", r";\s*python", r";\s*bash", r";\s*sh\b", r"\|\s*sh\b", r";\s*id\b"],
        "risk": 80, "confidence": 0.88,
    },
    "malware_upload": {
        "patterns": [r"upload.*\.php", r"\.jsp$", r"\.asp$", r"\.exe$", r"webshell", r"c99\.php", r"r57\.php", r"shell\.(php|jsp|asp)", r"cmd\.(php|jsp)", r"backdoor"],
        "risk": 80, "confidence": 0.90,
    },
    "data_exfiltration": {
        "patterns": [r"/export/all", r"/download/dump", r"/api/dump", r"/backup", r"/api/export.*all", r"/db/export"],
        "risk": 78, "confidence": 0.78,
    },
    "privilege_escalation": {
        "patterns": [r"/admin/config", r"/api/users/role", r"/admin/users/role", r"/api/admin", r"/admin/settings", r"/sudo", r"/api/permissions", r"/admin/promote", r"/api/role", r"/users/role", r"/change.?role", r"/elevate", r"/api/users/admin"],
        "risk": 75, "confidence": 0.78,
    },
    # ── MEDIUM severity (risk 31-65) — moderate threats ───────────────────────
    "xss": {
        "patterns": [r"<script", r"javascript:", r"onerror\s*=", r"onload\s*=", r"alert\(", r"document\.cookie", r"<img\s+src.*onerror"],
        "risk": 48, "confidence": 0.70,
    },
    "directory_traversal": {
        "patterns": [r"\.\./", r"\.\.\\", r"\.\.%2[fF]", r"/proc/self"],
        "risk": 52, "confidence": 0.72,
    },
    "ssrf": {
        "patterns": [r"url=http", r"redirect=http", r"@169\.254", r"@127\.0\.0\.1", r"localhost%3A", r"url=file://"],
        "risk": 55, "confidence": 0.68,
    },
    "port_scan": {
        "patterns": [r"/robots\.txt", r"/\.env", r"/\.git", r"/wp-admin", r"/phpinfo", r"/actuator", r"/\.htaccess", r"/server-status", r"/api-docs", r"/swagger", r"/wp-login", r"/xmlrpc"],
        "risk": 35, "confidence": 0.55,
    },
}

_COMPILED_PATTERNS = {}
for _atype, _cfg in _THREAT_PATTERNS.items():
    _COMPILED_PATTERNS[_atype] = {
        "regexes": [_re.compile(p, _re.IGNORECASE) for p in _cfg["patterns"]],
        "risk": _cfg["risk"],
        "confidence": _cfg["confidence"],
    }


def _analyze_sdk_event(action: str, status: str, resource: str, ip: str, db=None) -> dict:
    """Lightweight threat detection for SDK events. Returns risk_score, attack_type, explanation, confidence.
    Each event receives a unique risk score via ±jitter for dashboard diversity.
    """
    if db is None:
        db = _get_db()
    # URL-decode resource so patterns match encoded payloads (e.g., %3Cscript → <script)
    resource_lower = _url_decode((resource or "")).lower()
    action_lower = (action or "").lower()
    action_upper = (action or "").upper()
    is_failure = status == "failure"

    # ── Action-based classification (shipper embeds attack type in action field) ──
    # Action format example: "GET sql_injection", "POST xss_stored", etc.
    _ACTION_ATTACK_MAP = {
        "sql_injection": "sql_injection", "sqli": "sql_injection", "sqli_blind": "sql_injection",
        "xss_reflected": "xss", "xss_stored": "xss", "xss_dom": "xss",
        "command_injection": "command_injection",
        "file_inclusion": "directory_traversal",
        "file_upload": "malware_upload",
        "csrf": "xss",  # CSRF mapped to medium tier
        "weak_session": "port_scan",  # Weak session mapped to medium tier
        "brute_force": "brute_force",
    }
    for action_keyword, mapped_type in _ACTION_ATTACK_MAP.items():
        if action_keyword in action_lower:
            cfg = _COMPILED_PATTERNS.get(mapped_type)
            if cfg:
                base_risk = cfg["risk"]
                if base_risk >= 66:
                    jitter = _random.uniform(-10, 10)
                    risk = max(66.0, min(100.0, base_risk + jitter))
                    if is_failure:
                        risk = min(100.0, risk + 5)
                else:
                    jitter = _random.uniform(-8, 8)
                    risk = max(31.0, min(65.0, base_risk + jitter))
                    if is_failure:
                        risk = min(65.0, risk + 4)
                return {
                    "risk_score": round(float(risk), 1),
                    "attack_type": mapped_type,
                    "ml_confidence": round(cfg["confidence"] + _random.uniform(-0.05, 0.05), 2),
                    "explanation": f"Attack detected via action classification: {action} {resource} from {ip} — {mapped_type.replace('_', ' ')}",
                }
            break

    # Check resource against threat patterns (URL-based detection)
    for attack_type, cfg in _COMPILED_PATTERNS.items():
        for regex in cfg["regexes"]:
            if regex.search(resource_lower):
                base_risk = cfg["risk"]
                # Determine tier boundaries for jitter clamping
                if base_risk >= 66:
                    # HIGH tier: jitter within 66-100
                    jitter = _random.uniform(-10, 10)
                    risk = max(66.0, min(100.0, base_risk + jitter))
                    if is_failure:
                        risk = min(100.0, risk + 5)
                else:
                    # MEDIUM tier: jitter within 31-65
                    jitter = _random.uniform(-8, 8)
                    risk = max(31.0, min(65.0, base_risk + jitter))
                    if is_failure:
                        risk = min(65.0, risk + 4)
                return {
                    "risk_score": round(float(risk), 1),
                    "attack_type": attack_type,
                    "ml_confidence": round(cfg["confidence"] + _random.uniform(-0.05, 0.05), 2),
                    "explanation": f"Suspicious pattern detected in {action_upper} {resource} from {ip} — possible {attack_type.replace('_', ' ')}",
                }

    # Privilege escalation heuristic: PUT/PATCH to role/admin/permission endpoints
    priv_paths = ("/role", "/admin", "/permission", "/promote", "/elevate", "/users/role")
    if action_upper in ("PUT", "PATCH", "POST") and any(p in resource_lower for p in priv_paths):
        return {
            "risk_score": round(75.0 + _random.uniform(-8, 10), 1),
            "attack_type": "privilege_escalation",
            "ml_confidence": 0.78,
            "explanation": f"Potential privilege escalation: {action_upper} {resource} from {ip}",
        }

    # Brute force heuristic: failed auth attempt — HIGH tier.
    # Matches both HTTP-method style (action="POST", resource="/login") and
    # semantic style (action="login"/"signin") that SDKs commonly send.
    auth_paths = ("/login", "/signin", "/auth", "/api/auth", "/oauth", "/token")
    _semantic_auth = {"login", "signin", "authenticate", "auth", "password", "logon"}
    is_http_auth_post = action_upper == "POST" and any(p in resource_lower for p in auth_paths)
    is_semantic_auth  = action_lower in _semantic_auth
    if is_failure and (is_http_auth_post or is_semantic_auth):
        # Query recent auth failures from this IP in the last 5 minutes to confirm brute force
        from src.database import LogEvent
        recent_failures = 0
        session = None
        try:
            session = db.Session()
            five_minutes_ago = datetime.utcnow() - timedelta(minutes=5)
            # Count other failed events from the same IP that represent failed logins
            recent_failures = session.query(LogEvent).filter(
                LogEvent.ip == ip,
                LogEvent.timestamp >= five_minutes_ago,
                LogEvent.status == "failure"
            ).count()
        except Exception:
            recent_failures = 0
        finally:
            if session is not None:
                session.close()

        # If they have had at least 4 previous failures (making this the 5th attempt), flag brute force
        if recent_failures >= 4:
            return {
                "risk_score": round(80.0 + _random.uniform(0, 15), 1),
                "attack_type": "brute_force",
                "ml_confidence": 0.92,
                "explanation": f"Active credential brute-force attack detected from {ip} — {recent_failures + 1} failed attempts in last 5 minutes.",
            }
        else:
            # Otherwise, it's just a normal failed login (elevated risk, but classified as "normal")
            return {
                "risk_score": round(15.0 + _random.uniform(-3, 8), 1),
                "attack_type": "normal",
                "ml_confidence": 0.0,
                "explanation": f"Single failed authentication attempt from {ip} — {action_upper} {resource} (Attempts: {recent_failures + 1}/5)",
            }

    # Normal traffic baseline — LOW tier (1-30), unique per event
    base = 12.0 if is_failure else 5.0
    if action_upper in ("DELETE", "PUT", "PATCH"):
        base += 8.0
    if action_upper == "POST":
        base += 4.0
    base += _random.uniform(-3, 8)
    base = max(1.0, min(30.0, base))

    return {
        "risk_score": round(base, 1),
        "attack_type": "normal",
        "ml_confidence": 0.0,
        "explanation": f"SDK event from {ip} — {action_upper} {resource}",
    }


def _ip_to_country(ip: str) -> str:
    """Lightweight IP-to-country mapping using first octet heuristics + known ranges."""
    if not ip or ip in ("unknown", "127.0.0.1", "::1"):
        return "LOCAL"
    parts = ip.split(".")
    if len(parts) != 4:
        return "UNKNOWN"
    try:
        o1, o2 = int(parts[0]), int(parts[1])
    except ValueError:
        return "UNKNOWN"
    # Private ranges
    if o1 == 10 or (o1 == 172 and 16 <= o2 <= 31) or (o1 == 192 and o2 == 168):
        return "LOCAL"
    # Common geo heuristics based on IP allocation blocks
    _GEO_MAP = {
        (1, 50): "US", (51, 80): "EU", (81, 95): "EU", (96, 120): "US",
        (121, 130): "JP", (131, 145): "JP", (146, 160): "US", (161, 175): "US",
        (176, 185): "RU", (186, 190): "BR", (191, 195): "EU", (196, 200): "ZA",
        (201, 210): "CN", (211, 220): "KR", (221, 230): "CN", (231, 240): "US",
    }
    for (lo, hi), country in _GEO_MAP.items():
        if lo <= o1 <= hi:
            return country
    return "US"


def _ml_verdict_override(analysis: dict, ev: dict, ts) -> dict:
    """Optional ensemble second opinion, gated by ENABLE_ML_INGEST.

    Only overrides when the regex engine said "normal" but the ensemble is
    confident (>70%) the event is an attack — regex verdicts always win.
    """
    if os.getenv("ENABLE_ML_INGEST", "false").lower() not in ("1", "true", "yes"):
        return analysis
    if analysis.get("attack_type") != "normal":
        return analysis
    try:
        import pandas as pd
        from src.ensemble_engine import predict_ensemble
        row = pd.DataFrame([{
            "user": ev.get("user") or "anonymous",
            "role": "sdk",
            "action": ev.get("action") or "unknown",
            "status": ev.get("status") or "",
            "resource": ev.get("resource") or "/",
            "hour": ts.hour if ts else 0,
        }])
        verdict = predict_ensemble(row)
        cls = verdict.get("predicted_class", "unknown")
        conf = float(verdict.get("confidence", 0) or 0)
        if cls not in ("normal", "unknown", "") and conf > 70.0:
            return {
                "risk_score": round(max(66.0, min(100.0, conf)), 1),
                "attack_type": cls,
                "ml_confidence": round(conf / 100.0, 2),
                "explanation": f"ML ensemble flagged event as {cls} ({conf:.1f}% confidence) — regex engine saw normal traffic",
            }
    except Exception:
        pass
    return analysis


# Risk-tier clamps so UEBA boosts don't cross severity tier boundaries
_MEDIUM_ATTACKS = {"xss", "directory_traversal", "ssrf", "port_scan"}
_HIGH_ATTACKS = {"sql_injection", "command_injection", "malware_upload",
                 "data_exfiltration", "privilege_escalation", "brute_force"}


def process_sdk_event(ev: dict, tenant_id: int, application_id, db) -> tuple:
    """Run the full ingestion pipeline for one SDK event.

    `ev` is a plain dict: {timestamp, user, ip, action, status, resource}.
    Returns (event_id, incident_id, live_payload) — live_payload is None when
    the event was not stored; the caller is responsible for broadcasting it.
    """
    status_normalized = _map_http_status(ev.get("status", ""))
    analysis = _analyze_sdk_event(ev.get("action", ""), status_normalized,
                                  ev.get("resource", ""), ev.get("ip", ""), db=db)
    ts = _parse_sdk_timestamp(ev.get("timestamp", ""))
    country = _ip_to_country(ev.get("ip", ""))
    analysis = _ml_verdict_override(analysis, ev, ts)
    risk = analysis["risk_score"]

    # UEBA analysis — build user profiles and detect anomalies
    try:
        ueba_event = {
            "user": ev.get("user") or "anonymous",
            "ip": ev.get("ip") or "unknown",
            "country": country,
            "action": ev.get("action") or "unknown",
            "resource": ev.get("resource") or "/",
            "hour": ts.hour if ts else 0,
            "timestamp": ts.isoformat() if ts else "",
        }
        ueba_anomalies = analyze_event_ueba(ueba_event)
        for anomaly in ueba_anomalies:
            risk = min(100, risk + anomaly.get("risk_boost", 0))
    except Exception:
        pass

    # Clamp risk to severity tier so UEBA boosts don't cross tier boundaries
    atype = analysis["attack_type"]
    if atype == "normal":
        risk = min(risk, 30.0)
    elif atype in _MEDIUM_ATTACKS:
        risk = max(31.0, min(risk, 65.0))
    elif atype in _HIGH_ATTACKS:
        risk = max(66.0, risk)

    event_dict = {
        "timestamp": ts,
        "user": ev.get("user") or "anonymous",
        "role": "sdk",
        "ip": ev.get("ip") or "unknown",
        "action": ev.get("action") or "unknown",
        "status": status_normalized,
        "resource": ev.get("resource") or "/",
        "anomaly_score": 0.0,
        "risk_score": risk,
        "time_risk": 0.0,
        "role_risk": 0.0,
        "resource_risk": 0.0,
        "explanation": analysis["explanation"],
        "attack_type": analysis["attack_type"],
        "ml_confidence": analysis["ml_confidence"],
        "country": country,
        "threat_intel_score": 0.0,
        "threat_intel_reason": "",
        "response_actions": "",
        "tenant_id": tenant_id,
        "application_id": application_id,
    }

    event_id, incident_id = db.insert_event(event_dict)
    live_payload = None
    if event_id:
        live_payload = {
            "type": "new_event",
            "data": {
                "id": event_id,
                "timestamp": ts.isoformat() if ts else datetime.utcnow().isoformat(),
                "user": event_dict["user"],
                "action": event_dict["action"],
                "ip": event_dict["ip"],
                "risk_score": round(event_dict["risk_score"] or 0, 1),
                "attack_type": event_dict["attack_type"] or "unknown",
                "country": event_dict["country"] or "UNKNOWN",
                "status": event_dict["status"],
                "resource": event_dict["resource"],
            },
        }
        # Phase 4: stream to Kafka if KAFKA_BROKERS is configured (no-op otherwise)
        try:
            from src.kafka_stream import publish_event, is_enabled
            if is_enabled():
                publish_event(event_dict, incident_id or 0)
        except Exception:
            pass
        # Phase 4: mirror to Neo4j if configured
        try:
            from src.attack_graph_neo4j import upsert_event as neo_upsert, is_configured as neo_ready
            if neo_ready() and (event_dict.get("risk_score") or 0) >= 30:
                neo_upsert(event_dict, tenant_id=tenant_id)
        except Exception:
            pass

    if incident_id:
        # Generate AI summary for high-risk incidents
        try:
            ai_summary = generate_security_summary(event_dict)
            if ai_summary:
                db.update_incident_note(incident_id, ai_summary, tenant_id=tenant_id)
        except Exception:
            pass
        # SOAR Auto-Response — sets responded_at for MTTD/MTTR metrics
        response_json = ""
        try:
            from src.soar_playbooks import execute_playbook
            soar_result = execute_playbook(event_dict, incident_id)
            response_json = json.dumps(
                [a.get("action", "") for a in soar_result.get("actions_taken", [])]
            )
            db.update_incident_response(incident_id, response_json, tenant_id=tenant_id)
        except Exception:
            pass
        # Dispatch alerts to the tenant's configured channels (multi-tenant)
        prefs = None
        try:
            prefs = db.get_notification_preferences(tenant_id)
            if prefs:
                dispatch_alert_for_user(
                    event_dict, incident_id,
                    user=None, prefs=prefs,
                    response_actions=response_json,
                )
            else:
                # Legacy fallback: global env-based dispatch (admin/system events)
                dispatch_alert(event_dict, incident_id, response_json)
        except Exception:
            pass
        # SIEM export — push to customer's Splunk/Elastic/Datadog
        try:
            if prefs and prefs.enable_siem:
                from src.siem_export import export_event
                export_event(prefs, event_dict, incident_id)
        except Exception:
            pass
        # Custom playbooks — run any tenant-defined SOAR flows that match
        try:
            from src.playbook_runner import run_matching_playbooks
            run_matching_playbooks(
                event_dict, incident_id,
                tenant_id=tenant_id,
                application_id=event_dict.get("application_id"),
                db=db, prefs=prefs,
            )
        except Exception:
            pass

    return event_id, incident_id, live_payload
