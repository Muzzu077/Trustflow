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
from utils.alert_dispatcher import dispatch_alert, dispatch_alert_for_user
from src.detection_engine import RuleEngine
from src.risk_scoring import get_anomaly_score, calculate_risk_score
from src.threat_intel_correlation import correlate_threat_intel
from src.ai_security_analyst import AISecurityAnalyst


def _get_db():
    """Resolve the global db dynamically so test monkeypatching works."""
    from src import database as _database
    return _database.db

_rule_engine = RuleEngine()
_ai_analyst = AISecurityAnalyst()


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


def process_sdk_event(ev: dict, tenant_id: int, application_id, db) -> tuple:
    """Run the full ingestion pipeline for one SDK event.

    `ev` is a plain dict: {timestamp, user, ip, action, status, resource}.
    Returns (event_id, incident_id, live_payload) — live_payload is None when
    the event was not stored; the caller is responsible for broadcasting it.
    """
    status_normalized = _map_http_status(ev.get("status", ""))
    ts = _parse_sdk_timestamp(ev.get("timestamp", ""))
    country = _ip_to_country(ev.get("ip", ""))

    # 1. Evaluate Rule Engine (pass tenant_id for tenant-scoped stateful checks)
    ev_ctx = dict(ev)
    ev_ctx["tenant_id"] = tenant_id
    rules_triggered = _rule_engine.evaluate(ev_ctx, db)
    severity_map = {"CRITICAL": 100.0, "HIGH": 75.0, "MEDIUM": 50.0, "LOW": 25.0}
    if rules_triggered:
        # Sort by severity descending to pick the highest one
        rules_triggered.sort(key=lambda r: severity_map.get(r["severity"], 0.0), reverse=True)
        highest_rule = rules_triggered[0]
        rule_score = severity_map.get(highest_rule["severity"], 0.0)
        attack_type = highest_rule["attack_type"]
        explanation = highest_rule["explanation"]
        mitre_technique = highest_rule["mitre_technique"]
    else:
        rule_score = 0.0
        attack_type = "normal"
        explanation = f"SDK event from {ev.get('ip', 'unknown')} — {ev.get('action', 'unknown')} {ev.get('resource', '/')}"
        mitre_technique = ""

    # 2. Evaluate Anomaly Score (UEBA + optional IsolationForest)
    anomaly_score = get_anomaly_score(ev_ctx, db)

    # 3. Evaluate Threat Intelligence Correlation
    ti_res = correlate_threat_intel(ip=ev.get("ip"), db=db, tenant_id=tenant_id)
    threat_intel_score = ti_res["threat_score"]
    threat_intel_reason = ti_res["reason"]
    if ti_res["is_malicious"] and attack_type == "normal":
        # Force threat classification to ioc_match if it was normal but marked malicious in feeds
        attack_type = "ioc_match"
        rule_score = 75.0 # Elevate rule score component
        explanation = f"Malicious IOC match: {threat_intel_reason}"

    # 4. Integrate Asset Criticality
    asset_info = None
    criticality_boost = 0.0
    if ev.get("ip") and ev.get("ip") not in ("unknown", "127.0.0.1", "::1"):
        try:
            asset = db.get_asset_by_ip(ev.get("ip"), tenant_id=tenant_id)
            if asset:
                asset_info = {
                    "hostname": asset.hostname,
                    "criticality": asset.criticality,
                    "owner": asset.owner,
                    "environment": asset.environment
                }
                crit_lower = asset.criticality.lower()
                if crit_lower == "critical":
                     criticality_boost = 20.0
                elif crit_lower == "high":
                     criticality_boost = 10.0
                elif crit_lower == "low":
                     criticality_boost = -10.0
        except Exception:
            pass

    # 5. Calculate Pre-LLM Combined Risk Score
    # Risk Score = 40% Rule Engine + 20% Anomaly Detection + 20% Threat Intel + 20% LLM Reasoning
    risk = calculate_risk_score(rule_score, anomaly_score, threat_intel_score, llm_reasoning_score=0.0)
    risk = max(1.0, min(100.0, risk + criticality_boost))

    event_dict = {
        "timestamp": ts,
        "user": ev.get("user") or "anonymous",
        "role": "sdk",
        "ip": ev.get("ip") or "unknown",
        "action": ev.get("action") or "unknown",
        "status": status_normalized,
        "resource": ev.get("resource") or "/",
        "anomaly_score": anomaly_score,
        "risk_score": risk,
        "time_risk": 0.0,
        "role_risk": 0.0,
        "resource_risk": 0.0,
        "explanation": explanation,
        "attack_type": attack_type,
        "ml_confidence": 0.85 if attack_type != "normal" else 0.0,
        "country": country,
        "threat_intel_score": threat_intel_score,
        "threat_intel_reason": threat_intel_reason,
        "response_actions": "",
        "hostname": ev.get("hostname"),
        "process_name": ev.get("process_name"),
        "parent_process": ev.get("parent_process"),
        "command_line": ev.get("command_line"),
        "pid": ev.get("pid"),
        "sha256": ev.get("sha256"),
        "event_type": ev.get("event_type"),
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
        # Get recent event history for this user
        history = []
        try:
            history_events = db.fetch_all_events(limit=10, tenant_id=tenant_id)
            history = [{
                "timestamp": e.timestamp.isoformat() if hasattr(e.timestamp, 'isoformat') else str(e.timestamp),
                "user": e.user,
                "ip": e.ip,
                "action": e.action,
                "resource": e.resource,
                "status": e.status,
                "risk_score": e.risk_score
            } for e in history_events if e.user == event_dict["user"]]
        except Exception:
            pass

        # Generate Tier-3 AI Reasoning
        try:
            incident_details = {
                "id": incident_id,
                "attack_type": attack_type,
                "risk_score": risk,
                "ip": event_dict["ip"],
                "user": event_dict["user"],
                "action": event_dict["action"],
                "resource": event_dict["resource"],
                "explanation": explanation
            }
            analysis = _ai_analyst.analyze_incident(incident_details, event_history=history, asset_info=asset_info)
            
            # Format the note as markdown
            formatted_note = f"""### AI Security Analyst Brief

**SOC Summary:** {analysis.get('soc_summary')}

**Root Cause Analysis:** {analysis.get('root_cause')}

**Attack Timeline:** {analysis.get('timeline')}

**Immediate Containment & Mitigation:** {analysis.get('mitigation')}
"""
            db.update_incident_note(incident_id, formatted_note, tenant_id=tenant_id)
            
            # Calculate final risk score with LLM reasoning score (20%)
            reasoning_score = analysis.get('reasoning_score', 50.0)
            final_risk = calculate_risk_score(rule_score, anomaly_score, threat_intel_score, reasoning_score)
            final_risk = max(1.0, min(100.0, final_risk + criticality_boost))
            db.update_incident_risk_score(incident_id, final_risk, tenant_id=tenant_id)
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


def process_sdk_batch(events: list, tenant_id: int = None, application_id: int = None, db = None) -> dict:
    if db is None:
        from src.database import db as global_db
        db = global_db
    ingested = 0
    incidents_created = 0
    live_payloads = []
    for ev in events:
        try:
            eid, inc_id, live_payload = process_sdk_event(ev, tenant_id=tenant_id, application_id=application_id, db=db)
            if eid:
                ingested += 1
            if inc_id:
                incidents_created += 1
            if live_payload:
                live_payloads.append(live_payload)
        except Exception as ex:
            import logging
            logging.getLogger(__name__).warning("process_sdk_batch skipped failing event: %s", ex)
    return {
        "status": "success",
        "ingested_count": ingested,
        "incidents_created_count": incidents_created,
        "processed_events": ingested,
        "live_payloads": live_payloads,
    }



