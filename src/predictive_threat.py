"""
TrustFlow — Predictive Threat Forecasting & Security Timeline Engine
"""
from datetime import datetime, timedelta
from typing import List, Dict, Any


def predict_future_threats(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Forecasting next 24h attack vectors based on recent event trends."""
    recent_attacks = [e for e in events if (e.get("attack_type") or "normal") != "normal"]
    total = len(recent_attacks) or 1

    counts = {}
    for e in recent_attacks:
        atype = e.get("attack_type", "unknown")
        counts[atype] = counts.get(atype, 0) + 1

    forecast = []
    for atype, count in counts.items():
        ratio = count / total
        predicted_count = max(1, int(count * 1.25))
        risk_level = "High" if ratio > 0.3 else "Medium" if ratio > 0.1 else "Low"
        forecast.append({
            "attack_type": atype,
            "probability": round(ratio * 100, 1),
            "predicted_24h_volume": predicted_count,
            "projected_severity": risk_level,
            "recommended_defense": f"Enable proactive SOAR playbook for {atype}"
        })

    if not forecast:
        forecast = [{
            "attack_type": "brute_force",
            "probability": 15.0,
            "predicted_24h_volume": 5,
            "projected_severity": "Low",
            "recommended_defense": "Monitor authentication endpoints"
        }]

    return {
        "prediction_window": "24h",
        "generated_at": datetime.utcnow().isoformat(),
        "total_historical_events": len(events),
        "threat_forecast": forecast
    }


def generate_security_timeline(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Generate chronological security audit timeline from event stream."""
    timeline = []
    for e in sorted(events, key=lambda x: x.get("timestamp") or "", reverse=True):
        risk = e.get("risk_score") or 0
        timeline.append({
            "timestamp": e.get("timestamp"),
            "title": f"{e.get('attack_type', 'Event').upper()} - {e.get('action')}",
            "actor": e.get("user") or "System",
            "ip": e.get("ip"),
            "risk_score": risk,
            "severity": "CRITICAL" if risk >= 85 else "HIGH" if risk >= 70 else "MEDIUM" if risk >= 40 else "LOW",
            "description": e.get("explanation") or f"Action {e.get('action')} on {e.get('resource')}",
            "phase": "after" if risk >= 70 else "during" if risk >= 30 else "before",
            "event_count": 1,
            "meta": {
                "ip": e.get("ip"),
                "actor": e.get("user") or "System",
                "resource": e.get("resource"),
            },
        })



    return timeline
