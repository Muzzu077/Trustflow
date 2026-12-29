def generate_explanation(row, anomaly_score, context_reasons, rule_reasons):
    """
    Constructs a textual explanation for the risk score.
    """
    explanations = []
    
    # 1. Anomaly Explanation
    if anomaly_score > 70:
        explanations.append(f"• Highly anomalous behavior pattern detected (Score: {anomaly_score:.1f})")
    elif anomaly_score > 40:
        explanations.append(f"• Moderately anomalous behavior detected (Score: {anomaly_score:.1f})")
        
    # 2. Rule Violations
    for reason in rule_reasons:
        explanations.append(f"• Rule Violation: {reason}")
        
    # 3. Contextual Reasons
    for reason in context_reasons:
        explanations.append(f"• Context: {reason}")
        
    if not explanations:
        return "Normal activity."
        
    return "\n".join(explanations)


def explain_risk_score(event: dict) -> dict:
    """Break down the risk score calculation into feature contributions (SHAP approximation)."""
    risk_score = float(event.get("risk_score", 50.0))
    anomaly_score = float(event.get("anomaly_score", 0.0)) * 100.0
    time_risk = float(event.get("time_risk", 0.0))
    role_risk = float(event.get("role_risk", 0.0))
    resource_risk = float(event.get("resource_risk", 0.0))
    intel_score = float(event.get("threat_intel_score", 0))

    base_val = 15.0
    contributions = [
        {"feature": "Base Platform Risk", "value": base_val, "impact": "neutral"},
        {"feature": "ML Anomaly Detection", "value": round(anomaly_score * 0.3, 1), "impact": "high" if anomaly_score > 50 else "low"},
        {"feature": "Off-Hours Activity", "value": round(time_risk * 0.25, 1), "impact": "medium" if time_risk > 0 else "none"},
        {"feature": "Role Sensitivity", "value": round(role_risk * 0.2, 1), "impact": "medium" if role_risk > 0 else "none"},
        {"feature": "Resource Criticality", "value": round(resource_risk * 0.25, 1), "impact": "high" if resource_risk > 20 else "low"},
        {"feature": "Threat Intel Match", "value": round(intel_score * 0.5, 1), "impact": "critical" if intel_score > 50 else "none"}
    ]

    return {
        "final_risk_score": risk_score,
        "base_value": base_val,
        "contributions": contributions,
        "summary": generate_explanation(event, anomaly_score, [f"Role risk: {role_risk}"], [f"Resource: {event.get('resource')}"])
    }


def get_shap_feature_importance() -> list:
    """Return platform feature importance list."""
    return [
        {"feature": "ip_reputation", "importance": 0.28, "description": "Known bad IP or threat intel feed match"},
        {"feature": "anomaly_score", "importance": 0.24, "description": "Isolation Forest & Autoencoder anomaly prediction"},
        {"feature": "resource_sensitivity", "importance": 0.18, "description": "Criticality of target endpoint/database"},
        {"feature": "time_of_day", "importance": 0.14, "description": "Off-hours or anomalous login window"},
        {"feature": "user_role_risk", "importance": 0.10, "description": "Privileged role vs requested action"},
        {"feature": "geo_anomaly", "importance": 0.06, "description": "Impossible travel or new country origin"}
    ]

