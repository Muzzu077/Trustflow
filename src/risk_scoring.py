import os
import pandas as pd
import numpy as np
from datetime import datetime
from src.ueba import analyze_event_ueba

# Cache for anomaly detection models to avoid loading on every event
_ISO_FOREST_MODEL = None
_ISO_FOREST_ENCODERS = None
_TF_AUTOENCODER_MODEL = None
_TF_AUTOENCODER_ENCODERS = None

def load_anomaly_models():
    """Load Isolation Forest and Autoencoder models once and cache them."""
    global _ISO_FOREST_MODEL, _ISO_FOREST_ENCODERS, _TF_AUTOENCODER_MODEL, _TF_AUTOENCODER_ENCODERS
    
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    
    # 1. Load Isolation Forest
    if _ISO_FOREST_MODEL is None:
        try:
            from src.anomaly_detection import load_model
            model_path = os.path.join(project_root, 'data', 'anomaly_forest.pkl')
            if not os.path.exists(model_path):
                model_path = os.path.join(project_root, 'model.pkl')
            
            model, encoders = load_model(model_path)
            if model is not None:
                _ISO_FOREST_MODEL = model
                _ISO_FOREST_ENCODERS = encoders
        except Exception as e:
            print(f"⚠️ Failed to load Isolation Forest model: {e}")

    # 2. Load Keras Autoencoder
    if _TF_AUTOENCODER_MODEL is None:
        try:
            from src.model_tf import load_tf_model
            model, encoders = load_tf_model()
            if model is not None:
                _TF_AUTOENCODER_MODEL = model
                _TF_AUTOENCODER_ENCODERS = encoders
        except Exception as e:
            # Skip print to avoid spamming logs if Keras/TF is not loaded
            pass

def get_anomaly_score(event: dict, db=None) -> float:
    """
    Calculate a combined anomaly score (0-100) from:
    1. Isolation Forest
    2. Autoencoder
    3. UEBA Engine
    4. Heuristic Fallbacks (if models are not loaded)
    """
    scores = []
    
    # Ensure models are loaded
    load_anomaly_models()
    
    # Convert event dict to a single-row DataFrame for ML models
    hour = 12
    if 'timestamp' in event:
        try:
            if isinstance(event['timestamp'], datetime):
                hour = event['timestamp'].hour
            else:
                dt = datetime.fromisoformat(str(event['timestamp']).replace("Z", "+00:00"))
                hour = dt.hour
        except Exception:
            pass

    df_row = pd.DataFrame([{
        "user": event.get("user") or "anonymous",
        "role": event.get("role") or "sdk",
        "action": event.get("action") or "unknown",
        "status": event.get("status") or "success",
        "resource": event.get("resource") or "/",
        "hour": hour
    }])

    # 1. Isolation Forest Anomaly Detection
    if _ISO_FOREST_MODEL is not None and _ISO_FOREST_ENCODERS is not None:
        try:
            from src.anomaly_detection import detect_anomalies
            if len(_ISO_FOREST_ENCODERS) == 4: # Old schema (user, role, action, resource)
                # detect_anomalies returns a Series of scores
                if_scores = detect_anomalies(df_row, _ISO_FOREST_MODEL, _ISO_FOREST_ENCODERS)
                scores.append(float(if_scores.iloc[0]))
        except Exception as e:
            print(f"⚠️ Isolation Forest score calculation failed: {e}")

    # 2. Keras Autoencoder Anomaly Detection
    if _TF_AUTOENCODER_MODEL is not None and _TF_AUTOENCODER_ENCODERS is not None:
        try:
            from src.model_tf import detect_anomalies_tf
            ae_scores = detect_anomalies_tf(df_row, _TF_AUTOENCODER_MODEL, _TF_AUTOENCODER_ENCODERS)
            scores.append(float(ae_scores[0]))
        except Exception:
            pass

    # 3. UEBA Anomalies
    ueba_score = 0.0
    try:
        ueba_anomalies = analyze_event_ueba({
            "user": event.get("user") or "anonymous",
            "ip": event.get("ip") or "unknown",
            "country": event.get("country") or "LOCAL",
            "action": event.get("action") or "unknown",
            "resource": event.get("resource") or "/",
            "hour": hour,
            "tenant_id": event.get("tenant_id"),
            "timestamp": event.get("timestamp").isoformat() if isinstance(event.get("timestamp"), datetime) else str(event.get("timestamp", ""))
        })
        if ueba_anomalies:
            # Boost score based on number and severity of UEBA anomalies
            total_boost = sum(a.get("risk_boost", 0) for a in ueba_anomalies)
            ueba_score = min(100.0, total_boost * 1.5)
            scores.append(ueba_score)
    except Exception as e:
        print(f"⚠️ UEBA anomaly scoring failed: {e}")

    # 4. Fallback Heuristics (if no ML models are loaded and UEBA returned clean)
    if not scores:
        fallback = 0.0
        # Time-based anomaly (late night hours)
        if hour < 6 or hour > 22:
            fallback += 25.0
        # Sensitive resource anomaly
        res = str(event.get("resource", "")).lower()
        if any(keyword in res for keyword in ["admin", "config", "backup", "db", "root", "/etc"]):
            fallback += 25.0
        # Action failed status
        if event.get("status") in ("failure", "error"):
            fallback += 15.0
        scores.append(min(100.0, fallback))

    # Return the average of all available anomaly score indicators
    return float(np.mean(scores))

def calculate_risk_score(rule_score: float, anomaly_score: float, threat_intel_score: float, llm_reasoning_score: float = 0.0) -> float:
    """
    Weighted threat score calculation:
    - Full (with LLM): 40% Rule + 20% Anomaly + 20% Threat Intel + 20% LLM Reasoning
    - Pre-LLM: 50% Rule + 25% Anomaly + 25% Threat Intel
    - Critical rule floor: a CRITICAL deterministic rule match (rule_score >= 90)
      guarantees >= 75 so it always creates an incident even before Threat Intel
      or LLM enrichment finishes.
    """
    if llm_reasoning_score and llm_reasoning_score > 0:
        score = (
            (rule_score * 0.40) +
            (anomaly_score * 0.20) +
            (threat_intel_score * 0.20) +
            (llm_reasoning_score * 0.20)
        )
    else:
        score = (
            (rule_score * 0.50) +
            (anomaly_score * 0.25) +
            (threat_intel_score * 0.25)
        )
    if rule_score >= 90.0:
        score = max(score, 75.0)
    elif rule_score >= 75.0 and threat_intel_score >= 50.0:
        score = max(score, 70.0)
    return float(min(100.0, max(0.0, score)))
