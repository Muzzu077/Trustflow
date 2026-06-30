import sys
import os
import pandas as pd
import pytest

# Ensure project root is on path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.explainability_shap import compute_shap_values, _prepare_features, get_static_feature_importance

class DummyEncoder:
    classes_ = ["admin", "normal", "unknown"]
    def transform(self, x):
        return [0] * len(x)

class DummyScaler:
    feature_names_in_ = ["hour"]
    def transform(self, x):
        return x.values

def test_static_feature_importance():
    static_imp = get_static_feature_importance()
    assert "source" in static_imp
    assert static_imp["source"] == "static_baseline"
    assert "features" in static_imp
    assert len(static_imp["features"]) > 0

def test_prepare_features_fallback():
    # When encoders are None, should raise exception and return empty DataFrame
    df = pd.DataFrame([{"user": "admin", "hour": 12}])
    res = _prepare_features(df, None)
    assert res.empty

def test_compute_shap_values_error_handling():
    # When encoders are None, features is empty, returns error dict
    df = pd.DataFrame([{"user": "admin", "hour": 12}])
    res = compute_shap_values(None, None, df)
    assert "error" in res
    assert res["features"] == []

def test_compute_shap_values_with_mocks():
    df = pd.DataFrame([{"user": "admin", "hour": 12}])
    encoders = {
        "user": DummyEncoder(),
        "role": DummyEncoder(),
        "action": DummyEncoder(),
        "status": DummyEncoder(),
        "resource": DummyEncoder(),
        "scaler": DummyScaler(),
    }
    res = compute_shap_values(None, encoders, df)
    # Since model is None, it should fall back to model_importance or cached/static
    assert "features" in res
    assert "source" in res
