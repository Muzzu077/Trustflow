"""
TrustFlow — Detection Accuracy Evaluation

Evaluates BOTH detection engines against every attack class and prints an
honest per-class coverage matrix:

  1. Regex/heuristic engine (src.event_pipeline._analyze_sdk_event) —
     crafted SDK payloads per attack class it claims to cover.
  2. ML ensemble (LightGBM + XGBoost, src.ensemble_engine.predict_ensemble) —
     stratified sample of labeled_logs.csv rows per class, plus the held-out
     per-class recall from data/ml_metrics.json.

Label-mapping notes (the two engines use different taxonomies):
  - regex "malware_upload"  <->  ML "malware"
  - regex-only heuristics:  brute_force (stateful, needs DB history)
  - ML-only classes:        credential_stuffing, session_hijacking,
                            dos_attack, insider_threat
    (the regex engine has NO patterns for these — they are only catchable
    by the ML ensemble or UEBA, and we report that honestly below.)

Usage:  .venv/bin/python utils/evaluate_detection.py [--samples N]
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

# Regex label -> ML label
REGEX_TO_ML = {"malware_upload": "malware"}
# ML classes with no regex/heuristic coverage at all
ML_ONLY_CLASSES = {"credential_stuffing", "session_hijacking", "dos_attack", "insider_threat"}


class _StubSession:
    """Stands in for a DB session in the brute-force heuristic path."""
    def __init__(self, failure_count):
        self._count = failure_count

    def query(self, *a, **k):
        return self

    def filter(self, *a, **k):
        return self

    def count(self):
        return self._count

    def close(self):
        pass


class _StubDB:
    def __init__(self, failure_count=0):
        self._failure_count = failure_count

    def Session(self):
        return _StubSession(self._failure_count)


# (attack_type, action, status, resource) — one or more crafted payloads per
# class the regex engine claims to cover.
REGEX_PAYLOADS = [
    ("sql_injection",       "GET",   "failure", "/search?q=1 UNION SELECT password FROM users"),
    ("sql_injection",       "GET",   "failure", "/items?id=1' OR '1'='1"),
    ("sql_injection",       "POST",  "failure", "/login?u=admin'; DROP TABLE users"),
    ("command_injection",   "GET",   "failure", "/ping?host=8.8.8.8; cat /etc/passwd"),
    ("command_injection",   "GET",   "failure", "/exec?cmd=`whoami`"),
    ("malware_upload",      "POST",  "success", "/upload/shell.php"),
    ("malware_upload",      "POST",  "success", "/files/c99.php"),
    ("data_exfiltration",   "GET",   "success", "/export/all?format=csv"),
    ("data_exfiltration",   "GET",   "success", "/api/dump"),
    ("privilege_escalation","PUT",   "failure", "/api/users/role"),
    ("privilege_escalation","POST",  "failure", "/admin/promote?user=eve"),
    ("xss",                 "GET",   "success", "/comment?text=<script>alert(1)</script>"),
    ("xss",                 "GET",   "success", "/page?next=javascript:alert(document.cookie)"),
    ("xss",                 "GET",   "success", "/q?x=%3Cscript%3Ealert(1)%3C/script%3E"),  # URL-encoded
    ("directory_traversal", "GET",   "failure", "/files?path=../../etc/passwd"),
    ("directory_traversal", "GET",   "failure", "/read?f=..%2f..%2fetc/shadow"),
    ("ssrf",                "GET",   "failure", "/fetch?url=http://169.254.169.254/latest/meta-data"),
    ("ssrf",                "GET",   "failure", "/proxy?url=file:///etc/passwd"),
    ("port_scan",           "GET",   "failure", "/.env"),
    ("port_scan",           "GET",   "failure", "/wp-admin"),
    ("normal",              "GET",   "success", "/products/42"),
    ("normal",              "POST",  "success", "/api/orders"),
]


def evaluate_regex_engine():
    from src.event_pipeline import _analyze_sdk_event

    print("=" * 78)
    print("1. REGEX / HEURISTIC ENGINE  (_analyze_sdk_event)")
    print("=" * 78)
    print(f"{'expected':<22}{'predicted':<22}{'risk':>6}  payload")
    print("-" * 78)

    per_class = {}
    for expected, action, status, resource in REGEX_PAYLOADS:
        res = _analyze_sdk_event(action, status, resource, "203.0.113.9", db=_StubDB())
        got = res["attack_type"]
        ok = got == expected
        per_class.setdefault(expected, []).append(ok)
        mark = " " if ok else "✗"
        print(f"{expected:<22}{got:<22}{res['risk_score']:>6}  {mark} {action} {resource[:38]}")

    # Stateful brute force: 5th failed login within 5 minutes
    res = _analyze_sdk_event("login", "failure", "/login", "203.0.113.9", db=_StubDB(failure_count=4))
    ok = res["attack_type"] == "brute_force"
    per_class.setdefault("brute_force", []).append(ok)
    print(f"{'brute_force':<22}{res['attack_type']:<22}{res['risk_score']:>6}  "
          f"{' ' if ok else '✗'} login #5 from same IP in 5 min")

    # 1st failed login must stay normal
    res = _analyze_sdk_event("login", "failure", "/login", "203.0.113.9", db=_StubDB(failure_count=0))
    ok = res["attack_type"] == "normal"
    per_class.setdefault("normal", []).append(ok)
    print(f"{'normal':<22}{res['attack_type']:<22}{res['risk_score']:>6}  "
          f"{' ' if ok else '✗'} single failed login (1/5)")

    print("-" * 78)
    total = sum(len(v) for v in per_class.values())
    correct = sum(sum(v) for v in per_class.values())
    for cls in sorted(per_class):
        v = per_class[cls]
        print(f"  {cls:<22} {sum(v)}/{len(v)}")
    print(f"  {'TOTAL':<22} {correct}/{total} ({correct / total * 100:.1f}%)")
    return correct == total


def evaluate_ml_ensemble(samples_per_class):
    import pandas as pd
    from src.ensemble_engine import predict_ensemble, load_xgboost
    from src.ml_engine import load_ml_engine

    print()
    print("=" * 78)
    print(f"2. ML ENSEMBLE  (predict_ensemble — {samples_per_class} sampled rows/class)")
    print("=" * 78)

    model, encoders = load_ml_engine()
    xgb = load_xgboost()
    if model is None:
        print("  LightGBM model not trained — run utils/train_ml_engine.py first.")
        return False
    print(f"  members: lgbm={'yes' if model else 'no'}, xgb={'yes' if xgb else 'no'}")

    df = pd.read_csv(os.path.join(os.path.dirname(__file__), "..", "data", "labeled_logs.csv"))
    feature_cols = [c for c in df.columns if c != "attack_type"]

    all_ok = True
    print(f"\n  {'class':<22}{'correct':>9}{'accuracy':>10}{'mean conf':>11}")
    print("  " + "-" * 52)
    for cls, group in df.groupby("attack_type"):
        sample = group.sample(n=min(samples_per_class, len(group)), random_state=42)
        correct, confs = 0, []
        for _, row in sample.iterrows():
            out = predict_ensemble(pd.DataFrame([row[feature_cols].to_dict()]))
            confs.append(out["confidence"])
            if out["predicted_class"] == cls:
                correct += 1
        acc = correct / len(sample) * 100
        if acc < 90:
            all_ok = False
        print(f"  {cls:<22}{correct:>4}/{len(sample):<4}{acc:>9.1f}%{sum(confs)/len(confs):>10.1f}%")
    return all_ok


def report_heldout_recall():
    print()
    print("=" * 78)
    print("3. HELD-OUT TEST-SET RECALL  (data/ml_metrics.json confusion matrix)")
    print("=" * 78)
    path = os.path.join(os.path.dirname(__file__), "..", "data", "ml_metrics.json")
    if not os.path.exists(path):
        print("  ml_metrics.json missing — train the model first.")
        return
    with open(path) as f:
        m = json.load(f)
    classes, cm = m["classes"], m["confusion_matrix"]
    print(f"  model: {m.get('model_type')}  accuracy: {m.get('accuracy')}%  "
          f"f1: {m.get('f1_score')}%")
    print(f"\n  {'class':<22}{'recall':>9}{'support':>9}   coverage")
    print("  " + "-" * 64)
    for i, cls in enumerate(classes):
        support = sum(cm[i])
        recall = cm[i][i] / support * 100 if support else 0.0
        if cls in ML_ONLY_CLASSES:
            cov = "ML-only (no regex pattern)"
        elif cls == "brute_force":
            cov = "ML + stateful heuristic"
        elif cls == "normal":
            cov = "baseline"
        else:
            regex_label = next((k for k, v in REGEX_TO_ML.items() if v == cls), cls)
            cov = f"ML + regex ({regex_label})" if regex_label != cls else "ML + regex"
        print(f"  {cls:<22}{recall:>8.2f}%{support:>9}   {cov}")

    ens_path = os.path.join(os.path.dirname(__file__), "..", "data", "ml_ensemble_metrics.json")
    if os.path.exists(ens_path):
        with open(ens_path) as f:
            ens = json.load(f).get("per_model", {})
        print("\n  ensemble comparison (held-out split):")
        for name, vals in ens.items():
            if "accuracy" in vals:
                print(f"    {name:<10} accuracy {vals['accuracy']}%  f1 {vals['f1']}%")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=20,
                        help="rows sampled per class for the live ensemble check")
    args = parser.parse_args()

    regex_ok = evaluate_regex_engine()
    ml_ok = evaluate_ml_ensemble(args.samples)
    report_heldout_recall()

    print()
    print("=" * 78)
    print(f"RESULT: regex engine {'PASS' if regex_ok else 'FAIL'} · "
          f"ML ensemble {'PASS' if ml_ok else 'FAIL'}")
    print("=" * 78)
    sys.exit(0 if (regex_ok and ml_ok) else 1)


if __name__ == "__main__":
    main()
