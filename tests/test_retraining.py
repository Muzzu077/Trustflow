"""
Tests for src/retraining.py — closed-loop retraining triggers, dataset
merging, archiving, and the accuracy rollback guard. All data files are
redirected into tmp_path so real artifacts are never touched.
"""
import json
import os

import pytest

from src import retraining


@pytest.fixture()
def tmp_data(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setattr(retraining, "DATA_DIR", str(data_dir))
    monkeypatch.setattr(retraining, "STATUS_FILE", str(data_dir / "retrain_status.json"))
    monkeypatch.setattr(retraining, "MERGED_DATASET", str(data_dir / "labeled_logs_merged.csv"))
    monkeypatch.setattr(retraining, "ARCHIVE_DIR", str(data_dir / "model_archive"))
    monkeypatch.setattr(retraining, "LOCK_FILE", str(data_dir / ".retrain.lock"))

    # No Redis in tests → file-lock fallback
    from src import redis_cache
    monkeypatch.setattr(redis_cache, "_get_client", lambda: None)

    # Minimal base dataset matching the labeled_logs.csv schema
    base = data_dir / "labeled_logs.csv"
    base.write_text(
        "timestamp,user,role,ip,action,status,resource,hour,attack_type\n"
        "2026-01-01T00:00:00,alice,user,10.0.0.2,login,success,/,9,normal\n"
        "2026-01-01T01:00:00,bob,user,10.0.0.3,query,failure,/db,2,sql_injection\n"
    )
    return data_dir


def _set_feedback(monkeypatch, total, fp_rate=0.0, corrections=None):
    monkeypatch.setattr(retraining, "get_feedback_stats",
                        lambda: {"total_feedback": total, "fp_rate": fp_rate})
    monkeypatch.setattr(retraining, "get_drift_metrics",
                        lambda: {"fp_rate": fp_rate})
    monkeypatch.setattr(retraining, "get_retraining_dataset",
                        lambda: corrections or [])


class TestShouldRetrain:
    def test_below_threshold(self, tmp_data, monkeypatch):
        _set_feedback(monkeypatch, total=10)
        assert retraining.should_retrain() is False

    def test_feedback_threshold_met(self, tmp_data, monkeypatch):
        _set_feedback(monkeypatch, total=retraining.RETRAIN_MIN_FEEDBACK)
        assert retraining.should_retrain() is True

    def test_drift_trigger(self, tmp_data, monkeypatch):
        _set_feedback(monkeypatch, total=5, fp_rate=25.0)
        assert retraining.should_retrain() is True

    def test_counts_only_new_feedback_since_last_retrain(self, tmp_data, monkeypatch):
        retraining._save_status({"model_version": 1,
                                 "feedback_count_at_last_retrain": 60})
        _set_feedback(monkeypatch, total=70)  # only 10 new
        assert retraining.should_retrain() is False


class TestBuildMergedDataset:
    def test_appends_feedback_rows(self, tmp_data, monkeypatch):
        import pandas as pd
        _set_feedback(monkeypatch, total=1, corrections=[{
            "timestamp": "2026-02-01T10:00:00",
            "user": "eve", "ip": "1.2.3.4", "action": "GET",
            "status": "failure", "resource": "/etc/passwd",
            "attack_type": "normal",
        }])
        path = retraining.build_merged_dataset()
        df = pd.read_csv(path)
        assert len(df) == 3
        assert "eve" in df["user"].values
        # Original file untouched
        base = pd.read_csv(os.path.join(str(tmp_data), "labeled_logs.csv"))
        assert len(base) == 2

    def test_skips_rows_without_label(self, tmp_data, monkeypatch):
        import pandas as pd
        _set_feedback(monkeypatch, total=1, corrections=[{"user": "x"}])
        path = retraining.build_merged_dataset()
        assert len(pd.read_csv(path)) == 2


def _fake_trainers(monkeypatch, new_accuracy):
    """Patch the heavy trainers with stubs that write a metrics file."""
    def fake_train(data_path=None):
        with open(os.path.join(retraining.DATA_DIR, "ml_metrics.json"), "w") as f:
            json.dump({"accuracy": new_accuracy}, f)
        with open(os.path.join(retraining.DATA_DIR, "ml_model.pkl"), "w") as f:
            f.write("new-model")
        return {"accuracy": new_accuracy}

    import src.ml_engine
    monkeypatch.setattr(src.ml_engine, "train_ml_engine", fake_train)
    import src.ensemble_engine
    monkeypatch.setattr(src.ensemble_engine, "train_xgboost",
                        lambda data_path=None: {"accuracy": new_accuracy})
    monkeypatch.setattr(src.ensemble_engine, "compute_and_save_ensemble_metrics",
                        lambda: {})


class TestRunRetraining:
    def _seed_old_model(self, data_dir, accuracy=99.0):
        with open(os.path.join(str(data_dir), "ml_metrics.json"), "w") as f:
            json.dump({"accuracy": accuracy}, f)
        with open(os.path.join(str(data_dir), "ml_model.pkl"), "w") as f:
            f.write("old-model")

    def test_skipped_when_thresholds_not_met(self, tmp_data, monkeypatch):
        _set_feedback(monkeypatch, total=0)
        result = retraining.run_retraining(force=False)
        assert result["status"] == "skipped"

    def test_success_bumps_version_and_archives(self, tmp_data, monkeypatch):
        self._seed_old_model(tmp_data, accuracy=99.0)
        _set_feedback(monkeypatch, total=100)
        _fake_trainers(monkeypatch, new_accuracy=99.5)

        result = retraining.run_retraining(force=True)
        assert result["status"] == "success"
        assert result["model_version"] == 1
        # Archive contains the OLD artifacts
        archived = os.listdir(result["archive"])
        assert "ml_model.pkl" in archived
        with open(os.path.join(result["archive"], "ml_model.pkl")) as f:
            assert f.read() == "old-model"
        status = retraining.get_retrain_status()
        assert status["feedback_count_at_last_retrain"] == 100

    def test_rollback_on_accuracy_drop(self, tmp_data, monkeypatch):
        self._seed_old_model(tmp_data, accuracy=99.0)
        _set_feedback(monkeypatch, total=100)
        _fake_trainers(monkeypatch, new_accuracy=80.0)  # > 5pt drop

        result = retraining.run_retraining(force=True)
        assert result["status"] == "rolled_back"
        # Old artifacts restored
        with open(os.path.join(str(tmp_data), "ml_model.pkl")) as f:
            assert f.read() == "old-model"
        with open(os.path.join(str(tmp_data), "ml_metrics.json")) as f:
            assert json.load(f)["accuracy"] == 99.0
        # Version NOT bumped
        assert retraining.get_retrain_status()["model_version"] == 0

    def test_lock_prevents_concurrent_runs(self, tmp_data, monkeypatch):
        _set_feedback(monkeypatch, total=100)
        assert retraining._acquire_lock() is True
        result = retraining.run_retraining(force=True)
        assert result["status"] == "skipped"
        assert "in progress" in result["reason"]
        retraining._release_lock()
