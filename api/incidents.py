from fastapi import APIRouter, Depends, Query, Body
from typing import Optional
from api.schemas import StatusUpdate, ResponseTrigger
from src.database import User
from src.auth import get_current_user, require_admin

router = APIRouter(tags=["Incidents & ML"])

@router.get("/incidents")
def get_incidents(status: Optional[str] = None, current_user: User = Depends(get_current_user)):
    from api.main import get_incidents as get_incidents_func
    return get_incidents_func(status, current_user)

@router.get("/incidents/{incident_id}")
def get_incident(incident_id: int, current_user: User = Depends(get_current_user)):
    from api.main import get_incident as get_incident_func
    return get_incident_func(incident_id, current_user)

@router.post("/incidents/{incident_id}/status")
def update_incident_status(incident_id: int, body: StatusUpdate, current_user: User = Depends(get_current_user)):
    from api.main import update_incident_status as update_status_func
    return update_status_func(incident_id, body, current_user)

@router.post("/response/{incident_id}")
def trigger_response(incident_id: int, body: ResponseTrigger = Body(default=None), current_user: User = Depends(get_current_user)):
    from api.main import trigger_response as trigger_resp_func
    return trigger_resp_func(incident_id, body, current_user)

@router.get("/response/log")
def get_response_log_endpoint(limit: int = Query(50, ge=1, le=200), current_user: User = Depends(get_current_user)):
    from api.main import get_response_log_endpoint as get_log_func
    return get_log_func(limit, current_user)

@router.get("/response/blocked-ips")
def get_blocked_ips_endpoint(current_user: User = Depends(get_current_user)):
    from api.main import get_blocked_ips_endpoint as get_ips_func
    return get_ips_func(current_user)

@router.get("/response/disabled-accounts")
def get_disabled_accounts_endpoint(current_user: User = Depends(get_current_user)):
    from api.main import get_disabled_accounts_endpoint as get_acc_func
    return get_acc_func(current_user)

@router.get("/ml-metrics")
def ml_metrics(current_user: User = Depends(require_admin)):
    from api.main import ml_metrics as metrics_func
    return metrics_func(current_user)

@router.get("/ml/ensemble")
def ensemble_metrics(current_user: User = Depends(require_admin)):
    from api.main import ensemble_metrics as ens_metrics_func
    return ens_metrics_func(current_user)

@router.post("/ml/ensemble/train")
def train_ensemble_endpoint(current_user: User = Depends(require_admin)):
    from api.main import train_ensemble_endpoint as train_ens_func
    return train_ens_func(current_user)

@router.get("/ml/zero-day")
def get_zero_day_clusters(current_user: User = Depends(get_current_user)):
    from api.main import get_zero_day_clusters as zd_func
    return zd_func(current_user)

@router.get("/ml/sequence-anomaly")
def get_sequence_anomalies(top_k: int = Query(10, ge=1, le=100), current_user: User = Depends(get_current_user)):
    from api.main import get_sequence_anomalies as seq_func
    return seq_func(top_k, current_user)

@router.post("/ml/sequence-anomaly/train")
def train_sequence_anomaly_model(epochs: int = Query(5, ge=1, le=50), current_user: User = Depends(require_admin)):
    from api.main import train_sequence_anomaly_model as train_seq_func
    return train_seq_func(epochs, current_user)

@router.post("/ml/retrain")
def force_retrain(current_user: User = Depends(require_admin)):
    from api.main import force_retrain as retrain_func
    return retrain_func(current_user)

@router.get("/ml/retrain/status")
def retrain_status(current_user: User = Depends(require_admin)):
    from api.main import retrain_status as status_func
    return status_func(current_user)

@router.get("/explainability")
def explainability_shap(current_user: User = Depends(get_current_user)):
    from api.main import explainability_shap as shap_func
    return shap_func(current_user)

@router.get("/shap")
def explainability_alias(current_user: User = Depends(get_current_user)):
    from api.main import explainability_alias as alias_func
    return alias_func(current_user)

@router.get("/prediction")
def get_prediction(current_user: User = Depends(get_current_user)):
    from api.main import get_prediction as pred_func
    return pred_func(current_user)

@router.get("/timeline/{incident_id}")
def get_timeline(incident_id: int, current_user: User = Depends(get_current_user)):
    from api.main import get_timeline as tl_func
    return tl_func(incident_id, current_user)

@router.get("/feedback/stats")
def feedback_stats(current_user: User = Depends(require_admin)):
    from api.main import feedback_stats as fb_stats_func
    return fb_stats_func(current_user)

@router.get("/model/drift")
def model_drift(current_user: User = Depends(require_admin)):
    from api.main import model_drift as drift_func
    return drift_func(current_user)

@router.post("/api/feedback/{incident_id}")
@router.post("/feedback/{incident_id}")
def submit_feedback(incident_id: int, body: dict, current_user: User = Depends(get_current_user)):
    from api.main import submit_feedback as submit_fb_func
    return submit_fb_func(incident_id, body, current_user)

@router.get("/adversarial/results")
def adversarial_results(current_user: User = Depends(require_admin)):
    from api.main import adversarial_results as adv_res_func
    return adv_res_func(current_user)

@router.post("/adversarial/run")
def run_adversarial(current_user: User = Depends(require_admin)):
    from api.main import run_adversarial as run_adv_func
    return run_adv_func(current_user)
