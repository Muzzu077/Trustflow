"""
TrustFlow — Mean Time to Detect (MTTD) and Mean Time to Respond (MTTR) Engine
Uses real Incident timestamps (`detected_at`, `responded_at`, `resolved_at`).
Never fabricates fake fallback metrics when no data exists.
"""
from typing import Optional, Dict, Any


def calculate_mttd_mttr(db, tenant_id: Optional[int] = None, user_role: str = "user") -> Dict[str, Any]:
    """Calculate real Mean Time to Detect (MTTD) and Mean Time to Respond (MTTR)."""
    stats = db.get_mttd_mttr_stats(tenant_id=tenant_id, user_role=user_role)
    mttd_s = stats.get("mttd_avg_seconds")
    mttr_s = stats.get("mttr_avg_seconds")
    return {
        "mttd_seconds": round(float(mttd_s), 1) if mttd_s is not None else 0.0,
        "mttd_minutes": round(float(mttd_s) / 60.0, 1) if mttd_s is not None else 0.0,
        "mttr_seconds": round(float(mttr_s), 1) if mttr_s is not None else 0.0,
        "mttr_minutes": round(float(mttr_s) / 60.0, 1) if mttr_s is not None else 0.0,
        "resolution_avg_seconds": stats.get("resolution_avg_seconds", 0.0),
        "mttd_trend": stats.get("mttd_trend", []),
        "mttr_trend": stats.get("mttr_trend", []),
        "total_incidents_analyzed": stats.get("total_incidents_analyzed", 0),
        "resolved_incidents_count": stats.get("incidents_resolved", 0),
    }
