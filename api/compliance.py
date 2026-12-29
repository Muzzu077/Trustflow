"""
TrustFlow API — Compliance Reports (SOC2 / ISO 27001) Router
"""
from fastapi import APIRouter, Depends, Query, Response

import src.database as _db_mod
from src.database import User
from src.auth import get_current_user
from api.helpers import _tenant_args
from src.compliance_report import generate_compliance_report


router = APIRouter(tags=["Compliance & Governance"])


def _get_db():
    import api.main as _main_mod
    return getattr(_main_mod, "db", _db_mod.db)


@router.get("/compliance/report")
@router.get("/v1/compliance/report")
def compliance_report_endpoint(
    framework: str = Query("soc2"),
    format: str = Query("json"),
    current_user: User = Depends(get_current_user)
):
    db = _get_db()
    ta = _tenant_args(current_user)
    report_data, content_type, filename = generate_compliance_report(
        framework=framework,
        format_type=format,
        db=db,
        **ta
    )

    if format.lower() == "pdf":
        return Response(
            content=report_data,
            media_type=content_type,
            headers={"Content-Disposition": f"attachment; filename={filename}"}
        )
    return report_data
