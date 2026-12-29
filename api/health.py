from fastapi import APIRouter, Response
from sqlalchemy import text

router = APIRouter(tags=["Health"])


@router.get("/")
def read_root():
    return {"status": "online", "service": "TrustFlow Security Platform", "version": "1.0.0"}


@router.get("/health")
def health_check():
    return {"status": "healthy"}


@router.get("/health/ready")
def readiness_check(response: Response):
    from src.database import db
    from src import redis_cache

    checks = {"database": False, "redis": False}
    try:
        with db.engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        checks["database"] = True
    except Exception:
        checks["database"] = False

    checks["redis"] = redis_cache.is_available()

    if not checks["database"]:
        response.status_code = 503
        return {"status": "degraded", "checks": checks}
    return {"status": "ready" if checks["redis"] else "ready-no-redis", "checks": checks}
