from fastapi import APIRouter

router = APIRouter(tags=["Health"])

@router.get("/")
def read_root():
    return {"status": "online", "service": "TrustFlow AI Security Engine", "version": "1.0.0-rc1"}

@router.get("/health")
def health_check():
    return {"status": "healthy"}
