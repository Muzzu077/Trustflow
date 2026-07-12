from fastapi import APIRouter, Depends
from api.schemas import AssetCreateRequest
from src.database import User
from src.auth import get_current_user

router = APIRouter(tags=["Assets & Vulnerabilities"])

@router.get("/assets")
def get_assets(current_user: User = Depends(get_current_user)):
    from api.main import get_assets as get_assets_func
    return get_assets_func(current_user)

@router.post("/assets")
def create_asset(body: AssetCreateRequest, current_user: User = Depends(get_current_user)):
    from api.main import create_asset as create_asset_func
    return create_asset_func(body, current_user)

@router.get("/vulnerabilities")
def get_vulnerabilities(current_user: User = Depends(get_current_user)):
    from api.main import get_vulnerabilities as get_vulns_func
    return get_vulns_func(current_user)

@router.post("/vulnerabilities/import")
def import_vulnerabilities(scanner_type: str, scan_data: str, current_user: User = Depends(get_current_user)):
    from api.main import import_vulnerabilities as import_vulns_func
    return import_vulns_func(scanner_type, scan_data, current_user)
