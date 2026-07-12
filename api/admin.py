from fastapi import APIRouter, Depends
from api.schemas import CreateApiKeyRequest, CreateApplicationRequest, UpdateApplicationRequest, NotificationPrefsRequest, NotificationTestRequest
from src.database import User
from src.auth import get_current_user, require_admin

router = APIRouter(tags=["Admin & Integration"])

@router.get("/admin/users")
def get_users_list(current_user: User = Depends(require_admin)):
    from api.main import list_users as get_users_func
    return get_users_func(current_user)

@router.post("/admin/users/{user_id}/role")
def change_user_role(user_id: int, body: dict, current_user: User = Depends(require_admin)):
    from api.main import set_user_role as role_func
    return role_func(user_id, body, current_user)

@router.delete("/admin/users/{user_id}")
def deactivate_user_account(user_id: int, current_user: User = Depends(require_admin)):
    from api.main import delete_user as delete_func
    return delete_func(user_id, current_user)

@router.get("/keys")
def get_api_keys(current_user: User = Depends(get_current_user)):
    from api.main import list_api_keys as get_keys_func
    return get_keys_func(current_user)

@router.post("/keys")
def create_api_key_endpoint(body: CreateApiKeyRequest, current_user: User = Depends(get_current_user)):
    from api.main import create_api_key_endpoint as create_key_func
    return create_key_func(body, current_user)

@router.delete("/keys/{key_id}")
def revoke_api_key_endpoint(key_id: int, current_user: User = Depends(get_current_user)):
    from api.main import revoke_api_key as revoke_key_func
    return revoke_key_func(key_id, current_user)

@router.get("/applications")
def list_applications(current_user: User = Depends(get_current_user)):
    from api.main import list_applications as list_apps_func
    return list_apps_func(current_user)

@router.get("/applications/{app_id}")
def get_application(app_id: int, current_user: User = Depends(get_current_user)):
    from api.main import get_application as get_app_func
    return get_app_func(app_id, current_user)

@router.post("/applications")
def create_application(body: CreateApplicationRequest, current_user: User = Depends(get_current_user)):
    from api.main import create_application as create_app_func
    return create_app_func(body, current_user)

@router.patch("/applications/{app_id}")
def update_application(app_id: int, body: UpdateApplicationRequest, current_user: User = Depends(get_current_user)):
    from api.main import update_application as update_app_func
    return update_app_func(app_id, body, current_user)

@router.delete("/applications/{app_id}")
def delete_application(app_id: int, current_user: User = Depends(get_current_user)):
    from api.main import delete_application as delete_app_func
    return delete_app_func(app_id, current_user)

@router.get("/applications/{app_id}/keys")
def list_application_keys(app_id: int, current_user: User = Depends(get_current_user)):
    from api.main import list_application_keys as list_app_keys_func
    return list_app_keys_func(app_id, current_user)

@router.get("/applications/{app_id}/stats")
def get_application_stats(app_id: int, current_user: User = Depends(get_current_user)):
    from api.main import application_stats as get_app_stats_func
    return get_app_stats_func(app_id, current_user)

@router.get("/notifications/preferences")
def get_notification_preferences(current_user: User = Depends(get_current_user)):
    from api.main import get_notification_prefs as get_prefs_func
    return get_prefs_func(current_user)

@router.put("/notifications/preferences")
def update_notification_preferences(body: NotificationPrefsRequest, current_user: User = Depends(get_current_user)):
    from api.main import update_notification_prefs as update_prefs_func
    return update_prefs_func(body, current_user)

@router.post("/notifications/test")
def test_notification_alert(body: NotificationTestRequest, current_user: User = Depends(get_current_user)):
    from api.main import send_test_notification as test_alert_func
    return test_alert_func(body, current_user)

@router.post("/siem/test")
def test_siem_connection(current_user: User = Depends(get_current_user)):
    from api.main import siem_test_connection as test_siem_func
    return test_siem_func(current_user)
