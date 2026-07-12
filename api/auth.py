from fastapi import APIRouter, Depends, Request, Body
from api.schemas import RegisterRequest, LoginRequest, MfaVerifyRequest, MfaDisableRequest, MfaLoginRequest, RefreshRequest, LogoutRequest
from src.database import User
from src.auth import get_current_user

router = APIRouter(tags=["Authentication"])

@router.post("/auth/register")
async def register(body: RegisterRequest, request: Request):
    from api.main import auth_register
    return await auth_register(body, request)

@router.post("/auth/login")
async def login(body: LoginRequest, request: Request):
    from api.main import auth_login
    return await auth_login(body, request)

@router.post("/auth/mfa/setup")
async def mfa_setup(current_user: User = Depends(get_current_user)):
    from api.main import mfa_setup as setup_func
    return await setup_func(current_user)

@router.post("/auth/mfa/verify")
async def mfa_verify(body: MfaVerifyRequest, current_user: User = Depends(get_current_user)):
    from api.main import mfa_verify as verify_func
    return await verify_func(body, current_user)

@router.post("/auth/mfa/disable")
async def mfa_disable(body: MfaDisableRequest, current_user: User = Depends(get_current_user)):
    from api.main import mfa_disable as disable_func
    return await disable_func(body, current_user)

@router.post("/auth/login/mfa")
async def login_mfa(body: MfaLoginRequest, request: Request):
    from api.main import login_mfa as login_mfa_func
    return await login_mfa_func(body, request)

@router.post("/auth/refresh")
async def refresh(body: RefreshRequest, request: Request):
    from api.main import auth_refresh
    return await auth_refresh(body, request)

@router.post("/auth/logout")
async def logout(request: Request, body: LogoutRequest = Body(default=None)):
    from api.main import auth_logout
    return await auth_logout(request, body)

@router.get("/auth/me")
def auth_me(current_user: User = Depends(get_current_user)):
    from api.main import auth_me as me_func
    return me_func(current_user)
