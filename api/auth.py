"""
TrustFlow API — Authentication & User Profile Router
"""
import os
import logging
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request, Body

import src.database as _db_mod
from src.database import User
from api.schemas import (
    RegisterRequest, LoginRequest, MfaSetupRequest, MfaVerifyRequest,
    MfaDisableRequest, MfaLoginRequest, RefreshRequest, LogoutRequest
)
from api.helpers import (
    _get_client_ip, _enforce_auth_rate_limit, _validate_password,
    _log_auth_event, serialize_user
)
from src.auth import (
    hash_password, verify_password, create_access_token, create_refresh_token,
    create_mfa_token, decode_token, get_current_user, revoke_refresh_token,
    revoke_all_user_refresh_tokens, blacklist_token,
    validate_refresh_token, create_password_reset_token, verify_password_reset_token,
    PASSWORD_RESET_EXPIRE_MINUTES
)
from utils.mailer import (
    send_email as _send_email_smtp, render_password_reset_email,
    is_configured as _mailer_configured
)
from pydantic import BaseModel

router = APIRouter(tags=["Authentication"])


def _get_db():
    import api.main as _main_mod
    return getattr(_main_mod, "db", _db_mod.db)



class ForgotPasswordRequest(BaseModel):
    email: str


class ResetPasswordRequest(BaseModel):
    token: str
    password: str


@router.post("/auth/register")
@router.post("/v1/auth/register")
async def auth_register(body: RegisterRequest, request: Request):
    db = _get_db()
    ip = _get_client_ip(request)
    _enforce_auth_rate_limit(ip, "register")
    _validate_password(body.password)
    existing = db.get_user_by_email(body.email)
    if existing:
        raise HTTPException(status_code=409, detail="Email already registered")

    pw_hash = hash_password(body.password)
    user = db.create_user(
        email=body.email,
        password_hash=pw_hash,
        display_name=body.display_name or body.email.split("@")[0],
    )
    access_token = create_access_token(user.id, user.email)
    refresh_token = create_refresh_token(user.id)

    await _log_auth_event(
        email=body.email, ip=ip, action="register",
        resource="/api/auth/register", status="success",
        tenant_id=user.id,
        detail=f"New account created: {body.email}",
    )

    return {
        "user": serialize_user(user),
        "access_token": access_token,
        "refresh_token": refresh_token,
    }




@router.post("/auth/forgot-password")
@router.post("/v1/auth/forgot-password")
async def auth_forgot_password(body: ForgotPasswordRequest, request: Request):
    db = _get_db()
    ip = _get_client_ip(request)
    _enforce_auth_rate_limit(ip, "forgot")

    generic = {
        "ok": True,
        "message": "If an account exists with that email, a reset link has been sent.",
    }

    email = (body.email or "").strip().lower()
    if not email:
        return generic

    user = db.get_user_by_email(email)
    if not user or not user.is_active:
        return generic

    if not _mailer_configured():
        logging.warning("forgot-password: SMTP not configured; refusing to send reset link for %s", email)
        return generic

    token = create_password_reset_token(user.id, user.email, user.password_hash)

    # Never build password-reset links from untrusted Origin/Referer headers.
    # Require APP_BASE_URL or match Origin against the explicit CORS allowlist.
    from urllib.parse import urlparse
    configured_base = os.getenv("APP_BASE_URL", "").strip().rstrip("/")
    allowed_origins = {
        o.strip().rstrip("/")
        for o in os.getenv("CORS_ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:3000").split(",")
        if o.strip()
    }
    base = configured_base
    if not base:
        candidate = (request.headers.get("origin") or "").strip().rstrip("/")
        if candidate:
            u = urlparse(candidate)
            norm = f"{u.scheme}://{u.netloc}".rstrip("/")
            if norm in allowed_origins:
                base = norm
    if not base:
        base = "http://localhost:5173"

    reset_url = f"{base}/reset-password?token={token}"

    html, text = render_password_reset_email(
        display_name=user.display_name or user.email,
        reset_url=reset_url,
        minutes_valid=PASSWORD_RESET_EXPIRE_MINUTES,
    )
    _send_email_smtp(
        to=user.email,
        subject="Reset your TrustFlow access key",
        html=html,
        text=text,
    )

    await _log_auth_event(
        email=user.email, ip=ip, action="forgot_password",
        resource="/api/auth/forgot-password", status="success",
        tenant_id=user.id,
        detail=f"Password reset link dispatched to {user.email}",
    )

    return generic


@router.post("/auth/reset-password")
@router.post("/v1/auth/reset-password")
async def auth_reset_password(body: ResetPasswordRequest, request: Request):
    db = _get_db()
    ip = _get_client_ip(request)
    _enforce_auth_rate_limit(ip, "reset")
    _validate_password(body.password)

    # Decode first to locate user, then validate single-use password fingerprint.
    try:
        raw_payload = decode_token(body.token)
    except HTTPException:
        raise HTTPException(status_code=400, detail="Invalid or expired reset token")
    if raw_payload.get("type") != "password_reset":
        raise HTTPException(status_code=400, detail="Invalid or expired reset token")

    try:
        user_id = int(raw_payload.get("sub"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid or expired reset token")

    user = db.get_user_by_id(user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=400, detail="Invalid or expired reset token")

    payload = verify_password_reset_token(body.token, user.password_hash)
    token_email = payload.get("email", "")
    if user.email.lower() != token_email.lower():
        raise HTTPException(status_code=400, detail="Invalid or expired reset token")

    new_hash = hash_password(body.password)
    updated = db.update_user_password(user.id, new_hash)
    if not updated:
        raise HTTPException(status_code=500, detail="Failed to update password")

    revoke_all_user_refresh_tokens(user.id)

    await _log_auth_event(
        email=user.email, ip=ip, action="reset_password",
        resource="/api/auth/reset-password", status="success",
        tenant_id=user.id,
        detail=f"Password reset completed for {user.email}",
    )

    return {"ok": True, "message": "Your password has been updated. Please log in with your new password."}


@router.post("/auth/login")
@router.post("/v1/auth/login")
async def auth_login(body: LoginRequest, request: Request):
    db = _get_db()
    ip = _get_client_ip(request)
    _enforce_auth_rate_limit(ip, "login")

    user = db.get_user_by_email(body.email)
    if not user or not verify_password(body.password, user.password_hash):
        await _log_auth_event(
            email=body.email, ip=ip, action="login",
            resource="/api/auth/login", status="failure",
            detail=f"Failed login attempt for {body.email}",
        )
        raise HTTPException(status_code=401, detail="Invalid credentials")

    if not user.is_active:
        await _log_auth_event(
            email=body.email, ip=ip, action="login",
            resource="/api/auth/login", status="failure",
            tenant_id=user.id,
            detail=f"Deactivated user attempted login: {body.email}",
        )
        raise HTTPException(status_code=403, detail="Account is deactivated")

    if user.mfa_enabled:
        mfa_token = create_mfa_token(user.id)
        return {
            "mfa_required": True,
            "mfa_token": mfa_token,
            "user": serialize_user(user)
        }

    access_token = create_access_token(user.id, user.email)

    refresh_token = create_refresh_token(user.id)

    await _log_auth_event(
        email=user.email, ip=ip, action="login",
        resource="/api/auth/login", status="success",
        tenant_id=user.id,
        detail=f"Successful login for {user.email}",
    )

    return {
        "user": serialize_user(user),
        "access_token": access_token,
        "refresh_token": refresh_token,
    }


@router.post("/auth/mfa/setup")
@router.post("/v1/auth/mfa/setup")
async def mfa_setup(
    request: Request,
    body: Optional[MfaSetupRequest] = Body(default=None),
    current_user: User = Depends(get_current_user),
):
    db = _get_db()
    import pyotp, qrcode, io, base64, json, secrets

    # Prevent overwriting active MFA without re-authentication
    if current_user.mfa_enabled:
        _enforce_auth_rate_limit(f"user:{current_user.id}", "mfa")
        pw = (body.password if body else "") or ""
        if not pw or not verify_password(pw, current_user.password_hash):
            raise HTTPException(status_code=403, detail="Current password required to reconfigure MFA")

    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(
        name=current_user.email,
        issuer_name="TrustFlow Security"
    )

    img = qrcode.make(provisioning_uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    qr_code_base64 = base64.b64encode(buf.getvalue()).decode("utf-8")

    backup_codes = [secrets.token_hex(4).upper() for _ in range(8)]
    hashed_codes = [hash_password(c) for c in backup_codes]
    db.update_user_mfa(
        current_user.id,
        mfa_enabled=bool(current_user.mfa_enabled),
        mfa_secret=secret,
        mfa_backup_codes=json.dumps(hashed_codes),
    )

    return {
        "secret": secret,
        "qr_code": f"data:image/png;base64,{qr_code_base64}",
        "backup_codes": backup_codes
    }


@router.post("/auth/mfa/verify")
@router.post("/v1/auth/mfa/verify")
async def mfa_verify(
    body: MfaVerifyRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
):
    db = _get_db()
    _enforce_auth_rate_limit(f"user:{current_user.id}", "mfa")
    import pyotp
    if not current_user.mfa_secret:
        raise HTTPException(status_code=400, detail="MFA setup has not been initiated")

    totp = pyotp.TOTP(current_user.mfa_secret)
    if not totp.verify(body.code):
        raise HTTPException(status_code=400, detail="Invalid verification code")

    db.update_user_mfa(current_user.id, mfa_enabled=True)
    db.log_audit(current_user.email, "mfa_enable", ip_address=_get_client_ip(request), detail="Enabled TOTP Multi-Factor Authentication", tenant_id=current_user.id)
    return {"success": True, "message": "MFA enabled successfully"}


@router.post("/auth/mfa/disable")
@router.post("/v1/auth/mfa/disable")
async def mfa_disable(
    body: MfaDisableRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
):
    db = _get_db()
    _enforce_auth_rate_limit(f"user:{current_user.id}", "mfa")
    import pyotp
    if not current_user.mfa_enabled or not current_user.mfa_secret:
        raise HTTPException(status_code=400, detail="MFA is not enabled")

    if not verify_password(body.password, current_user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid password")

    totp = pyotp.TOTP(current_user.mfa_secret)
    if not totp.verify(body.code):
        raise HTTPException(status_code=400, detail="Invalid verification code")

    db.update_user_mfa(current_user.id, mfa_enabled=False, mfa_secret="", mfa_backup_codes="[]")
    db.log_audit(current_user.email, "mfa_disable", ip_address=_get_client_ip(request), detail="Disabled Multi-Factor Authentication", tenant_id=current_user.id)
    return {"success": True, "message": "MFA disabled successfully"}


@router.post("/auth/login/mfa")
@router.post("/v1/auth/login/mfa")
async def login_mfa(body: MfaLoginRequest, request: Request):
    db = _get_db()
    ip = _get_client_ip(request)
    _enforce_auth_rate_limit(ip, "login")

    payload = decode_token(body.mfa_token)
    if not payload or payload.get("type") != "mfa_pending":
        raise HTTPException(status_code=401, detail="Invalid or expired MFA session")

    user_id = int(payload.get("sub"))
    _enforce_auth_rate_limit(f"user:{user_id}", "mfa")
    user = db.get_user_by_id(user_id)
    if not user or not user.is_active or not user.mfa_enabled:
        raise HTTPException(status_code=401, detail="Invalid MFA state")

    import pyotp, json
    valid_code = False

    if current_secret := user.mfa_secret:
        totp = pyotp.TOTP(current_secret)
        if totp.verify(body.code):
            valid_code = True

    if not valid_code and user.mfa_backup_codes:
        try:
            hashed_codes = json.loads(user.mfa_backup_codes)
            for idx, h_code in enumerate(hashed_codes):
                if verify_password(body.code, h_code):
                    valid_code = True
                    hashed_codes.pop(idx)
                    db.update_user_mfa(user.id, mfa_enabled=True, mfa_backup_codes=json.dumps(hashed_codes))
                    break
        except Exception:
            pass

    if not valid_code:
        await _log_auth_event(
            email=user.email, ip=ip, action="mfa_verify",
            resource="/api/auth/login/mfa", status="failure",
            tenant_id=user.id,
            detail=f"Failed MFA attempt for {user.email}",
        )
        raise HTTPException(status_code=401, detail="Invalid verification or backup code")

    access_token = create_access_token(user.id, user.email, role=user.role)
    refresh_token = create_refresh_token(user.id)

    await _log_auth_event(
        email=user.email, ip=ip, action="mfa_verify",
        resource="/api/auth/login/mfa", status="success",
        tenant_id=user.id,
        detail=f"Successful MFA verification for {user.email}",
    )

    return {
        "user": serialize_user(user),
        "access_token": access_token,
        "refresh_token": refresh_token,
    }


@router.post("/auth/refresh")
@router.post("/v1/auth/refresh")
async def auth_refresh(body: RefreshRequest, request: Request):
    db = _get_db()
    ip = _get_client_ip(request)
    _enforce_auth_rate_limit(ip, "refresh")

    user_id = validate_refresh_token(body.refresh_token)
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid or revoked refresh token")

    user = db.get_user_by_id(user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="User not found or inactive")

    # Rotate refresh token on every use to limit theft window
    revoke_refresh_token(body.refresh_token)
    new_access_token = create_access_token(user.id, user.email, role=user.role)
    new_refresh_token = create_refresh_token(user.id)
    return {
        "access_token": new_access_token,
        "refresh_token": new_refresh_token,
    }




@router.post("/auth/logout")
@router.post("/v1/auth/logout")
async def auth_logout(request: Request, body: Optional[LogoutRequest] = Body(default=None)):
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:]
        blacklist_token(token)

    refresh_t = body.refresh_token if body else None
    if refresh_t:
        revoke_refresh_token(refresh_t)

    return {"success": True, "message": "Logged out successfully"}



@router.get("/auth/me")
@router.get("/v1/auth/me")
def auth_me(current_user: User = Depends(get_current_user)):
    return {"user": serialize_user(current_user)}
