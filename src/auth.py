"""
TrustFlow Authentication Module
JWT + bcrypt authentication for multi-tenant SaaS.
"""
import os
import hashlib
from datetime import datetime, timedelta

import bcrypt
import jwt
from fastapi import Request, HTTPException

from src.database import db, User, RefreshToken

class AuthenticationError(HTTPException):
    def __init__(self, detail: str = "Authentication required"):
        super().__init__(status_code=401, detail=detail)

SECRET_KEY = os.getenv("JWT_SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("JWT_SECRET_KEY is not configured.")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
REFRESH_TOKEN_EXPIRE_DAYS = 7

import redis
try:
    _redis_auth = redis.Redis.from_url(os.getenv("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True)
    _redis_auth.ping()
    _use_redis_auth = True
except Exception:
    _redis_auth = None
    _use_redis_auth = False

_fallback_revoked_tokens = set()

def blacklist_token(token: str, expires_in_seconds: int = 1800):
    if _use_redis_auth:
        try:
            _redis_auth.setex(f"tf:blacklist:token:{token}", expires_in_seconds, "1")
        except Exception:
            _fallback_revoked_tokens.add(token)
    else:
        _fallback_revoked_tokens.add(token)

def is_token_blacklisted(token: str) -> bool:
    if _use_redis_auth:
        try:
            return bool(_redis_auth.exists(f"tf:blacklist:token:{token}"))
        except Exception:
            return token in _fallback_revoked_tokens
    return token in _fallback_revoked_tokens


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))


def create_access_token(user_id: int, email: str) -> str:
    payload = {
        "sub": str(user_id),
        "email": email,
        "type": "access",
        "exp": datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
        "iat": datetime.utcnow(),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def create_refresh_token(user_id: int) -> str:
    import uuid
    payload = {
        "sub": str(user_id),
        "type": "refresh",
        "jti": str(uuid.uuid4()),
        "exp": datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS),
        "iat": datetime.utcnow(),
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    # Store hash in DB
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    session = db.Session()
    try:
        rt = RefreshToken(
            user_id=user_id,
            token_hash=token_hash,
            expires_at=datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS),
        )
        session.add(rt)
        session.commit()
    finally:
        session.close()
    return token

def create_mfa_token(user_id: int) -> str:
    payload = {
        "sub": str(user_id),
        "type": "mfa_pending",
        "exp": datetime.utcnow() + timedelta(minutes=5),
        "iat": datetime.utcnow(),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


# ─── Password reset tokens ────────────────────────────────────────────────────
# Short-lived JWT bound to the user's current password hash so a token
# becomes invalid the moment the password is changed (single-use by design).
PASSWORD_RESET_EXPIRE_MINUTES = 30


def _reset_fingerprint(password_hash: str) -> str:
    """A stable, short fingerprint of the current password so tokens self-invalidate on change."""
    return hashlib.sha256(password_hash.encode()).hexdigest()[:16]


def create_password_reset_token(user_id: int, email: str, password_hash: str) -> str:
    payload = {
        "sub": str(user_id),
        "email": email,
        "type": "password_reset",
        "fp": _reset_fingerprint(password_hash),
        "exp": datetime.utcnow() + timedelta(minutes=PASSWORD_RESET_EXPIRE_MINUTES),
        "iat": datetime.utcnow(),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def verify_password_reset_token(token: str, current_password_hash: str) -> dict:
    """
    Validate a password-reset JWT. Raises HTTPException on any failure.
    The token becomes single-use because the fingerprint stops matching
    the moment the password changes.
    """
    payload = decode_token(token)
    if payload.get("type") != "password_reset":
        raise HTTPException(status_code=400, detail="Invalid reset token")
    if payload.get("fp") != _reset_fingerprint(current_password_hash):
        raise HTTPException(status_code=400, detail="This reset link has already been used")
    return payload



def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")


def get_current_user(request: Request) -> User:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    token = auth_header[7:]
    # Check if token was revoked via logout
    if is_token_blacklisted(token):
        raise HTTPException(status_code=401, detail="Token has been revoked")
    payload = decode_token(token)
    if payload.get("type") != "access":
        raise HTTPException(status_code=401, detail="Invalid token type")
    user_id = int(payload["sub"])
    session = db.Session()
    try:
        user = session.query(User).filter(User.id == user_id, User.is_active == True).first()
        if not user:
            raise HTTPException(status_code=401, detail="User not found or inactive")
        # Detach from session so it can be used outside
        session.expunge(user)
        return user
    finally:
        session.close()


def require_admin(request: Request) -> User:
    """FastAPI dependency — only allow users with role='admin'."""
    user = get_current_user(request)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return user


def get_current_user_optional(request: Request):
    """Returns User or None — for backward-compatible endpoints."""
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return None
    try:
        return get_current_user(request)
    except HTTPException:
        return None


def revoke_refresh_token(token: str):
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    session = db.Session()
    try:
        rt = session.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
        if rt:
            rt.revoked = True
            session.commit()
    finally:
        session.close()


def validate_refresh_token(token: str) -> int:
    """Validate refresh token and return user_id."""
    payload = decode_token(token)
    if payload.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Invalid token type")
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    session = db.Session()
    try:
        rt = session.query(RefreshToken).filter(
            RefreshToken.token_hash == token_hash,
            RefreshToken.revoked == False,
        ).first()
        if not rt:
            raise HTTPException(status_code=401, detail="Refresh token revoked or not found")
        if rt.expires_at < datetime.utcnow():
            raise HTTPException(status_code=401, detail="Refresh token expired")
        return int(payload["sub"])
    finally:
        session.close()
