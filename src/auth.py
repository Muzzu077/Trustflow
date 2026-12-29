"""
TrustFlow Authentication Module
JWT + bcrypt authentication for multi-tenant SaaS.
"""
import os
import hashlib
import time
from datetime import datetime, timedelta
from typing import Optional

import bcrypt
import jwt
from fastapi import Request, HTTPException

from src.database import User, RefreshToken
import src.database as _db_mod

db = _db_mod.db

def _get_db():
    return db



class AuthenticationError(HTTPException):
    def __init__(self, detail: str = "Authentication required"):
        super().__init__(status_code=401, detail=detail)

from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(__file__), '..', '.env'))

_jwt_secret = os.getenv("JWT_SECRET_KEY", "").strip()
if not _jwt_secret:
    raise RuntimeError(
        "JWT_SECRET_KEY is not configured. Set a strong random secret (>= 32 chars) in environment."
    )
SECRET_KEY = _jwt_secret

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
REFRESH_TOKEN_EXPIRE_DAYS = 7

import redis

_redis_auth = None
_redis_retry_after = 0.0
_fallback_revoked_tokens: dict[str, float] = {}


def _get_auth_redis():
    global _redis_auth, _redis_retry_after
    if _redis_auth is not None:
        return _redis_auth
    if time.monotonic() < _redis_retry_after:
        return None
    try:
        client = redis.Redis.from_url(
            os.getenv("REDIS_URL", "redis://localhost:6379/0"),
            socket_connect_timeout=2,
            socket_timeout=2,
            decode_responses=True,
        )
        client.ping()
        _redis_auth = client
        return _redis_auth
    except Exception:
        _redis_retry_after = time.monotonic() + 30.0
        return None


def _prune_fallback_blacklist() -> None:
    now = time.time()
    if len(_fallback_revoked_tokens) > 1000:
        expired = [tok for tok, exp in _fallback_revoked_tokens.items() if exp <= now]
        for tok in expired:
            _fallback_revoked_tokens.pop(tok, None)


def blacklist_token(token: str, expires_in_seconds: int = ACCESS_TOKEN_EXPIRE_MINUTES * 60):
    global _redis_auth, _redis_retry_after
    exp = time.time() + max(1, int(expires_in_seconds))
    r = _get_auth_redis()
    if r is not None:
        try:
            r.setex(f"tf:blacklist:token:{token}", max(1, int(expires_in_seconds)), "1")
            return
        except Exception:
            _redis_auth = None
            _redis_retry_after = time.monotonic() + 30.0
    _prune_fallback_blacklist()
    _fallback_revoked_tokens[token] = exp


def is_token_blacklisted(token: str) -> bool:
    global _redis_auth, _redis_retry_after
    r = _get_auth_redis()
    if r is not None:
        try:
            return bool(r.exists(f"tf:blacklist:token:{token}"))
        except Exception:
            _redis_auth = None
            _redis_retry_after = time.monotonic() + 30.0
    exp = _fallback_revoked_tokens.get(token)
    if exp is None:
        return False
    if exp <= time.time():
        _fallback_revoked_tokens.pop(token, None)
        return False
    return True


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))


def create_access_token(user_id: int, email: str, role: Optional[str] = None) -> str:
    payload = {
        "sub": str(user_id),
        "email": email,
        "type": "access",
        "exp": datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
        "iat": datetime.utcnow(),
    }
    if role:
        payload["role"] = role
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
    session = _get_db().Session()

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


def decode_access_token(token: str) -> Optional[dict]:
    try:
        if is_token_blacklisted(token):
            return None
        payload = decode_token(token)
        if payload.get("type") != "access":
            return None
        return payload
    except Exception:
        return None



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
    session = _get_db().Session()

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
    session = _get_db().Session()

    try:
        rt = session.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
        if rt:
            rt.revoked = True
            session.commit()
    finally:
        session.close()


def revoke_all_user_refresh_tokens(user_id: int) -> int:
    session = _get_db().Session()
    try:
        updated = (
            session.query(RefreshToken)
            .filter(RefreshToken.user_id == user_id, RefreshToken.revoked == False)
            .update({"revoked": True}, synchronize_session=False)
        )
        session.commit()
        return int(updated or 0)
    finally:
        session.close()


def validate_refresh_token(token: str) -> int:
    """Validate refresh token and return user_id."""
    payload = decode_token(token)
    if payload.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Invalid token type")
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    session = _get_db().Session()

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
