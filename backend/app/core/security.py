"""Production auth security: Argon2id hashing (+ legacy bcrypt upgrade), DB-backed JWT & refresh tokens."""

from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

import bcrypt
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.session import get_db
from app.models.models import AuthAuditLog, User, UserSession

bearer_scheme = HTTPBearer(auto_error=False)
_argon2 = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def hash_refresh_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def validate_password_strength(password: str) -> Optional[str]:
    if len(password) < 8:
        return "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Password must include at least one lowercase letter."
    if not re.search(r"\d", password):
        return "Password must include at least one number."
    if not re.search(r"[^A-Za-z0-9]", password):
        return "Password must include at least one special character."
    return None


def hash_password(password: str) -> str:
    """Hash password with Argon2id (OWASP recommended)."""
    return _argon2.hash(password)


def verify_password(plain_password: str, password_hash: str) -> Tuple[bool, bool]:
    """Verify Argon2id or legacy bcrypt hash.

    Returns (is_valid, needs_rehash_to_argon2).
    """
    if not password_hash:
        return False, False

    if password_hash.startswith("$argon2"):
        try:
            ok = _argon2.verify(password_hash, plain_password)
            return ok, _argon2.check_needs_rehash(password_hash)
        except (VerifyMismatchError, InvalidHashError):
            return False, False

    # Legacy bcrypt compatibility — auto-upgrade to Argon2id on successful login
    if password_hash.startswith(("$2a$", "$2b$", "$2y$")):
        try:
            ok = bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
            return ok, ok
        except (ValueError, TypeError):
            return False, False

    return False, False


def record_audit_event(
    db: Session,
    username: str,
    event_type: str,
    success: bool,
    request: Optional[Request] = None,
    user_id: Optional[int] = None,
    detail: Optional[str] = None,
) -> None:
    ip_addr = request.client.host if (request and request.client) else None
    ua = (request.headers.get("user-agent", "")[:255] or None) if request else None
    db.add(
        AuthAuditLog(
            user_id=user_id,
            username=username[:64],
            event_type=event_type[:64],
            success=success,
            ip_address=ip_addr,
            user_agent=ua,
            detail=detail,
        )
    )


def create_access_token(
    user_id: int,
    username: str,
    role: str,
    jti: Optional[str] = None,
    expires_minutes: Optional[int] = None,
) -> Tuple[str, str, datetime]:
    now = _utcnow()
    expire = now + timedelta(minutes=expires_minutes or settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    token_jti = jti or uuid.uuid4().hex
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "jti": token_jti,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    token = jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    return token, token_jti, expire


def create_persistent_session(
    db: Session,
    user: User,
    request: Optional[Request] = None,
) -> Tuple[str, str, datetime, UserSession]:
    """Create a DB-backed refresh & access session row.

    Returns (access_token, raw_refresh_token, access_expires_at, session_row).
    """
    now = _utcnow()
    access_token, access_jti, access_exp = create_access_token(user.id, user.username, user.role)
    raw_refresh = secrets.token_urlsafe(48)
    refresh_exp = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

    ip_addr = request.client.host if (request and request.client) else None
    ua = (request.headers.get("user-agent", "")[:255] or None) if request else None

    sess = UserSession(
        user_id=user.id,
        access_jti=access_jti,
        refresh_token_hash=hash_refresh_token(raw_refresh),
        ip_address=ip_addr,
        user_agent=ua,
        created_at=now,
        last_seen_at=now,
        expires_at=refresh_exp,
    )
    db.add(sess)
    db.flush()
    return access_token, raw_refresh, access_exp, sess


def rotate_session_tokens(
    db: Session,
    raw_refresh_token: str,
    request: Optional[Request] = None,
) -> Tuple[str, str, datetime, User, UserSession]:
    """Validate and rotate a DB-backed refresh token (single-use rotation)."""
    now = _utcnow()
    token_hash = hash_refresh_token(raw_refresh_token)
    sess = db.query(UserSession).filter(UserSession.refresh_token_hash == token_hash).first()

    if not sess or sess.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token is invalid or revoked.",
        )
    exp = _as_utc(sess.expires_at)
    if exp is not None and exp <= now:
        sess.revoked_at = now
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh session expired. Please sign in again.",
        )

    user = db.query(User).filter(User.id == sess.user_id).first()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or disabled.",
        )

    # Rotate BOTH access JTI and refresh token hash atomically
    new_access, new_jti, access_exp = create_access_token(user.id, user.username, user.role)
    new_refresh = secrets.token_urlsafe(48)
    sess.access_jti = new_jti
    sess.refresh_token_hash = hash_refresh_token(new_refresh)
    sess.last_seen_at = now
    sess.expires_at = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    if request and request.client:
        sess.ip_address = request.client.host
    record_audit_event(db, user.username, "token_refreshed", True, request=request, user_id=user.id)
    db.commit()
    return new_access, new_refresh, access_exp, user, sess


def revoke_session_by_access_token(db: Session, token: str) -> Optional[UserSession]:
    """Mark the DB session matching this access token JTI as revoked."""
    try:
        payload = jwt.decode(
            token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM], options={"verify_exp": False}
        )
    except jwt.InvalidTokenError:
        return None
    jti = payload.get("jti")
    if not jti:
        return None
    sess = db.query(UserSession).filter(UserSession.access_jti == jti).first()
    if sess and sess.revoked_at is None:
        sess.revoked_at = _utcnow()
        db.commit()
    return sess


def decode_and_verify_session(token: str, db: Session) -> Tuple[dict, User, Optional[UserSession]]:
    """Verify JWT signature, expiry, AND active non-revoked status in database."""
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access token expired.",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
        ) from exc

    jti = payload.get("jti")
    sess = None
    if jti:
        sess = db.query(UserSession).filter(UserSession.access_jti == jti).first()
        if sess is None or sess.revoked_at is not None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked. Please sign in again.",
            )
        exp = _as_utc(sess.expires_at)
        if exp is not None and exp <= _utcnow():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session expired. Please sign in again.",
            )

    try:
        user_id = int(payload.get("sub", ""))
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed token.") from exc

    user = db.query(User).filter(User.id == user_id).first()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or disabled.",
        )
    return payload, user, sess


def decode_ws_token(token: str, db: Session) -> Optional[User]:
    try:
        _payload, user, _sess = decode_and_verify_session(token, db)
        return user
    except HTTPException:
        return None


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    _payload, user, _sess = decode_and_verify_session(credentials.credentials, db)
    return user


def get_current_jti(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> Optional[str]:
    if not credentials or not credentials.credentials:
        return None
    try:
        payload = jwt.decode(
            credentials.credentials,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
            options={"verify_exp": False},
        )
        return payload.get("jti")
    except jwt.InvalidTokenError:
        return None


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator role required for this action.",
        )
    return current_user
