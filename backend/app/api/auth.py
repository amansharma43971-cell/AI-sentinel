"""Real production auth API: Argon2id, DB refresh sessions, lockout, RBAC & audit trail."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.ws_tickets import issue_ws_ticket
from app.core.security import (
    _as_utc,
    bearer_scheme,
    create_persistent_session,
    decode_and_verify_session,
    get_current_jti,
    get_current_user,
    hash_password,
    record_audit_event,
    require_admin,
    revoke_session_by_access_token,
    rotate_session_tokens,
    validate_password_strength,
    verify_password,
)
from app.database.session import get_db
from app.models.models import AuthAuditLog, User, UserSession
from app.schemas.schemas import (
    AdminUserCreateRequest,
    AdminUserUpdateRequest,
    AuthAuditLogResponse,
    AuthTokenResponse,
    ChangePasswordRequest,
    LoginRequest,
    RefreshTokenRequest,
    RegisterRequest,
    UserResponse,
    UserSessionResponse,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/login", response_model=AuthTokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> AuthTokenResponse:
    now = datetime.now(timezone.utc)
    ident = payload.username.strip()
    user = (
        db.query(User)
        .filter((User.username == ident) | (User.email == ident.lower()))
        .first()
    )

    if not user:
        record_audit_event(db, ident, "login_failed", False, request=request, detail="Unknown account")
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password.",
        )

    locked_until = _as_utc(user.locked_until)
    if locked_until and locked_until > now:
        remaining = max(1, int((locked_until - now).total_seconds() // 60) + 1)
        record_audit_event(
            db, user.username, "login_blocked_locked", False, request=request, user_id=user.id,
            detail=f"Account locked for {remaining} more minute(s)",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail=f"Account temporarily locked due to repeated failed attempts. Try again in {remaining} minute(s).",
        )

    ok, needs_rehash = verify_password(payload.password, user.password_hash)
    if not ok:
        user.failed_login_attempts += 1
        detail = f"Invalid password (attempt {user.failed_login_attempts}/{settings.MAX_FAILED_LOGIN_ATTEMPTS})"
        if user.failed_login_attempts >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
            user.locked_until = now + timedelta(minutes=settings.LOCKOUT_MINUTES)
            record_audit_event(
                db, user.username, "account_locked", False, request=request, user_id=user.id,
                detail=f"Locked for {settings.LOCKOUT_MINUTES} min after {user.failed_login_attempts} failures",
            )
            detail = f"Account locked for {settings.LOCKOUT_MINUTES} minutes after repeated failed attempts."
        else:
            record_audit_event(db, user.username, "login_failed", False, request=request, user_id=user.id, detail=detail)
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)

    if not user.is_active:
        record_audit_event(db, user.username, "login_disabled", False, request=request, user_id=user.id)
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled.")

    # Auto-upgrade legacy bcrypt hash to Argon2id transparently
    if needs_rehash:
        user.password_hash = hash_password(payload.password)

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    access_token, refresh_token, access_exp, sess = create_persistent_session(db, user, request=request)
    record_audit_event(
        db, user.username, "login_success", True, request=request, user_id=user.id,
        detail="Rehashed legacy password to Argon2id" if needs_rehash else f"Session #{sess.id}",
    )
    db.commit()
    db.refresh(user)

    return AuthTokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_at=access_exp,
        session_id=sess.id,
        user=UserResponse.model_validate(user),
    )


@router.get("/config")
def auth_public_config(db: Session = Depends(get_db)) -> dict:
    has_users = db.query(User).count() > 0
    return {
        "allow_public_registration": settings.ALLOW_PUBLIC_REGISTRATION or (not has_users),
        "has_users": has_users,
    }


@router.post("/register", response_model=AuthTokenResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> AuthTokenResponse:
    username = payload.username.strip()
    email = payload.email.strip().lower()
    is_first = db.query(User).count() == 0
    created_by: Optional[User] = None

    if not is_first and not settings.ALLOW_PUBLIC_REGISTRATION:
        if credentials and credentials.scheme.lower() == "bearer":
            try:
                _payload, candidate, _sess = decode_and_verify_session(credentials.credentials, db)
                if candidate.role == "admin":
                    created_by = candidate
            except HTTPException:
                created_by = None
        if created_by is None:
            record_audit_event(
                db, username, "register_blocked_disabled", False, request=request,
                detail="Public registration disabled (admin auth required)",
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Public registration is disabled. Contact an administrator to create an account.",
            )

    pw_err = validate_password_strength(payload.password)
    if pw_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=pw_err)
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Enter a valid email address.")
    if db.query(User).filter(User.username == username).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username already exists.")
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered.")

    user = User(
        username=username,
        email=email,
        full_name=payload.full_name.strip() or username,
        password_hash=hash_password(payload.password),
        role="admin" if is_first else "analyst",
        is_active=True,
        last_login_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.flush()

    access_token, refresh_token, access_exp, sess = create_persistent_session(db, user, request=request)
    detail = f"Assigned role '{user.role}'" + (f" (by admin '{created_by.username}')" if created_by else "")
    record_audit_event(
        db, user.username, "register", True, request=request, user_id=user.id,
        detail=detail,
    )
    db.commit()
    db.refresh(user)

    return AuthTokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_at=access_exp,
        session_id=sess.id,
        user=UserResponse.model_validate(user),
    )


@router.post("/refresh", response_model=AuthTokenResponse)
def refresh_tokens(payload: RefreshTokenRequest, request: Request, db: Session = Depends(get_db)) -> AuthTokenResponse:
    access_token, new_refresh, access_exp, user, sess = rotate_session_tokens(
        db, payload.refresh_token, request=request
    )
    return AuthTokenResponse(
        access_token=access_token,
        refresh_token=new_refresh,
        expires_at=access_exp,
        session_id=sess.id,
        user=UserResponse.model_validate(user),
    )


@router.post("/ws-ticket")
def create_ws_ticket(current_user: User = Depends(get_current_user)) -> dict:
    ticket, ttl = issue_ws_ticket(current_user.id)
    return {"ticket": ticket, "expires_in_seconds": ttl}


@router.get("/me", response_model=UserResponse)
def me(current_user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse.model_validate(current_user)


@router.post("/logout")
def logout(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    if credentials and credentials.credentials:
        revoke_session_by_access_token(db, credentials.credentials)
    record_audit_event(db, current_user.username, "logout", True, request=request, user_id=current_user.id)
    db.commit()
    return {"message": "Session revoked and logged out."}


@router.post("/logout-all")
def logout_all_sessions(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    now = datetime.now(timezone.utc)
    count = (
        db.query(UserSession)
        .filter(UserSession.user_id == current_user.id, UserSession.revoked_at.is_(None))
        .update({UserSession.revoked_at: now})
    )
    record_audit_event(
        db, current_user.username, "logout_all", True, request=request, user_id=current_user.id,
        detail=f"Revoked {count} active session(s)",
    )
    db.commit()
    return {"revoked_sessions": int(count), "message": f"Revoked {count} active session(s)."}


@router.get("/sessions")
def list_my_sessions(
    current_user: User = Depends(get_current_user),
    current_jti: Optional[str] = Depends(get_current_jti),
    db: Session = Depends(get_db),
) -> dict:
    now = datetime.now(timezone.utc)
    rows = (
        db.query(UserSession)
        .filter(
            UserSession.user_id == current_user.id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
        )
        .order_by(UserSession.last_seen_at.desc())
        .all()
    )
    return {
        "items": [
            UserSessionResponse(
                id=s.id,
                ip_address=s.ip_address,
                user_agent=s.user_agent,
                created_at=s.created_at,
                last_seen_at=s.last_seen_at,
                expires_at=s.expires_at,
                is_current=(s.access_jti == current_jti),
            ).model_dump()
            for s in rows
        ]
    }


@router.delete("/sessions/{session_id}")
def revoke_session(
    session_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    sess = db.query(UserSession).filter(UserSession.id == session_id).first()
    if not sess:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found.")
    if sess.user_id != current_user.id and current_user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not permitted to revoke this session.")
    sess.revoked_at = datetime.now(timezone.utc)
    record_audit_event(
        db, current_user.username, "session_revoked", True, request=request, user_id=current_user.id,
        detail=f"Revoked session #{session_id}",
    )
    db.commit()
    return {"message": f"Session #{session_id} revoked."}


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    current_jti: Optional[str] = Depends(get_current_jti),
    db: Session = Depends(get_db),
) -> dict:
    ok, _rehash = verify_password(payload.current_password, current_user.password_hash)
    if not ok:
        record_audit_event(
            db, current_user.username, "password_change_failed", False, request=request, user_id=current_user.id
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect.")
    pw_err = validate_password_strength(payload.new_password)
    if pw_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=pw_err)
    if payload.current_password == payload.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must differ from current password.",
        )

    current_user.password_hash = hash_password(payload.new_password)
    # Revoke all OTHER active sessions upon password change
    now = datetime.now(timezone.utc)
    db.query(UserSession).filter(
        UserSession.user_id == current_user.id,
        UserSession.access_jti != current_jti,
        UserSession.revoked_at.is_(None),
    ).update({UserSession.revoked_at: now})

    record_audit_event(
        db, current_user.username, "password_changed", True, request=request, user_id=current_user.id,
        detail="Re-hashed with Argon2id; other sessions revoked",
    )
    db.commit()
    return {"message": "Password updated successfully. Other active sessions were revoked."}


# --- Admin RBAC & Audit Logs ---
@router.get("/users")
def list_users(
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    users = db.query(User).order_by(User.created_at.asc()).all()
    return {"items": [UserResponse.model_validate(u).model_dump() for u in users]}


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user_admin(
    payload: AdminUserCreateRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> UserResponse:
    username = payload.username.strip()
    email = payload.email.strip().lower()

    pw_err = validate_password_strength(payload.password)
    if pw_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=pw_err)
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Enter a valid email address.")
    if db.query(User).filter(User.username == username).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username already exists.")
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered.")

    user = User(
        username=username,
        email=email,
        full_name=payload.full_name.strip() or username,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    db.flush()
    record_audit_event(
        db, admin.username, "admin_user_created", True, request=request, user_id=admin.id,
        detail=f"Created user '{username}' with role '{payload.role}'",
    )
    db.commit()
    db.refresh(user)
    return UserResponse.model_validate(user)


@router.patch("/users/{user_id}", response_model=UserResponse)
def update_user_admin(
    user_id: int,
    payload: AdminUserUpdateRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> UserResponse:
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    if user.id == admin.id and payload.is_active is False:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="You cannot disable your own account.")
    if user.id == admin.id and payload.role == "analyst":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="You cannot demote yourself.")

    changes = []
    if payload.role is not None and payload.role != user.role:
        changes.append(f"role:{user.role}->{payload.role}")
        user.role = payload.role
    if payload.is_active is not None and payload.is_active != user.is_active:
        changes.append(f"active:{user.is_active}->{payload.is_active}")
        user.is_active = payload.is_active
        if not user.is_active:
            now = datetime.now(timezone.utc)
            db.query(UserSession).filter(
                UserSession.user_id == user.id, UserSession.revoked_at.is_(None)
            ).update({UserSession.revoked_at: now})
    if payload.unlock:
        user.failed_login_attempts = 0
        user.locked_until = None
        changes.append("unlocked")

    record_audit_event(
        db, admin.username, "admin_user_updated", True, request=request, user_id=admin.id,
        detail=f"Target={user.username} ({', '.join(changes) or 'no changes'})",
    )
    db.commit()
    db.refresh(user)
    return UserResponse.model_validate(user)


@router.get("/audit-logs")
def get_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    rows = db.query(AuthAuditLog).order_by(AuthAuditLog.created_at.desc()).limit(limit).all()
    return {"items": [AuthAuditLogResponse.model_validate(r).model_dump() for r in rows]}
