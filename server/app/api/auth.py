"""Parent login/logout and optional TOTP 2FA for the dashboard (F5-1, F5-2, F5 bonus)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.api.deps import CurrentPrincipal, CurrentWebSession, DbSession, ParentPrincipal
from app.core.crypto import TOTP_FIELD, FieldCipher
from app.core.ratelimit import client_ip, login_limiter, rate_limit, sensitive_limiter
from app.core.security import (
    LoginStatus,
    PasswordPolicyError,
    authenticate_parent,
    hash_password,
    is_locked,
    register_failure,
    register_success,
    verify_password,
)
from app.core.totp import (
    TOTP_ISSUER,
    generate_secret,
    normalize_secret,
    provisioning_uri,
    verify_totp,
)
from app.core.websession import (
    clear_session_cookie,
    create_web_session,
    prune_expired_sessions,
    revoke_all_for_parent,
    revoke_web_session,
    set_session_cookie,
)
from app.db.models import Parent
from app.services.audit import record_audit

router = APIRouter(prefix="/auth", tags=["auth"])


def _cipher(request: Request) -> FieldCipher:
    return FieldCipher.from_settings(request.app.state.settings)


@router.post("/login", dependencies=[Depends(rate_limit(login_limiter))])
def login(
    request: Request,
    response: Response,
    db: DbSession,
    email: Annotated[str, Form(max_length=254)],
    password: Annotated[str, Form(max_length=1024)],
    totp_code: Annotated[str | None, Form(max_length=16)] = None,
) -> Any:
    result = authenticate_parent(db, email, password, reset_on_success=False)
    if result.status is LoginStatus.LOCKED:
        db.commit()
        raise HTTPException(
            status.HTTP_423_LOCKED,
            "Tài khoản tạm khóa 15 phút do nhập sai nhiều lần. Vui lòng thử lại sau.",
        )
    if result.status is not LoginStatus.OK or result.parent is None:
        db.commit()  # persist the failure counter
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Email hoặc mật khẩu không đúng.")

    parent = result.parent
    if parent.totp_secret_enc is not None:
        code_clean = (totp_code or "").strip()
        if not code_clean:
            db.commit()
            return JSONResponse(
                {
                    "detail": (
                        "Tài khoản đã bật xác thực 2 bước (TOTP). "
                        "Vui lòng nhập mã 6 số từ ứng dụng xác thực."
                    ),
                    "totp_required": True,
                },
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
        secret = _cipher(request).decrypt(parent.totp_secret_enc, TOTP_FIELD)
        if not verify_totp(secret, code_clean):
            register_failure(parent)
            locked = is_locked(parent)
            db.commit()
            if locked:
                raise HTTPException(
                    status.HTTP_423_LOCKED,
                    "Tài khoản tạm khóa 15 phút do nhập sai nhiều lần. Vui lòng thử lại sau.",
                )
            return JSONResponse(
                {
                    "detail": "Mã xác thực 6 số (TOTP) không đúng hoặc đã hết hạn.",
                    "totp_required": True,
                },
                status_code=status.HTTP_401_UNAUTHORIZED,
            )

    register_success(parent)
    prune_expired_sessions(db, parent_id=parent.id)
    # A fresh id on every login (no session fixation).
    raw_id, row = create_web_session(db, "parent", parent_id=parent.id)
    db.commit()
    set_session_cookie(response, raw_id)
    return {"role": row.role, "csrf_token": row.csrf_token}


@router.get("/session")
def session_info(
    db: DbSession,
    ws: CurrentWebSession,
    principal: CurrentPrincipal,
) -> dict[str, Any]:
    """Role, CSRF token, expiry, admin status and TOTP 2FA flag for the current session."""
    totp_enabled = False
    if principal.role == "parent" and principal.parent_id is not None:
        parent = db.get(Parent, principal.parent_id)
        totp_enabled = parent is not None and parent.totp_secret_enc is not None
    return {
        "role": ws.role,
        "csrf_token": ws.csrf_token,
        "expires_at": ws.expires_at.isoformat(),
        "is_admin": principal.is_admin,
        "totp_enabled": totp_enabled,
    }


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(response: Response, db: DbSession, ws: CurrentWebSession) -> Response:
    revoke_web_session(ws)
    db.commit()
    response.status_code = status.HTTP_204_NO_CONTENT
    clear_session_cookie(response)
    return response


class PasswordChangeBody(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


@router.post("/password", dependencies=[Depends(rate_limit(sensitive_limiter))])
def change_password(
    request: Request,
    response: Response,
    body: PasswordChangeBody,
    db: DbSession,
    principal: ParentPrincipal,
) -> dict[str, Any]:
    """Change parent password, revoke all old sessions, and issue one fresh session."""
    assert principal.parent_id is not None
    parent = db.get(Parent, principal.parent_id)
    if parent is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Vui lòng đăng nhập.")
    ok, _ = verify_password(body.current_password, parent.password_hash)
    if not ok:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Mật khẩu hiện tại không đúng.")
    if body.new_password == body.current_password:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Mật khẩu mới phải khác mật khẩu hiện tại.",
        )
    try:
        parent.password_hash = hash_password(body.new_password)
    except PasswordPolicyError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc

    # Revoke every existing session on other devices/browsers, then issue a fresh one here.
    revoke_all_for_parent(db, parent.id)
    prune_expired_sessions(db, parent_id=parent.id)
    raw_id, row = create_web_session(db, "parent", parent_id=parent.id)
    record_audit(
        db,
        actor_type="parent",
        actor_id=parent.id,
        ip=client_ip(request),
        action="auth.password_change",
        target_type="parent",
        target_id=parent.id,
        new={"sessions_revoked": True},
    )
    db.commit()
    set_session_cookie(response, raw_id)
    return {"ok": True, "csrf_token": row.csrf_token}


class TotpEnableBody(BaseModel):
    password: str = Field(min_length=1, max_length=1024)
    secret: str = Field(min_length=16, max_length=128)
    code: str = Field(min_length=6, max_length=16)


class TotpDisableBody(BaseModel):
    password: str = Field(min_length=1, max_length=1024)
    code: str = Field(min_length=6, max_length=16)


@router.post("/totp/setup")
def totp_setup(db: DbSession, principal: ParentPrincipal) -> dict[str, Any]:
    """Generate a new Base32 secret + otpauth URI without activating it yet."""
    assert principal.parent_id is not None
    parent = db.get(Parent, principal.parent_id)
    if parent is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Vui lòng đăng nhập.")
    secret = generate_secret()
    return {
        "secret": secret,
        "otpauth_uri": provisioning_uri(secret, parent.email),
        "issuer": TOTP_ISSUER,
        "account": parent.email,
        "already_enabled": parent.totp_secret_enc is not None,
    }


@router.post("/totp/enable", dependencies=[Depends(rate_limit(sensitive_limiter))])
def totp_enable(
    request: Request,
    body: TotpEnableBody,
    db: DbSession,
    principal: ParentPrincipal,
) -> dict[str, bool]:
    """Verify current password + first TOTP code, then encrypt and store the secret."""
    assert principal.parent_id is not None
    parent = db.get(Parent, principal.parent_id)
    if parent is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Vui lòng đăng nhập.")
    ok, new_hash = verify_password(body.password, parent.password_hash)
    if not ok:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Mật khẩu hiện tại không đúng.")
    if new_hash is not None:
        parent.password_hash = new_hash

    cleaned_secret = "".join(body.secret.strip().upper().replace("-", "").split())
    try:
        normalize_secret(cleaned_secret)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    if not verify_totp(cleaned_secret, body.code):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Mã 6 số (TOTP) không khớp với mã bí mật. Hãy kiểm tra đồng hồ thiết bị và thử lại.",
        )

    parent.totp_secret_enc = _cipher(request).encrypt(cleaned_secret, TOTP_FIELD)
    record_audit(
        db,
        actor_type="parent",
        actor_id=parent.id,
        ip=client_ip(request),
        action="auth.totp_enable",
        target_type="parent",
        target_id=parent.id,
        new={"totp_enabled": True},
    )
    db.commit()
    return {"totp_enabled": True}


@router.post("/totp/disable", dependencies=[Depends(rate_limit(sensitive_limiter))])
def totp_disable(
    request: Request,
    body: TotpDisableBody,
    db: DbSession,
    principal: ParentPrincipal,
) -> dict[str, bool]:
    """Verify current password + active TOTP code, then turn off 2FA."""
    assert principal.parent_id is not None
    parent = db.get(Parent, principal.parent_id)
    if parent is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Vui lòng đăng nhập.")
    if parent.totp_secret_enc is None:
        return {"totp_enabled": False}
    ok, new_hash = verify_password(body.password, parent.password_hash)
    if not ok:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Mật khẩu hiện tại không đúng.")
    if new_hash is not None:
        parent.password_hash = new_hash

    secret = _cipher(request).decrypt(parent.totp_secret_enc, TOTP_FIELD)
    if not verify_totp(secret, body.code):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Mã 6 số (TOTP) hiện tại không đúng.",
        )
    parent.totp_secret_enc = None
    record_audit(
        db,
        actor_type="parent",
        actor_id=parent.id,
        ip=client_ip(request),
        action="auth.totp_disable",
        target_type="parent",
        target_id=parent.id,
        new={"totp_enabled": False},
    )
    db.commit()
    return {"totp_enabled": False}
