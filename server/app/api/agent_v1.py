"""Agent API ``/api/v1`` (PROTOCOL P-1…P-4). Bearer tokens, no cookies, no CSRF.

``device_id``/``child_id`` always come from the verified token, never from the body.
Errors use the PROTOCOL shape ``{"error": "<code>", "detail": "<msg>"}``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.api.deps import DbSession
from app.core.device_tokens import ACCESS_TTL, AccessClaims, TokenError, verify_access_token
from app.core.ratelimit import RateLimiter, client_ip, rate_limit
from app.core.signing import policy_verify_key_b64
from app.db.base import utcnow
from app.services.enrollment import authenticate_device, enroll_device, refresh_tokens
from app.services.policy import latest_policy, signed_document

router = APIRouter(prefix="/api/v1", tags=["agent"])

# A code is 8 chars from 32 symbols and lives 10 minutes; this keeps guessing hopeless.
enroll_limiter = RateLimiter(10, 60.0)
refresh_limiter = RateLimiter(30, 60.0)

_STATUS = {
    "invalid_code": status.HTTP_400_BAD_REQUEST,
}


def token_error_response(exc: TokenError) -> JSONResponse:
    code = _STATUS.get(exc.code, status.HTTP_401_UNAUTHORIZED)
    headers = {"WWW-Authenticate": "Bearer"} if code == status.HTTP_401_UNAUTHORIZED else None
    return JSONResponse({"error": exc.code, "detail": exc.detail}, code, headers=headers)


# --- authentication dependency --------------------------------------------------------


@dataclass(frozen=True)
class DevicePrincipal:
    device_id: str
    child_id: int
    claims: AccessClaims


def _bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    return token.strip() if scheme.lower() == "bearer" and token.strip() else None


def current_device(
    request: Request,
    db: DbSession,
    authorization: Annotated[str | None, Header()] = None,
) -> DevicePrincipal:
    token = _bearer(authorization)
    if token is None:
        raise TokenError("invalid_token", "Thiếu access token.")
    hmac_key = request.app.state.settings.hmac_key_bytes
    device, claims = authenticate_device(db, hmac_key, token)
    return DevicePrincipal(device_id=device.id, child_id=device.child_id, claims=claims)


CurrentDevice = Annotated[DevicePrincipal, Depends(current_device)]


# --- schemas --------------------------------------------------------------------------


class EnrollIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(min_length=1, max_length=16)
    # sha256(MachineGuid || salt) computed on the agent: never the raw machine id (NT2).
    fingerprint: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    agent_version: str = Field(pattern=r"^[0-9A-Za-z.+-]{1,32}$")

    @field_validator("fingerprint")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()


class TokensOut(BaseModel):
    access_token: str
    access_expires_in: int
    refresh_token: str
    server_time: float


class EnrollOut(TokensOut):
    device_id: str
    child_id: int
    policy_version: int
    policy_verify_key: str | None


class RefreshIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_id: str = Field(min_length=1, max_length=36)
    refresh_token: str = Field(min_length=1, max_length=128)


# --- endpoints ------------------------------------------------------------------------


@router.post(
    "/enroll",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit(enroll_limiter))],
)
def enroll(body: EnrollIn, request: Request, db: DbSession) -> EnrollOut:
    """P-1: redeem the parent's one-time code (the parent's consent was recorded when the
    code was created)."""
    settings = request.app.state.settings
    result = enroll_device(
        db,
        settings.hmac_key_bytes,
        raw_code=body.code,
        fingerprint=body.fingerprint,
        ip=client_ip(request),
    )
    verify_key = policy_verify_key_b64(settings)
    db.commit()
    tokens = result.tokens
    return EnrollOut(
        device_id=result.device.id,
        child_id=result.device.child_id,
        access_token=tokens.access_token,
        access_expires_in=int(ACCESS_TTL.total_seconds()),
        refresh_token=tokens.refresh_token,
        server_time=utcnow().timestamp(),
        policy_version=result.policy_version,
        policy_verify_key=verify_key,
    )


@router.post("/token/refresh", dependencies=[Depends(rate_limit(refresh_limiter))])
def token_refresh(
    body: RefreshIn,
    request: Request,
    db: DbSession,
    authorization: Annotated[str | None, Header()] = None,
) -> TokensOut:
    """Rotate the token pair. The old refresh token stops working; the old access token,
    if sent as Bearer, is put on the revocation list."""
    hmac_key = request.app.state.settings.hmac_key_bytes
    previous: AccessClaims | None = None
    old_access = _bearer(authorization)
    if old_access is not None:
        try:
            previous = verify_access_token(hmac_key, old_access)
        except TokenError:
            previous = None  # expired or junk: nothing left to revoke
    pair = refresh_tokens(
        db,
        hmac_key,
        device_id=body.device_id,
        refresh_token=body.refresh_token,
        previous_access=previous,
    )
    db.commit()
    return TokensOut(
        access_token=pair.access_token,
        access_expires_in=int(ACCESS_TTL.total_seconds()),
        refresh_token=pair.refresh_token,
        server_time=utcnow().timestamp(),
    )


@router.get("/policy", response_model=None)
def get_policy(dev: CurrentDevice, db: DbSession) -> dict[str, Any] | JSONResponse:
    """F4-3: latest signed policy of the token's child. The agent verifies ``sig`` with the
    Ed25519 public key from enrollment and refuses a bad signature or an older version."""
    policy = latest_policy(db, dev.child_id)
    if policy is None:
        return JSONResponse(
            {"error": "no_policy", "detail": "Chưa có chính sách cho trẻ này."},
            status.HTTP_404_NOT_FOUND,
        )
    return signed_document(policy)
