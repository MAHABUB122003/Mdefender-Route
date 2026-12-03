"""Authentication business logic.

Everything here is transport-agnostic: the API routers validate input, call a
service function, and shape the response. That keeps the security rules in one
place and lets tests exercise them without HTTP.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import httpx
import jwt

from ..core.config import settings
from ..core.errors import ApiError
from ..core.security import (
    create_token,
    decode_token,
    generate_recovery_codes,
    generate_totp_secret,
    hash_password,
    hash_recovery_code,
    new_refresh_token,
    password_problems,
    totp_uri,
    verify_password,
    verify_totp,
)
from ..models.auth import (
    GoogleAuthRequest,
    LoginRequest,
    MfaChallengeRequest,
    ResetPasswordRequest,
    SignUpRequest,
)
from ..store import get_store
from .email import email_service, reset_url, verification_url

MAX_FAILED_ATTEMPTS = 10
LOCK_MINUTES = 15

PUBLIC_FIELDS = (
    "id",
    "name",
    "email",
    "email_verified",
    "avatar_url",
    "plan",
    "mode",
    "mfa_enabled",
    "created_at",
    "last_login_at",
)


def _now() -> datetime:
    return datetime.now(UTC)


def public_user(user: dict[str, Any]) -> dict[str, Any]:
    return {field: user.get(field) for field in PUBLIC_FIELDS}


def _user_agent(agent: str | None) -> str | None:
    return (agent or "")[:400] or None


# ------------------------------------------------------------------ sessions
async def _issue_session(
    user: dict[str, Any],
    *,
    user_agent: str | None = None,
    ip: str | None = None,
    family_id: str | None = None,
) -> dict[str, Any]:
    store = get_store()
    raw_refresh, refresh_hash = new_refresh_token()
    now = _now()

    session = {
        "id": uuid4().hex,
        "user_id": user["id"],
        "family_id": family_id or uuid4().hex,
        "refresh_hash": refresh_hash,
        "user_agent": _user_agent(user_agent),
        "ip": ip,
        "created_at": now,
        "last_used_at": now,
        "expires_at": now + timedelta(days=settings.refresh_token_days),
        "revoked_at": None,
        "replaced_by": None,
    }
    await store.create_session(session)

    access_token, _, _ = create_token(
        subject=user["id"],
        purpose="access",
        expires_in=timedelta(minutes=settings.access_token_minutes),
        extra={"sid": session["id"]},
    )

    return {
        "access_token": access_token,
        "refresh_token": raw_refresh,
        "token_type": "bearer",
        "expires_in": settings.access_token_minutes * 60,
        "user": public_user(user),
    }


def _auth_failure(detail: str | None = None) -> ApiError:
    return ApiError(
        "INVALID_CREDENTIALS",
        "Email or password is incorrect.",
        status=401,
        details=detail,
    )


# ------------------------------------------------------------------ register
async def register(payload: SignUpRequest, *, ip: str | None = None, user_agent: str | None = None) -> dict[str, Any]:
    store = get_store()
    email = payload.clean_email

    problems = password_problems(payload.password)
    if problems:
        raise ApiError(
            "WEAK_PASSWORD",
            "Choose a stronger password.",
            status=400,
            details={"problems": problems},
        )

    if await store.get_user_by_email(email):
        raise ApiError(
            "EMAIL_TAKEN",
            "An account with this email already exists. Try signing in instead.",
            status=409,
        )

    now = _now()
    user = {
        "id": uuid4().hex,
        "name": payload.clean_name,
        "email": email,
        "password_hash": hash_password(payload.password),
        "google_sub": None,
        "email_verified": False,
        "avatar_url": None,
        "plan": "free",
        "mode": "simple",
        "role": "owner",
        "mfa_enabled": False,
        "mfa_secret": None,
        "recovery_codes": [],
        "failed_attempts": 0,
        "locked_until": None,
        "created_at": now,
        "updated_at": now,
        "last_login_at": now,
    }
    await store.create_user(user)

    token, jti, expires_at = create_token(
        subject=user["id"],
        purpose="email_verify",
        expires_in=timedelta(hours=settings.verification_token_hours),
    )
    await store.create_token(
        {
            "jti": jti,
            "user_id": user["id"],
            "purpose": "email_verify",
            "created_at": now,
            "expires_at": expires_at,
            "used_at": None,
        }
    )

    url = verification_url(token)
    await email_service.send_verification(email=email, name=user["name"], url=url)

    result = await _issue_session(user, user_agent=user_agent, ip=ip)
    result["verification_required"] = True
    if settings.expose_dev_tokens:
        result["dev_verification_url"] = url
    return result


# ------------------------------------------------------------------ login
async def login(payload: LoginRequest, *, ip: str | None = None, user_agent: str | None = None) -> dict[str, Any]:
    store = get_store()
    email = payload.email.strip().lower()
    user = await store.get_user_by_email(email)

    if not user:
        raise _auth_failure()

    locked_until = user.get("locked_until")
    if locked_until and locked_until > _now():
        retry = int((locked_until - _now()).total_seconds() // 60) + 1
        raise ApiError(
            "ACCOUNT_LOCKED",
            f"Too many failed attempts. Try again in {retry} minutes.",
            status=423,
            details={"retry_after_minutes": retry},
        )

    if not user.get("password_hash") or not verify_password(payload.password, user["password_hash"]):
        attempts = int(user.get("failed_attempts", 0)) + 1
        patch: dict[str, Any] = {"failed_attempts": attempts, "updated_at": _now()}
        if attempts >= MAX_FAILED_ATTEMPTS:
            patch["locked_until"] = _now() + timedelta(minutes=LOCK_MINUTES)
            patch["failed_attempts"] = 0
        await store.update_user(user["id"], patch)
        raise _auth_failure()

    patch = {"failed_attempts": 0, "locked_until": None, "last_login_at": _now()}
    user = await store.update_user(user["id"], patch) or user

    if user.get("mfa_enabled") and user.get("mfa_secret"):
        temp_token, _, _ = create_token(
            subject=user["id"],
            purpose="mfa",
            expires_in=timedelta(minutes=settings.mfa_token_minutes),
        )
        return {
            "mfa_required": True,
            "temp_token": temp_token,
            "verification_required": not user["email_verified"],
        }

    result = await _issue_session(user, user_agent=user_agent, ip=ip)
    result["verification_required"] = not user["email_verified"]
    return result


# ------------------------------------------------------------------ refresh
async def refresh(raw_token: str, *, ip: str | None = None, user_agent: str | None = None) -> dict[str, Any]:
    store = get_store()
    from ..core.security import hash_token

    session = await store.get_session_by_hash(hash_token(raw_token))
    if not session:
        raise ApiError("INVALID_REFRESH", "Session not found. Sign in again.", status=401)

    if session.get("revoked_at"):
        # Reuse of a rotated token means the token family is compromised.
        if session.get("replaced_by"):
            await store.revoke_family(session["family_id"])
        raise ApiError("SESSION_REVOKED", "This session has ended. Sign in again.", status=401)

    if session["expires_at"] <= _now():
        await store.update_session(session["id"], {"revoked_at": _now()})
        raise ApiError("SESSION_EXPIRED", "Your session expired. Sign in again.", status=401)

    user = await store.get_user(session["user_id"])
    if not user:
        raise ApiError("SESSION_REVOKED", "This session has ended. Sign in again.", status=401)

    raw_refresh, refresh_hash = new_refresh_token()
    new_session_id = uuid4().hex
    now = _now()

    await store.update_session(
        session["id"],
        {"revoked_at": now, "replaced_by": new_session_id, "last_used_at": now},
    )
    await store.create_session(
        {
            "id": new_session_id,
            "user_id": user["id"],
            "family_id": session["family_id"],
            "refresh_hash": refresh_hash,
            "user_agent": _user_agent(user_agent) or session.get("user_agent"),
            "ip": ip or session.get("ip"),
            "created_at": now,
            "last_used_at": now,
            "expires_at": now + timedelta(days=settings.refresh_token_days),
            "revoked_at": None,
            "replaced_by": None,
        }
    )

    access_token, _, _ = create_token(
        subject=user["id"],
        purpose="access",
        expires_in=timedelta(minutes=settings.access_token_minutes),
        extra={"sid": new_session_id},
    )

    return {
        "access_token": access_token,
        "refresh_token": raw_refresh,
        "token_type": "bearer",
        "expires_in": settings.access_token_minutes * 60,
        "user": public_user(user),
    }


# ------------------------------------------------------------------ logout
async def logout(
    *,
    user_id: str,
    session_id: str | None,
    refresh_token: str | None = None,
    all_sessions: bool = False,
) -> None:
    store = get_store()
    if all_sessions:
        await store.revoke_sessions(user_id, except_id=session_id)
        return

    if refresh_token:
        from ..core.security import hash_token

        session = await store.get_session_by_hash(hash_token(refresh_token))
        if session and session["user_id"] == user_id:
            await store.update_session(session["id"], {"revoked_at": _now()})
            return

    if session_id:
        await store.update_session(session_id, {"revoked_at": _now()})


# ------------------------------------------------------------------ email verification
async def _consume_token(raw_token: str, purpose: str) -> dict[str, Any]:
    try:
        payload = decode_token(raw_token, purpose=purpose)
    except jwt.ExpiredSignatureError:
        raise ApiError("TOKEN_EXPIRED", "This link has expired. Request a new one.", status=400) from None
    except jwt.PyJWTError:
        raise ApiError("INVALID_TOKEN", "This link is not valid.", status=400) from None

    store = get_store()
    record = await store.get_token(payload["jti"])
    if not record or record["user_id"] != payload["sub"] or record.get("used_at"):
        raise ApiError("INVALID_TOKEN", "This link has already been used.", status=400)
    return payload


async def verify_email(raw_token: str) -> dict[str, Any]:
    payload = await _consume_token(raw_token, "email_verify")
    store = get_store()
    user = await store.get_user(payload["sub"])
    if not user:
        raise ApiError("INVALID_TOKEN", "This link is not valid.", status=400)

    if not await store.use_token(payload["jti"]):
        raise ApiError("INVALID_TOKEN", "This link has already been used.", status=400)

    user = await store.update_user(user["id"], {"email_verified": True, "updated_at": _now()}) or user
    return {"user": public_user(user), "verified": True}


async def resend_verification(email: str) -> None:
    store = get_store()
    user = await store.get_user_by_email(email.strip().lower())
    if not user or user["email_verified"]:
        return  # Never reveal whether the address exists.

    token, jti, expires_at = create_token(
        subject=user["id"],
        purpose="email_verify",
        expires_in=timedelta(hours=settings.verification_token_hours),
    )
    await store.create_token(
        {
            "jti": jti,
            "user_id": user["id"],
            "purpose": "email_verify",
            "created_at": _now(),
            "expires_at": expires_at,
            "used_at": None,
        }
    )
    await email_service.send_verification(
        email=user["email"], name=user["name"], url=verification_url(token)
    )


# ------------------------------------------------------------------ password reset
async def forgot_password(email: str) -> None:
    store = get_store()
    user = await store.get_user_by_email(email.strip().lower())
    if not user:
        return

    token, jti, expires_at = create_token(
        subject=user["id"],
        purpose="password_reset",
        expires_in=timedelta(minutes=settings.reset_token_minutes),
    )
    await store.create_token(
        {
            "jti": jti,
            "user_id": user["id"],
            "purpose": "password_reset",
            "created_at": _now(),
            "expires_at": expires_at,
            "used_at": None,
        }
    )
    await email_service.send_password_reset(
        email=user["email"], name=user["name"], url=reset_url(token)
    )


async def reset_password(payload: ResetPasswordRequest) -> dict[str, Any]:
    payload_checked = await _consume_token(payload.token, "password_reset")

    problems = password_problems(payload.password)
    if problems:
        raise ApiError(
            "WEAK_PASSWORD",
            "Choose a stronger password.",
            status=400,
            details={"problems": problems},
        )

    store = get_store()
    if not await store.use_token(payload_checked["jti"]):
        raise ApiError("INVALID_TOKEN", "This link has already been used.", status=400)

    user = await store.update_user(
        payload_checked["sub"],
        {
            "password_hash": hash_password(payload.password),
            "failed_attempts": 0,
            "locked_until": None,
            "updated_at": _now(),
        },
    )
    if not user:
        raise ApiError("INVALID_TOKEN", "This link is not valid.", status=400)

    # Any existing session could belong to an attacker who had the old password.
    await store.revoke_sessions(user["id"])
    await email_service.send_security_notice(
        email=user["email"],
        message="Your MDefender Route password was changed. All other sessions were signed out.",
    )
    return {"user": public_user(user), "reset": True}


# ------------------------------------------------------------------ google
async def _google_identity(credential: str) -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            response = await client.get(
                "https://oauth2.googleapis.com/tokeninfo", params={"id_token": credential}
            )
    except httpx.HTTPError as exc:
        raise ApiError(
            "GOOGLE_AUTH_FAILED", "Could not reach Google to verify the sign-in.", status=502
        ) from exc

    if response.status_code != 200:
        raise ApiError("GOOGLE_AUTH_FAILED", "Google rejected this sign-in.", status=401)

    data = response.json()
    if settings.google_client_id and data.get("aud") != settings.google_client_id:
        raise ApiError("GOOGLE_AUTH_FAILED", "This sign-in was issued for another app.", status=401)
    if str(data.get("email_verified", "")).lower() != "true":
        raise ApiError("GOOGLE_AUTH_FAILED", "The Google account email is not verified.", status=401)
    if not data.get("sub") or not data.get("email"):
        raise ApiError("GOOGLE_AUTH_FAILED", "Google did not return an account.", status=401)
    return data


async def google_sign_in(
    payload: GoogleAuthRequest, *, ip: str | None = None, user_agent: str | None = None
) -> dict[str, Any]:
    store = get_store()
    identity = await _google_identity(payload.credential)
    email = identity["email"].strip().lower()

    user = await store.get_user_by_google_sub(identity["sub"])
    if not user:
        user = await store.get_user_by_email(email)
        if user:
            user = await store.update_user(
                user["id"], {"google_sub": identity["sub"], "email_verified": True}
            ) or user
        else:
            now = _now()
            user = {
                "id": uuid4().hex,
                "name": identity.get("name") or email.split("@")[0],
                "email": email,
                "password_hash": None,
                "google_sub": identity["sub"],
                "email_verified": True,
                "avatar_url": identity.get("picture"),
                "plan": "free",
                "mode": "simple",
                "role": "owner",
                "mfa_enabled": False,
                "mfa_secret": None,
                "recovery_codes": [],
                "failed_attempts": 0,
                "locked_until": None,
                "created_at": now,
                "updated_at": now,
                "last_login_at": now,
            }
            await store.create_user(user)

    user = await store.update_user(user["id"], {"last_login_at": _now()}) or user
    result = await _issue_session(user, user_agent=user_agent, ip=ip)
    result["verification_required"] = False
    return result


# ------------------------------------------------------------------ 2FA
async def start_2fa(user_id: str) -> dict[str, Any]:
    store = get_store()
    user = await store.get_user(user_id)
    if not user:
        raise ApiError("NOT_AUTHENTICATED", "Sign in first.", status=401)
    if user.get("mfa_enabled"):
        raise ApiError("MFA_ALREADY_ENABLED", "Two-factor authentication is already on.", status=409)

    secret = generate_totp_secret()
    recovery_codes = generate_recovery_codes()
    await store.update_user(
        user_id,
        {
            "mfa_secret": secret,
            "recovery_codes": [hash_recovery_code(code) for code in recovery_codes],
            "updated_at": _now(),
        },
    )
    return {
        "secret": secret,
        "otpauth_url": totp_uri(secret, user["email"]),
        "recovery_codes": recovery_codes,
    }


async def confirm_2fa(user_id: str, code: str) -> dict[str, Any]:
    store = get_store()
    user = await store.get_user(user_id)
    if not user or not user.get("mfa_secret"):
        raise ApiError("MFA_NOT_STARTED", "Start two-factor setup first.", status=400)

    if not verify_totp(user["mfa_secret"], code):
        raise ApiError("INVALID_CODE", "That code is not valid. Check your authenticator app.", status=400)

    user = await store.update_user(user_id, {"mfa_enabled": True, "updated_at": _now()}) or user
    return {"user": public_user(user), "enabled": True}


async def disable_2fa(user_id: str, password: str) -> dict[str, Any]:
    store = get_store()
    user = await store.get_user(user_id)
    if not user:
        raise ApiError("NOT_AUTHENTICATED", "Sign in first.", status=401)
    if user.get("password_hash") and not verify_password(password, user["password_hash"]):
        raise _auth_failure()

    user = await store.update_user(
        user_id,
        {"mfa_enabled": False, "mfa_secret": None, "recovery_codes": [], "updated_at": _now()},
    ) or user
    return {"user": public_user(user), "enabled": False}


async def mfa_challenge(payload: MfaChallengeRequest, *, ip: str | None = None, user_agent: str | None = None) -> dict[str, Any]:
    try:
        token_payload = decode_token(payload.temp_token, purpose="mfa")
    except jwt.ExpiredSignatureError:
        raise ApiError("TOKEN_EXPIRED", "This sign-in attempt expired. Start again.", status=401) from None
    except jwt.PyJWTError:
        raise ApiError("INVALID_TOKEN", "This sign-in attempt is not valid.", status=401) from None

    store = get_store()
    user = await store.get_user(token_payload["sub"])
    if not user or not user.get("mfa_enabled") or not user.get("mfa_secret"):
        raise ApiError("INVALID_TOKEN", "This sign-in attempt is not valid.", status=401)

    code = payload.code.strip()
    accepted = verify_totp(user["mfa_secret"], code)

    if not accepted and "-" in code:
        hashed = hash_recovery_code(code)
        remaining = list(user.get("recovery_codes") or [])
        if hashed in remaining:
            remaining.remove(hashed)
            await store.update_user(user["id"], {"recovery_codes": remaining})
            accepted = True

    if not accepted:
        raise ApiError("INVALID_CODE", "That code is not valid.", status=400)

    result = await _issue_session(user, user_agent=user_agent, ip=ip)
    result["verification_required"] = not user["email_verified"]
    return result


# ------------------------------------------------------------------ sessions
async def list_sessions(user_id: str, current_session_id: str | None) -> list[dict[str, Any]]:
    store = get_store()
    sessions = await store.list_sessions(user_id)
    return [
        {
            "id": session["id"],
            "user_agent": session.get("user_agent"),
            "ip": session.get("ip"),
            "created_at": session["created_at"],
            "last_used_at": session.get("last_used_at"),
            "current": session["id"] == current_session_id,
        }
        for session in sessions
    ]


async def revoke_session(user_id: str, session_id: str) -> None:
    store = get_store()
    session = await store.get_session(session_id)
    if not session or session["user_id"] != user_id:
        raise ApiError("NOT_FOUND", "Session not found.", status=404)
    await store.update_session(session_id, {"revoked_at": _now()})
