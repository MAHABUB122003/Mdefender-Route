"""Authentication endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status

from ...api.deps import (
    AuthContext,
    client_ip,
    current_auth,
    current_user,
    rate_limit,
    user_agent,
)
from ...models.auth import (
    AuthResult,
    Disable2FARequest,
    Enable2FARequest,
    ForgotPasswordRequest,
    GoogleAuthRequest,
    LoginRequest,
    LogoutRequest,
    MfaChallengeRequest,
    RefreshRequest,
    ResetPasswordRequest,
    SessionOut,
    SignUpRequest,
    TwoFactorSetup,
    UserOut,
    VerifyEmailRequest,
)
from ...services import auth as auth_service

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", response_model=AuthResult, status_code=status.HTTP_201_CREATED)
async def register(payload: SignUpRequest, request: Request) -> dict:
    rate_limit(request, "register", limit=5, window=900)
    return await auth_service.register(
        payload, ip=client_ip(request), user_agent=user_agent(request)
    )


@router.post("/login", response_model=AuthResult)
async def login(payload: LoginRequest, request: Request) -> dict:
    rate_limit(request, "login", limit=30, window=300)
    rate_limit(request, f"login:{payload.email.strip().lower()}", limit=15, window=300)
    return await auth_service.login(
        payload, ip=client_ip(request), user_agent=user_agent(request)
    )


@router.post("/refresh", response_model=AuthResult)
async def refresh(payload: RefreshRequest, request: Request) -> dict:
    rate_limit(request, "refresh", limit=60, window=60)
    return await auth_service.refresh(
        payload.refresh_token, ip=client_ip(request), user_agent=user_agent(request)
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    payload: LogoutRequest,
    auth: AuthContext = Depends(current_auth),
) -> Response:
    await auth_service.logout(
        user_id=auth.user["id"],
        session_id=auth.session_id,
        refresh_token=payload.refresh_token,
        all_sessions=payload.all_sessions,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me", response_model=UserOut)
async def me(user: dict = Depends(current_user)) -> dict:
    return auth_service.public_user(user)


@router.post("/verify-email")
async def verify_email(payload: VerifyEmailRequest, request: Request) -> dict:
    rate_limit(request, "verify-email", limit=20, window=900)
    result = await auth_service.verify_email(payload.token)
    return {"data": result}


@router.post("/verify-email/resend", status_code=status.HTTP_202_ACCEPTED)
async def resend_verification(payload: ForgotPasswordRequest, request: Request) -> dict:
    rate_limit(request, "verify-resend", limit=3, window=900)
    await auth_service.resend_verification(str(payload.email))
    return {"data": {"sent": True}}


@router.post("/forgot-password", status_code=status.HTTP_202_ACCEPTED)
async def forgot_password(payload: ForgotPasswordRequest, request: Request) -> dict:
    rate_limit(request, "forgot", limit=4, window=900)
    await auth_service.forgot_password(str(payload.email))
    # Always the same response: never reveal whether the address exists.
    return {
        "data": {
            "sent": True,
            "message": "If an account exists for that address, a reset link is on its way.",
        }
    }


@router.post("/reset-password")
async def reset_password(payload: ResetPasswordRequest, request: Request) -> dict:
    rate_limit(request, "reset-password", limit=10, window=900)
    return {"data": await auth_service.reset_password(payload)}


@router.post("/google", response_model=AuthResult)
async def google(payload: GoogleAuthRequest, request: Request) -> dict:
    rate_limit(request, "google", limit=10, window=300)
    return await auth_service.google_sign_in(
        payload, ip=client_ip(request), user_agent=user_agent(request)
    )


@router.post("/2fa/setup", response_model=TwoFactorSetup)
async def setup_2fa(
    request: Request,
    auth: AuthContext = Depends(current_auth),
) -> dict:
    rate_limit(request, "2fa-setup", limit=10, window=900)
    return await auth_service.start_2fa(auth.user["id"])


@router.post("/2fa/verify")
async def verify_2fa(
    payload: Enable2FARequest,
    request: Request,
    auth: AuthContext = Depends(current_auth),
) -> dict:
    rate_limit(request, "2fa-verify", limit=15, window=900)
    return {"data": await auth_service.confirm_2fa(auth.user["id"], payload.code)}


@router.post("/2fa/disable")
async def disable_2fa(
    payload: Disable2FARequest,
    request: Request,
    auth: AuthContext = Depends(current_auth),
) -> dict:
    rate_limit(request, "2fa-disable", limit=10, window=900)
    return {"data": await auth_service.disable_2fa(auth.user["id"], payload.password)}


@router.post("/2fa/challenge", response_model=AuthResult)
async def challenge_2fa(payload: MfaChallengeRequest, request: Request) -> dict:
    rate_limit(request, "mfa-challenge", limit=10, window=300)
    return await auth_service.mfa_challenge(
        payload, ip=client_ip(request), user_agent=user_agent(request)
    )


@router.get("/sessions", response_model=list[SessionOut])
async def sessions(auth: AuthContext = Depends(current_auth)) -> list[dict]:
    return await auth_service.list_sessions(auth.user["id"], auth.session_id)


@router.delete("/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_session(
    session_id: str,
    auth: AuthContext = Depends(current_auth),
) -> Response:
    await auth_service.revoke_session(auth.user["id"], session_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
