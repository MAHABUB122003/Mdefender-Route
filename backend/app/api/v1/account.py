"""Account settings endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status

from ...api.deps import AuthContext, current_auth, current_user, rate_limit
from ...services import account as account_service

router = APIRouter(tags=["account"])


@router.patch("/me")
async def update_profile(
    payload: account_service.ProfileUpdate, user: dict = Depends(current_user)
) -> dict:
    return {"data": await account_service.update_profile(user, payload)}


@router.post("/me/password", status_code=status.HTTP_204_NO_CONTENT)
async def change_password(
    payload: account_service.PasswordChange,
    request: Request,
    auth: AuthContext = Depends(current_auth),
) -> Response:
    rate_limit(request, "password-change", limit=10, window=900)
    await account_service.change_password(
        auth.user, payload.current_password, payload.new_password, auth.session_id
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me/notification-preferences")
async def get_preferences(user: dict = Depends(current_user)) -> dict:
    return {"data": await account_service.get_preferences(user)}


@router.put("/me/notification-preferences")
async def set_preferences(
    payload: account_service.PreferencesUpdate, user: dict = Depends(current_user)
) -> dict:
    return {"data": await account_service.set_preferences(user, payload)}


@router.delete("/me", status_code=status.HTTP_204_NO_CONTENT)
async def delete_account(
    payload: account_service.AccountDelete,
    request: Request,
    user: dict = Depends(current_user),
) -> Response:
    rate_limit(request, "account-delete", limit=5, window=3600)
    await account_service.delete_account(user, payload.password, payload.confirm)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
