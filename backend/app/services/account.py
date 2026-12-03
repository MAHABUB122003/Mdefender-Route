"""Profile, password, notification preferences and account deletion."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator

from ..core.errors import ApiError
from ..core.security import hash_password, password_problems, verify_password
from ..services.email import email_service
from ..store import get_store

DEFAULT_PREFERENCES = {
    "in_app": True,
    "email_verification": True,
    "email_threats": True,
    "email_reports": False,
}


class ProfileUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=80)
    timezone: str | None = Field(default=None, max_length=64)
    mode: str | None = Field(default=None, pattern="^(simple|advanced)$")

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str | None) -> str | None:
        return " ".join(value.split()) if value else value


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)
    confirm_password: str

    @field_validator("confirm_password")
    @classmethod
    def matches(cls, value: str, info) -> str:  # noqa: ANN001 - pydantic signature
        if value != info.data.get("new_password"):
            raise ValueError("Passwords do not match.")
        return value


class PreferencesUpdate(BaseModel):
    in_app: bool | None = None
    email_verification: bool | None = None
    email_threats: bool | None = None
    email_reports: bool | None = None


class AccountDelete(BaseModel):
    password: str = Field(min_length=1, max_length=128)
    confirm: str = Field(min_length=1, max_length=40)


def _public(user: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": user["id"],
        "name": user["name"],
        "email": user["email"],
        "email_verified": user["email_verified"],
        "avatar_url": user.get("avatar_url"),
        "plan": user.get("plan", "free"),
        "mode": user.get("mode", "simple"),
        "timezone": user.get("timezone", "Asia/Dhaka"),
        "mfa_enabled": bool(user.get("mfa_enabled")),
        "created_at": user["created_at"],
        "last_login_at": user.get("last_login_at"),
    }


async def update_profile(user: dict[str, Any], payload: ProfileUpdate) -> dict[str, Any]:
    patch: dict[str, Any] = {}
    if payload.name is not None:
        patch["name"] = payload.name
    if payload.timezone is not None:
        patch["timezone"] = payload.timezone
    if payload.mode is not None:
        patch["mode"] = payload.mode

    if not patch:
        return _public(user)

    patch["updated_at"] = datetime.now(UTC)
    updated = await get_store().update_user(user["id"], patch)
    return _public(updated or user)


async def change_password(
    user: dict[str, Any], current_password: str, new_password: str, session_id: str | None
) -> None:
    if user.get("password_hash") and not verify_password(current_password, user["password_hash"]):
        raise ApiError("INVALID_CREDENTIALS", "Your current password is incorrect.", status=400)

    problems = password_problems(new_password)
    if problems:
        raise ApiError(
            "WEAK_PASSWORD",
            "Choose a stronger password.",
            status=400,
            details={"problems": problems},
        )

    store = get_store()
    await store.update_user(
        user["id"],
        {"password_hash": hash_password(new_password), "updated_at": datetime.now(UTC)},
    )
    # Sign out every other session; this one stays valid.
    await store.revoke_sessions(user["id"], except_id=session_id)
    await email_service.send_security_notice(
        email=user["email"],
        message="Your MDefender Route password was changed. Other sessions were signed out.",
    )


async def get_preferences(user: dict[str, Any]) -> dict[str, Any]:
    return {**DEFAULT_PREFERENCES, **(user.get("notification_prefs") or {})}


async def set_preferences(user: dict[str, Any], payload: PreferencesUpdate) -> dict[str, Any]:
    merged = {**await get_preferences(user), **payload.model_dump(exclude_none=True)}
    await get_store().update_user(user["id"], {"notification_prefs": merged})
    return merged


async def delete_account(user: dict[str, Any], password: str, confirm: str) -> None:
    if confirm.strip() != "DELETE":
        raise ApiError(
            "CONFIRM_REQUIRED",
            "Type DELETE to confirm account deletion.",
            status=400,
        )
    if user.get("password_hash") and not verify_password(password, user["password_hash"]):
        raise ApiError("INVALID_CREDENTIALS", "Password is incorrect.", status=400)

    store = get_store()
    networks = await store.list_networks(user["id"])
    for network in networks:
        await store.purge_network(network["id"])
    await store.delete_notifications_for_user(user["id"])
    await store.delete_user(user["id"])
