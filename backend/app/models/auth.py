"""Pydantic request/response models for authentication."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator


class SignUpRequest(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    confirm_password: str
    accept_terms: bool

    @model_validator(mode="after")
    def passwords_match(self) -> "SignUpRequest":
        if self.password != self.confirm_password:
            raise ValueError("Passwords do not match.")
        if not self.accept_terms:
            raise ValueError("Accept the terms to create an account.")
        return self

    @property
    def clean_name(self) -> str:
        return " ".join(self.name.split())

    @property
    def clean_email(self) -> str:
        return self.email.strip().lower()


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    remember_me: bool = False


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=16)


class LogoutRequest(BaseModel):
    refresh_token: str | None = None
    all_sessions: bool = False


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=10)
    password: str = Field(min_length=8, max_length=128)
    confirm_password: str

    @model_validator(mode="after")
    def passwords_match(self) -> "ResetPasswordRequest":
        if self.password != self.confirm_password:
            raise ValueError("Passwords do not match.")
        return self


class GoogleAuthRequest(BaseModel):
    credential: str = Field(min_length=10)


class VerifyEmailRequest(BaseModel):
    token: str = Field(min_length=10)


class Enable2FARequest(BaseModel):
    code: str = Field(min_length=6, max_length=8)


class Disable2FARequest(BaseModel):
    password: str = Field(min_length=1, max_length=128)


class MfaChallengeRequest(BaseModel):
    temp_token: str = Field(min_length=10)
    code: str = Field(min_length=6, max_length=14)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    email: EmailStr
    email_verified: bool
    avatar_url: str | None = None
    plan: str
    mode: str
    mfa_enabled: bool
    created_at: datetime
    last_login_at: datetime | None = None


class SessionOut(BaseModel):
    id: str
    user_agent: str | None = None
    ip: str | None = None
    created_at: datetime
    last_used_at: datetime | None = None
    current: bool = False


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int
    user: UserOut


class AuthResult(BaseModel):
    """Returned by login/register. Either tokens or an MFA challenge."""

    mfa_required: bool = False
    temp_token: str | None = None
    access_token: str | None = None
    refresh_token: str | None = None
    token_type: Literal["bearer"] = "bearer"
    expires_in: int | None = None
    user: UserOut | None = None
    verification_required: bool = False
    dev_verification_url: str | None = None


class TwoFactorSetup(BaseModel):
    secret: str
    otpauth_url: str
    recovery_codes: list[str]
