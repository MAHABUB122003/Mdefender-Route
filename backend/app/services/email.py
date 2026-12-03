"""Transactional email. Development logs the message instead of sending it."""

from __future__ import annotations

import logging

from ..core.config import settings

logger = logging.getLogger("mdefender.email")


class EmailService:
    """Swap the transport for SMTP/SES/Postmark without touching callers."""

    async def send_verification(self, *, email: str, name: str, url: str) -> None:
        await self._deliver(
            to=email,
            subject="Verify your MDefender Route account",
            body=(
                f"Hi {name},\n\n"
                "Confirm your email address to finish setting up MDefender Route:\n"
                f"{url}\n\n"
                "This link expires in 24 hours. If you did not create an account, "
                "ignore this message."
            ),
        )

    async def send_password_reset(self, *, email: str, name: str, url: str) -> None:
        await self._deliver(
            to=email,
            subject="Reset your MDefender Route password",
            body=(
                f"Hi {name},\n\n"
                "Use this link to choose a new password:\n"
                f"{url}\n\n"
                "The link expires in 30 minutes and can be used once. If this was "
                "not you, no action is needed — your password has not changed."
            ),
        )

    async def send_security_notice(self, *, email: str, message: str) -> None:
        await self._deliver(
            to=email,
            subject="Security notice for your MDefender Route account",
            body=message,
        )

    async def _deliver(self, *, to: str, subject: str, body: str) -> None:
        if settings.log_emails:
            logger.info("email to=%s subject=%s\n%s", to, subject, body)
            print(f"[email] to={to} subject={subject}\n{body}\n")
        # Production transport is configured in Phase 4 (SES/Postmark).


email_service = EmailService()


def verification_url(token: str) -> str:
    return f"{settings.public_app_url}/verify-email?token={token}"


def reset_url(token: str) -> str:
    return f"{settings.public_app_url}/reset-password?token={token}"
