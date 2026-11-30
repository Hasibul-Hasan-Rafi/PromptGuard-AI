"""Transactional email delivery service for PromptGuard-AI Auth.

Phase 2 implementation:
- If SMTP is configured, sends emails via smtplib (TLS/SSL).
- If SMTP is not configured (development mode), safely logs the email to data/dev_mail.log
  and stdout, allowing immediate testing of verification links, password resets, and magic links.
"""

from __future__ import annotations

from datetime import datetime, timezone
from email.message import EmailMessage
import logging
import os
from pathlib import Path
import smtplib
from typing import Any

logger = logging.getLogger("promptguard.auth.mailer")
DEV_MAIL_LOG = Path(__file__).resolve().parent.parent.parent / "data" / "dev_mail.log"


class AuthMailer:
    """Delivers authentication emails via SMTP or the development dev-mail logger."""

    def __init__(self) -> None:
        self.smtp_host = os.environ.get("SMTP_HOST", "").strip()
        port_raw = os.environ.get("SMTP_PORT", "587").strip()
        try:
            self.smtp_port = int(port_raw)
        except ValueError:
            self.smtp_port = 587
        self.smtp_user = os.environ.get("SMTP_USER", "").strip()
        self.smtp_password = os.environ.get("SMTP_PASSWORD", "").strip()
        self.from_email = os.environ.get("SMTP_FROM_EMAIL", "noreply@promptguard.io").strip()

    @property
    def is_smtp_configured(self) -> bool:
        """Return True if real outbound SMTP credentials are configured."""
        return bool(self.smtp_host and self.smtp_user and self.smtp_password)

    @property
    def is_configured(self) -> bool:
        """Alias for is_smtp_configured."""
        return self.is_smtp_configured

    def _deliver_or_log(self, to_email: str, subject: str, body_text: str, action_url: str | None = None) -> bool:
        """Route message to real SMTP server or dev mail log file."""
        now_iso = datetime.now(timezone.utc).isoformat()

        if self.is_smtp_configured:
            try:
                msg = EmailMessage()
                msg["Subject"] = subject
                msg["From"] = self.from_email
                msg["To"] = to_email
                msg.set_content(body_text)

                with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10.0) as server:
                    server.starttls()
                    server.login(self.smtp_user, self.smtp_password)
                    server.send_message(msg)
                logger.info("Sent email '%s' to %s via SMTP", subject, to_email)
                return True
            except Exception as exc:
                logger.error("Failed to deliver email via SMTP: %s; falling back to dev log", exc)

        # Dev mode fallback: log to data/dev_mail.log
        try:
            DEV_MAIL_LOG.parent.mkdir(parents=True, exist_ok=True)
            log_entry = (
                f"\n{'='*70}\n"
                f"TIMESTAMP: {now_iso}\n"
                f"TO:        {to_email}\n"
                f"SUBJECT:   {subject}\n"
                f"URL:       {action_url or 'N/A'}\n"
                f"{'-'*70}\n"
                f"{body_text.strip()}\n"
                f"{'='*70}\n"
            )
            with DEV_MAIL_LOG.open("a", encoding="utf-8") as f:
                f.write(log_entry)
            logger.info("DEV_MAIL: Email logged to %s for %s: %s", DEV_MAIL_LOG.name, to_email, action_url)
            return True
        except Exception as exc:
            logger.error("Failed to write to dev_mail.log: %s", exc)
            return False

    def send_verification_email(self, to_email: str, verify_url: str) -> bool:
        """Deliver account email address verification link."""
        subject = "Verify your email for PromptGuard-AI"
        body = (
            f"Hello,\n\n"
            f"Thank you for registering with PromptGuard-AI.\n\n"
            f"Please verify your email address by opening the link below (valid for 24 hours):\n"
            f"{verify_url}\n\n"
            f"If you did not create this account, please disregard this email.\n"
        )
        return self._deliver_or_log(to_email, subject, body, action_url=verify_url)

    def send_password_reset_email(self, to_email: str, reset_url: str) -> bool:
        """Deliver single-use password reset link."""
        subject = "Reset your PromptGuard-AI password"
        body = (
            f"Hello,\n\n"
            f"We received a request to reset your PromptGuard-AI account password.\n\n"
            f"Click the link below to set a new password (valid for 1 hour):\n"
            f"{reset_url}\n\n"
            f"If you did not request a password reset, your account is safe and you can ignore this email.\n"
        )
        return self._deliver_or_log(to_email, subject, body, action_url=reset_url)

    def send_magic_link_email(self, to_email: str, magic_url: str) -> bool:
        """Deliver passwordless magic link."""
        subject = "Your PromptGuard-AI sign-in link"
        body = (
            f"Hello,\n\n"
            f"Click the link below to securely sign in to PromptGuard-AI (valid for 15 minutes):\n"
            f"{magic_url}\n\n"
            f"If you did not request this link, no action is needed.\n"
        )
        return self._deliver_or_log(to_email, subject, body, action_url=magic_url)

    def send_security_alert(self, to_email: str, title: str, details: str) -> bool:
        """Deliver security alert notice."""
        subject = f"Security Notice: {title}"
        body = (
            f"Hello,\n\n"
            f"A security event was recorded on your PromptGuard-AI account:\n\n"
            f"{details}\n\n"
            f"If this was not you, please sign in and revoke active sessions immediately.\n"
        )
        return self._deliver_or_log(to_email, subject, body)


_GLOBAL_MAILER: AuthMailer | None = None


def get_mailer() -> AuthMailer:
    """Return runtime AuthMailer singleton."""
    global _GLOBAL_MAILER
    if _GLOBAL_MAILER is None:
        _GLOBAL_MAILER = AuthMailer()
    return _GLOBAL_MAILER
