"""Google OAuth 2.0 / OpenID Connect with PKCE for PromptGuard-AI Auth.

Phase 2 implementation:
- RFC 7636 PKCE (code_verifier and code_challenge S256).
- State parameter validation for CSRF defense during OAuth callback.
- Account linking: Maps verified Google email to an existing verified local account.
- Graceful degradation: If GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET are unconfigured,
  reports configured=False and disables Google sign-in cleanly.
"""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
import secrets
from typing import Any
from urllib.parse import urlencode

import httpx

logger = logging.getLogger("promptguard.auth.oauth")

GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_ENDPOINT = "https://openidconnect.googleapis.com/v1/userinfo"


def _generate_pkce_pair() -> tuple[str, str]:
    """Generate (code_verifier, code_challenge) using S256."""
    verifier = secrets.token_urlsafe(64)[:96]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


class GoogleOAuthService:
    """Manages Google OAuth 2.0 / OIDC authentication flow."""

    def __init__(self) -> None:
        # In-memory storage for active OAuth flow state: state -> {verifier, redirect_uri, created_at}
        self._pending_states: dict[str, dict[str, Any]] = {}

    @property
    def client_id(self) -> str:
        return os.environ.get("GOOGLE_CLIENT_ID", "").strip()

    @property
    def client_secret(self) -> str:
        return os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()

    @property
    def redirect_uri(self) -> str:
        return os.environ.get(
            "GOOGLE_REDIRECT_URI",
            "http://localhost:8000/api/auth/google/callback",
        ).strip()

    @property
    def is_configured(self) -> bool:
        """Return True if Google OAuth credentials are provided."""
        return bool(self.client_id and self.client_secret)

    def generate_authorization_url(self, redirect_uri: str | None = None) -> tuple[str, str] | tuple[None, str]:
        """Initiate OAuth flow: returns (authorization_url, state) or (None, error_code)."""
        if not self.is_configured:
            return None, "google_oauth_not_configured"

        target_redirect = (redirect_uri or self.redirect_uri).strip()
        state = secrets.token_urlsafe(32)
        verifier, challenge = _generate_pkce_pair()

        # Clean stale states older than 10 minutes
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=10)
        self._pending_states = {
            s: data for s, data in self._pending_states.items()
            if data["created_at"] >= cutoff
        }

        self._pending_states[state] = {
            "verifier": verifier,
            "redirect_uri": target_redirect,
            "created_at": datetime.now(timezone.utc),
        }

        params = {
            "client_id": self.client_id,
            "redirect_uri": target_redirect,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "access_type": "online",
            "prompt": "select_account",
        }
        url = f"{GOOGLE_AUTH_ENDPOINT}?{urlencode(params)}"
        return url, state

    async def exchange_code_for_user(
        self,
        code: str,
        state: str,
        redirect_uri: str | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Validate state, exchange authorization code for user info, return (user_info, error)."""
        if not self.is_configured:
            return None, "google_oauth_not_configured"

        state_data = self._pending_states.pop(state, None)
        if not state_data:
            return None, "invalid_or_expired_oauth_state"

        verifier = state_data["verifier"]
        chosen_redirect = (redirect_uri or state_data.get("redirect_uri") or self.redirect_uri).strip()

        # Exchange code for access token
        token_payload = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "code": code,
            "code_verifier": verifier,
            "grant_type": "authorization_code",
            "redirect_uri": chosen_redirect,
        }

        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                token_resp = await client.post(GOOGLE_TOKEN_ENDPOINT, data=token_payload)
                if token_resp.status_code != 200:
                    logger.error("Google token exchange failed: %s", token_resp.text)
                    return None, "oauth_token_exchange_failed"

                token_data = token_resp.json()
                access_token = token_data.get("access_token")
                if not access_token:
                    return None, "oauth_missing_access_token"

                # Fetch user info
                userinfo_resp = await client.get(
                    GOOGLE_USERINFO_ENDPOINT,
                    headers={"Authorization": f"Bearer {access_token}"},
                )
                if userinfo_resp.status_code != 200:
                    logger.error("Google userinfo request failed: %s", userinfo_resp.text)
                    return None, "oauth_userinfo_failed"

                userinfo = userinfo_resp.json()
                sub = userinfo.get("sub")
                email = userinfo.get("email")
                email_verified = userinfo.get("email_verified", False)
                name = userinfo.get("name") or userinfo.get("given_name", "")

                picture = userinfo.get("picture")

                if not sub or not email:
                    return None, "oauth_invalid_user_payload"

                if not email_verified:
                    return None, "google_email_not_verified"

                return {
                    "sub": str(sub),
                    "email": str(email).lower().strip(),
                    "name": str(name).strip(),
                    "email_verified": bool(email_verified),
                    "picture": str(picture).strip() if picture else None,
                }, None

        except Exception as exc:
            logger.error("Exception in Google OAuth exchange: %s", exc)
            return None, "oauth_network_error"


_GLOBAL_OAUTH: GoogleOAuthService | None = None


def get_oauth_service(reload: bool = False) -> GoogleOAuthService:
    """Return runtime GoogleOAuthService singleton."""
    global _GLOBAL_OAUTH
    if _GLOBAL_OAUTH is None or reload:
        _GLOBAL_OAUTH = GoogleOAuthService()
    return _GLOBAL_OAUTH
