"""OAuth 2.1 client-credentials support for the HTTP transport.

The MCP authorization spec builds on OAuth 2.1. A full interactive
authorization-code + PKCE flow needs a human and a browser, which does not fit
an automated scanner. The client-credentials grant (RFC 6749 §4.4) is the
machine-to-machine flow that does: the scanner exchanges a ``client_id`` /
``client_secret`` at the token endpoint for a short-lived access token and
sends it as a bearer token.

This module performs that exchange with the standard library only and
normalises every failure to :class:`~mcp_sentinel.mcp.types.MCPError`.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from mcp_sentinel.logging import get_logger
from mcp_sentinel.mcp.types import MCPError

log = get_logger("oauth")


class OAuthToken:
    """An access token with an expiry, so the client knows when to refresh."""

    def __init__(self, access_token: str, token_type: str = "Bearer",
                 expires_in: int | None = None) -> None:
        self.access_token = access_token
        self.token_type = token_type or "Bearer"
        # Refresh a little early to avoid using a token mid-expiry.
        self._expires_at = (time.monotonic() + expires_in - 30) if expires_in else None

    @property
    def expired(self) -> bool:
        return self._expires_at is not None and time.monotonic() >= self._expires_at


def fetch_client_credentials_token(
    token_url: str,
    client_id: str,
    client_secret: str,
    scope: str | None = None,
    audience: str | None = None,
    timeout: float = 15.0,
) -> OAuthToken:
    """Perform an OAuth 2.0 client-credentials token request.

    Credentials are sent in the request body (``client_secret_post``), the most
    widely supported style; servers that require HTTP Basic typically also
    accept this. Returns an :class:`OAuthToken`; raises :class:`MCPError` on any
    failure (network, non-2xx, missing ``access_token``).
    """
    form: dict[str, str] = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
    }
    if scope:
        form["scope"] = scope
    if audience:
        form["audience"] = audience

    data = urllib.parse.urlencode(form).encode("utf-8")
    req = urllib.request.Request(
        token_url,
        data=data,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (operator-provided token endpoint)
            body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")[:300]
        raise MCPError(f"OAuth token request failed: HTTP {e.code} {detail}", code=e.code) from e
    except TimeoutError as e:
        raise MCPError(f"OAuth token request timed out after {timeout}s") from e
    except urllib.error.URLError as e:
        raise MCPError(f"OAuth token request connection failed: {e.reason}") from e
    except OSError as e:
        raise MCPError(f"OAuth token request transport error: {e}") from e

    try:
        payload = json.loads(body)
    except json.JSONDecodeError as e:
        raise MCPError(f"OAuth token response was not JSON: {e}") from e

    access = payload.get("access_token")
    if not access:
        err = payload.get("error", "no access_token in response")
        raise MCPError(f"OAuth token request rejected: {err}")

    log.debug("obtained OAuth access token (expires_in=%s)", payload.get("expires_in"))
    return OAuthToken(
        access_token=access,
        token_type=payload.get("token_type", "Bearer"),
        expires_in=payload.get("expires_in"),
    )
