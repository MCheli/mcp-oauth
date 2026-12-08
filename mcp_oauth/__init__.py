"""Shared OAuth 2.1 authorization server for Mark's MCP connectors.

Vendored into each app (see VENDORED and the repo README at MCheli/mcp-oauth). Do not edit a
vendored copy: change MCheli/mcp-oauth, tag a release, and re-run vendor.sh.

    from <app>.vendor.mcp_oauth import OAuthConfig, OAuthStore, mount_mcp, current_email
"""

from __future__ import annotations

from pathlib import Path

from .config import DEFAULT_REDIRECT_URIS, OAuthConfig
from .mount import (
    MCPMount,
    current_email,
    current_token,
    handle_google_callback_if_mcp,
    mount_mcp,
)
from .provider import MCPAccessToken, MCPOAuthProvider
from .store import OAuthStore

__version__ = (Path(__file__).with_name("VERSION")).read_text().strip()

__all__ = [
    "DEFAULT_REDIRECT_URIS",
    "MCPAccessToken",
    "MCPMount",
    "MCPOAuthProvider",
    "OAuthConfig",
    "OAuthStore",
    "__version__",
    "current_email",
    "current_token",
    "handle_google_callback_if_mcp",
    "mount_mcp",
]
