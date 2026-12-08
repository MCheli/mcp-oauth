"""Per-app configuration for the MCP OAuth module.

Each app builds one OAuthConfig: its own name, public URL, Google client, allowlist callback and
TTLs. Nothing here is global, so two apps (or two tests) never share state.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

DEFAULT_REDIRECT_URIS: tuple[str, ...] = (
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
)

STANDALONE_CALLBACK_PATH = "/auth/callback"
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

# is_allowed(email) and api_key_verifier(token) may be plain or async functions.
AllowFn = Callable[[str], bool | Awaitable[bool]]
ApiKeyVerifier = Callable[[str], str | Awaitable[str | None] | None]
# identity_fetcher(code, config) -> Google userinfo dict (sub, email, email_verified, ...).
IdentityFetcher = Callable[[str, "OAuthConfig"], Awaitable[dict[str, Any]]]


@dataclass
class OAuthConfig:
    """Everything the authorization server needs to know about one app.

    Required:
        app_name: shown on the consent page ("Allow <client> to use <app_name>?").
        public_base_url: the app's public origin, e.g. "https://knowledge.markcheli.com".
            The issuer is this URL and the protected resource is <public_base_url>/mcp.
        google_client_id / google_client_secret: the app's Google OAuth client.
        state_secret: signs the request/state JWTs and the CSRF tokens. At least 32 bytes.
            Reusing the app's JWT secret is fine; the module's tokens carry their own `typ`/`aud`.
        is_allowed: is_allowed(email) -> bool. Called with the lower-cased, Google-verified email
            at sign-in, on every refresh and on every access-token check.

    Optional:
        google_redirect_uri: the redirect URI already registered on the app's Google client (the
            app's existing callback, which calls handle_google_callback_if_mcp). In standalone
            mode it defaults to <public_base_url>/auth/callback, served by this module.
        standalone: serve /auth/callback here (for apps with no Google sign-in of their own).
        allowed_redirect_uris: exact client redirect URIs a connector may register.
        allow_loopback_redirects: also accept http(s)://localhost|127.0.0.1|[::1]:<any port>/...
            (Claude Code, MCP Inspector). Off by default.
        api_key_verifier: api_key_verifier(token) -> email | None, so scripts can use the app's
            own API keys as Bearer tokens. The email still has to pass is_allowed.
        scope: the single OAuth scope issued and required on /mcp.
        resource_name: name in the protected-resource metadata (defaults to app_name).
        *_ttl_seconds: lifetimes. Codes are one-time and short; refresh tokens rotate.
        register_rate / token_rate: (requests, window seconds) per client IP, in memory.
        token_prefix: prefix of issued tokens ("<prefix>a_" access, "<prefix>r_" refresh).
        identity_fetcher: replaces the Google code exchange (tests).
    """

    app_name: str
    public_base_url: str
    google_client_id: str
    google_client_secret: str
    state_secret: str
    is_allowed: AllowFn
    google_redirect_uri: str | None = None
    standalone: bool = False
    allowed_redirect_uris: tuple[str, ...] = DEFAULT_REDIRECT_URIS
    allow_loopback_redirects: bool = False
    api_key_verifier: ApiKeyVerifier | None = None
    scope: str = "mcp"
    resource_name: str | None = None
    code_ttl_seconds: int = 120
    request_ttl_seconds: int = 600
    access_token_ttl_seconds: int = 3600
    refresh_token_ttl_seconds: int = 30 * 24 * 3600
    register_rate: tuple[int, int] = (10, 3600)
    token_rate: tuple[int, int] = (60, 60)
    token_prefix: str = "mcp"
    mcp_path: str = "/mcp"
    identity_fetcher: IdentityFetcher | None = None
    google_scopes: str = "openid email"
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.public_base_url = self.public_base_url.rstrip("/")
        parts = urlsplit(self.public_base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("public_base_url must be an absolute http(s) URL")
        if parts.scheme == "http" and parts.hostname not in LOOPBACK_HOSTS:
            raise ValueError("public_base_url must be https (http only for localhost)")
        if parts.path or parts.query or parts.fragment:
            raise ValueError("public_base_url must be an origin with no path, e.g. https://app.example.com")
        if len(self.state_secret.encode()) < 32:
            raise ValueError("state_secret must be at least 32 bytes")
        if not self.mcp_path.startswith("/"):
            raise ValueError("mcp_path must start with '/'")
        if self.google_redirect_uri is None:
            if not self.standalone:
                raise ValueError(
                    "google_redirect_uri is required unless standalone=True "
                    "(pass the redirect URI the app's Google client already has)"
                )
            self.google_redirect_uri = self.public_base_url + STANDALONE_CALLBACK_PATH
        self.allowed_redirect_uris = tuple(self.allowed_redirect_uris)

    @property
    def issuer_url(self) -> str:
        return self.public_base_url

    @property
    def resource_url(self) -> str:
        return self.public_base_url + self.mcp_path

    @property
    def secure_cookies(self) -> bool:
        return self.public_base_url.startswith("https://")

    @property
    def access_prefix(self) -> str:
        return f"{self.token_prefix}a_"

    @property
    def refresh_prefix(self) -> str:
        return f"{self.token_prefix}r_"

    def redirect_uri_allowed(self, uri: str) -> bool:
        """Whether a connector may have codes sent to `uri` (exact match, or loopback if enabled)."""
        if uri in self.allowed_redirect_uris:
            return True
        if not self.allow_loopback_redirects:
            return False
        try:
            parts = urlsplit(uri)
            host = (parts.hostname or "").lower()
        except ValueError:
            return False
        return host in LOOPBACK_HOSTS and parts.scheme in ("http", "https") and not parts.fragment
