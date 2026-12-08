"""Put an MCP server and its authorization server into a Starlette or FastAPI app.

mount_mcp() adds, ahead of the app's own routes (so an SPA catch-all can't swallow them):

    /mcp                                         streamable HTTP, stateless, JSON responses,
                                                 behind the SDK's bearer-token middleware
    /.well-known/oauth-authorization-server      RFC 8414 metadata
    /.well-known/oauth-protected-resource[/mcp]  RFC 9728 metadata
    /register /authorize /token /revoke          the SDK's handlers over MCPOAuthProvider
    /consent                                     consent page (flow.py)
    /auth/callback                               standalone mode only: Google's return

and wraps the app's lifespan so the transport's session manager runs with it.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from mcp.server.auth.handlers.authorize import AuthorizationHandler
from mcp.server.auth.handlers.metadata import MetadataHandler, ProtectedResourceMetadataHandler
from mcp.server.auth.handlers.register import RegistrationHandler
from mcp.server.auth.handlers.revoke import RevocationHandler
from mcp.server.auth.handlers.token import TokenHandler
from mcp.server.auth.middleware.auth_context import AuthContextMiddleware, get_access_token
from mcp.server.auth.middleware.bearer_auth import BearerAuthBackend, RequireAuthMiddleware
from mcp.server.auth.provider import ProviderTokenVerifier
from mcp.server.auth.routes import build_metadata, build_resource_metadata_url
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.server.streamable_http_manager import StreamableHTTPASGIApp, StreamableHTTPSessionManager
from mcp.server.transport_security import (
    DEFAULT_MAX_REQUEST_BODY_SIZE,
    RequestBodyLimitMiddleware,
    TransportSecuritySettings,
)
from mcp.shared.auth import ProtectedResourceMetadata
from mcp.shared.inbound import MCP_PROTOCOL_VERSION_HEADER
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import BaseRoute, Route, request_response
from starlette.types import ASGIApp, Receive, Scope, Send

from .config import STANDALONE_CALLBACK_PATH, OAuthConfig
from .flow import CONSENT_PATH, AuthFlow, error_page
from .provider import HashedSecretClientAuthenticator, MCPAccessToken, MCPOAuthProvider
from .ratelimit import RateLimiter, RateLimitMiddleware
from .store import OAuthStore

STATE_KEY = "mcp_oauth"


def _cors(app: ASGIApp, methods: list[str]) -> ASGIApp:
    return CORSMiddleware(
        app=app, allow_origins="*", allow_methods=methods, allow_headers=[MCP_PROTOCOL_VERSION_HEADER]
    )


def _limited_body(app: ASGIApp) -> ASGIApp:
    return RequestBodyLimitMiddleware(app, DEFAULT_MAX_REQUEST_BODY_SIZE)


class MCPMount:
    """What mount_mcp() built: the provider, the flow, the session manager and the limiters."""

    def __init__(self, server: Any, config: OAuthConfig, store: OAuthStore) -> None:
        self.config = config
        self.store = store
        self.provider = MCPOAuthProvider(config, store)
        self.flow = AuthFlow(config, self.provider)
        self.register_limiter = RateLimiter(*config.register_rate)
        self.token_limiter = RateLimiter(*config.token_rate)
        self._lowlevel = getattr(server, "_lowlevel_server", server)  # MCPServer or a low-level Server
        self.session_manager = self._new_session_manager()

    def _new_session_manager(self) -> StreamableHTTPSessionManager:
        return StreamableHTTPSessionManager(
            app=self._lowlevel,
            json_response=True,
            # Stateless: several workers share no memory, so no session may be pinned to one.
            stateless=True,
            # The reverse proxy pins Host to the public name.
            security_settings=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )

    async def _mcp_asgi(self, scope: Scope, receive: Receive, send: Send) -> None:
        await StreamableHTTPASGIApp(self.session_manager)(scope, receive, send)

    async def handle_google_callback_if_mcp(self, request: Request) -> Response | None:
        return await self.flow.google_callback(request)

    def routes(self) -> list[BaseRoute]:
        cfg = self.config
        provider = self.provider
        issuer = AnyHttpUrl(cfg.issuer_url)
        resource = AnyHttpUrl(cfg.resource_url)
        authenticator = HashedSecretClientAuthenticator(provider)
        registration = ClientRegistrationOptions(enabled=True, valid_scopes=[cfg.scope], default_scopes=[cfg.scope])
        revocation = RevocationOptions(enabled=True)

        as_metadata = MetadataHandler(build_metadata(issuer, None, registration, revocation)).handle
        pr_metadata = ProtectedResourceMetadataHandler(
            ProtectedResourceMetadata(
                resource=resource,
                authorization_servers=[issuer],
                scopes_supported=[cfg.scope],
                resource_name=cfg.resource_name or cfg.app_name,
            )
        ).handle
        pr_path = AnyHttpUrl(str(build_resource_metadata_url(resource))).path or ""

        mcp_endpoint = AuthenticationMiddleware(
            AuthContextMiddleware(
                RequireAuthMiddleware(
                    self._mcp_asgi,
                    [cfg.scope],
                    build_resource_metadata_url(resource),
                )
            ),
            backend=BearerAuthBackend(ProviderTokenVerifier(provider)),
        )

        routes: list[BaseRoute] = [
            Route(cfg.mcp_path, endpoint=mcp_endpoint),
            Route(
                "/.well-known/oauth-authorization-server",
                endpoint=_cors(request_response(as_metadata), ["GET", "OPTIONS"]),
                methods=["GET", "OPTIONS"],
            ),
            Route(
                "/.well-known/oauth-protected-resource",
                endpoint=_cors(request_response(pr_metadata), ["GET", "OPTIONS"]),
                methods=["GET", "OPTIONS"],
            ),
            Route(
                "/authorize",
                endpoint=_limited_body(request_response(AuthorizationHandler(provider).handle)),
                methods=["GET", "POST"],
            ),
            Route(
                "/token",
                endpoint=_cors(
                    RateLimitMiddleware(
                        _limited_body(request_response(TokenHandler(provider, authenticator).handle)),
                        self.token_limiter,
                    ),
                    ["POST", "OPTIONS"],
                ),
                methods=["POST", "OPTIONS"],
            ),
            Route(
                "/register",
                endpoint=_cors(
                    RateLimitMiddleware(
                        _limited_body(request_response(RegistrationHandler(provider, options=registration).handle)),
                        self.register_limiter,
                    ),
                    ["POST", "OPTIONS"],
                ),
                methods=["POST", "OPTIONS"],
            ),
            Route(
                "/revoke",
                endpoint=_cors(
                    _limited_body(request_response(RevocationHandler(provider, authenticator).handle)),
                    ["POST", "OPTIONS"],
                ),
                methods=["POST", "OPTIONS"],
            ),
            Route(CONSENT_PATH, endpoint=_limited_body(request_response(self.flow.consent)), methods=["GET", "POST"]),
        ]
        if pr_path and pr_path != "/.well-known/oauth-protected-resource":
            routes.insert(
                2,
                Route(
                    pr_path,
                    endpoint=_cors(request_response(pr_metadata), ["GET", "OPTIONS"]),
                    methods=["GET", "OPTIONS"],
                ),
            )
        if cfg.standalone:
            routes.append(Route(STANDALONE_CALLBACK_PATH, endpoint=self._standalone_callback, methods=["GET"]))
        return routes

    async def _standalone_callback(self, request: Request) -> Response:
        response = await self.flow.google_callback(request)
        if response is None:
            return error_page(self.config, "This sign-in link is invalid or has expired.")
        return response

    @asynccontextmanager
    async def lifespan(self) -> AsyncIterator[None]:
        # A session manager runs only once; a restarted lifespan (tests, reload) gets a new one.
        if self.session_manager._has_started:
            self.session_manager = self._new_session_manager()
        async with self.session_manager.run():
            yield


def mount_mcp(
    app: Starlette, server: Any, config: OAuthConfig, store: OAuthStore, *, create_tables: bool = True
) -> MCPMount:
    """Add /mcp and the authorization server to `app` (Starlette or FastAPI).

    Args:
        app: the app. Routes go in front of its own; its lifespan is wrapped so the MCP
            session manager starts and stops with it.
        server: an `mcp.server.mcpserver.MCPServer` (or a low-level `Server`) with the tools.
        config: this app's OAuthConfig.
        store: an OAuthStore on the app's database.
        create_tables: run store.create_all() now (idempotent).

    Returns the MCPMount (also at app.state.mcp_oauth).
    """
    if create_tables:
        store.create_all()
    mount = MCPMount(server, config, store)
    app.router.routes[0:0] = mount.routes()
    setattr(app.state, STATE_KEY, mount)

    original = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(a: Any) -> AsyncIterator[Any]:
        async with mount.lifespan(), original(a) as state:
            yield state

    app.router.lifespan_context = lifespan
    return mount


async def handle_google_callback_if_mcp(request: Request) -> Response | None:
    """Call first thing in the app's existing Google callback.

    Returns the response that finishes an MCP sign-in (a redirect to the connector, or an error
    page), or None when the callback is the app's own login and should carry on as before.
    """
    mount: MCPMount | None = getattr(request.app.state, STATE_KEY, None)
    if mount is None:
        return None
    return await mount.flow.google_callback(request)


def current_token() -> MCPAccessToken | None:
    """The verified token of the current /mcp request, inside a tool; None outside one."""
    token = get_access_token()
    return token if isinstance(token, MCPAccessToken) else None


def current_email() -> str:
    """The signed-in (or API-key) email the current tool call acts for.

    Raises PermissionError outside an authenticated /mcp request.
    """
    token = current_token()
    if token is None:
        raise PermissionError("no authenticated MCP user in this context")
    return token.email
