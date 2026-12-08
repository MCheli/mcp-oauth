"""The OAuthAuthorizationServerProvider the MCP SDK's handlers call.

- Dynamic client registration, limited to the configured redirect URIs; client secrets hashed.
- /authorize sends the browser to this module's consent page (flow.py), not straight to Google.
- Codes are one-time and short-lived; PKCE (S256 only) is verified by the SDK's token handler.
- Opaque access tokens and rotating refresh tokens, all stored hashed. A rotated refresh token
  presented again revokes its whole family (reuse detection).
- Optionally the app's own API keys as Bearer tokens, through config.api_key_verifier.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import inspect
import logging
import secrets
import time
from functools import partial
from typing import Any, Literal
from urllib.parse import unquote

import anyio.to_thread
from mcp.server.auth.middleware.client_auth import AuthenticationError, ClientAuthenticator
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request

from . import flow
from .config import OAuthConfig
from .store import OAuthStore, hash_secret, new_family_id

logger = logging.getLogger("mcp_oauth")


class MCPAccessToken(AccessToken):
    """The SDK's AccessToken plus who it acts for. `subject` is the same email."""

    email: str
    via: Literal["oauth", "api_key"] = "oauth"
    client_name: str | None = None


async def maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def _same_resource(a: str, b: str) -> bool:
    return a.rstrip("/").lower() == b.rstrip("/").lower()


class MCPOAuthProvider:
    """OAuthAuthorizationServerProvider over an OAuthStore, for one app's OAuthConfig."""

    def __init__(self, config: OAuthConfig, store: OAuthStore) -> None:
        self.config = config
        self.store = store

    async def _db(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        return await anyio.to_thread.run_sync(partial(fn, *args, **kwargs))

    async def is_allowed(self, email: str) -> bool:
        try:
            return bool(await maybe_await(self.config.is_allowed(email)))
        except Exception:
            logger.exception("is_allowed raised; treating the account as not allowed")
            return False

    # -- clients -----------------------------------------------------------------------

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        row = await self._db(self.store.get_client, client_id)
        if row is None:
            return None
        return OAuthClientInformationFull.model_validate(row["info"])

    async def get_client_secret_hash(self, client_id: str) -> str | None:
        row = await self._db(self.store.get_client, client_id)
        return row["secret_hash"] if row else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        uris = [str(u) for u in client_info.redirect_uris or []]
        if not uris or not all(self.config.redirect_uri_allowed(u) for u in uris):
            raise RegistrationError("invalid_redirect_uri", "redirect_uri is not allowed by this server")
        secret = client_info.client_secret
        info = client_info.model_dump(mode="json", exclude_none=True)
        info.pop("client_secret", None)  # only the hash is kept
        name = (client_info.client_name or "").strip()[:200] or None
        await self._db(
            self.store.add_client, client_info.client_id, name, hash_secret(secret) if secret else None, info
        )
        logger.info("registered OAuth client %s (%s)", client_info.client_id, name or "unnamed")

    # -- authorize ---------------------------------------------------------------------

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        # Checked again here for clients registered under an older allowlist.
        if not self.config.redirect_uri_allowed(str(params.redirect_uri)):
            raise AuthorizeError("invalid_request", "redirect_uri is not allowed by this server")
        if params.resource and not _same_resource(params.resource, self.config.resource_url):
            raise AuthorizeError("invalid_target", "resource is not this server")
        return flow.consent_url(self.config, client, params)

    # -- codes -------------------------------------------------------------------------

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        row = await self._db(self.store.get_code, hash_secret(authorization_code))
        if row is None or row["client_id"] != client.client_id:
            return None
        if row["used_at"] is not None:
            # A replayed code: revoke what it issued (RFC 6749 §4.1.2).
            if row["family_id"]:
                await self._db(self.store.revoke_family, row["family_id"])
            logger.warning("authorization code replayed for client %s; family revoked", client.client_id)
            return None
        return AuthorizationCode(
            code=authorization_code,
            scopes=row["scopes"].split(),
            expires_at=float(row["expires_at"]),
            client_id=row["client_id"],
            code_challenge=row["code_challenge"],
            redirect_uri=row["redirect_uri"],  # type: ignore[arg-type]
            redirect_uri_provided_explicitly=row["redirect_uri_explicit"],
            resource=row["resource"],
            subject=row["subject"],
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        subject = authorization_code.subject or ""
        rows, tokens = self._new_pair(client.client_id, subject, authorization_code.scopes, authorization_code.resource)
        ok = await self._db(self.store.redeem_code, hash_secret(authorization_code.code), rows)
        if not ok:
            raise TokenError("invalid_grant", "authorization code already used or expired")
        return tokens

    # -- refresh -----------------------------------------------------------------------

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        if not refresh_token.startswith(self.config.refresh_prefix):
            return None
        row = await self._db(self.store.get_token, hash_secret(refresh_token))
        if row is None or row["kind"] != "refresh" or row["client_id"] != client.client_id:
            return None
        if row["revoked_at"] is not None:
            return None
        if row["rotated_at"] is not None:
            await self._db(self.store.revoke_family, row["family_id"])
            logger.warning("refresh token reuse for client %s; token family revoked", client.client_id)
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=row["client_id"],
            scopes=row["scopes"].split(),
            expires_at=int(row["expires_at"]),
            resource=row["resource"],
            subject=row["subject"],
        )

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        old_hash = hash_secret(refresh_token.token)
        subject = refresh_token.subject or ""
        # The allowlist is re-checked on every refresh: removing an address cuts off connectors.
        if not await self.is_allowed(subject):
            row = await self._db(self.store.get_token, old_hash)
            if row:
                await self._db(self.store.revoke_family, row["family_id"])
            logger.warning("refresh refused for client %s: account no longer allowed", client.client_id)
            raise TokenError("invalid_grant", "account is no longer allowed")
        rows, tokens = self._new_pair(client.client_id, subject, scopes, refresh_token.resource)
        if not await self._db(self.store.rotate_refresh, old_hash, rows):
            logger.warning("refresh token reuse for client %s; token family revoked", client.client_id)
            raise TokenError("invalid_grant", "refresh token is no longer valid")
        return tokens

    # -- verify ------------------------------------------------------------------------

    async def load_access_token(self, token: str) -> MCPAccessToken | None:
        cfg = self.config
        if token.startswith(cfg.access_prefix):
            row = await self._db(self.store.get_token, hash_secret(token))
            if row is None or row["kind"] != "access" or row["revoked_at"] is not None:
                return None
            if row["expires_at"] <= int(time.time()):
                return None
            if not await self.is_allowed(row["subject"]):
                return None
            client = await self._db(self.store.get_client, row["client_id"])
            return MCPAccessToken(
                token=token,
                client_id=row["client_id"],
                scopes=row["scopes"].split(),
                expires_at=int(row["expires_at"]),
                resource=row["resource"],
                subject=row["subject"],
                email=row["subject"],
                via="oauth",
                client_name=client["client_name"] if client else None,
            )
        if token.startswith(cfg.refresh_prefix) or cfg.api_key_verifier is None:
            return None
        try:
            email = await maybe_await(cfg.api_key_verifier(token))
        except Exception:
            logger.exception("api_key_verifier raised; rejecting the token")
            return None
        if not email:
            return None
        email = str(email).strip().lower()
        if not await self.is_allowed(email):
            return None
        return MCPAccessToken(
            token=token,
            client_id="api-key",
            scopes=[cfg.scope],
            expires_at=None,
            resource=cfg.resource_url,
            subject=email,
            email=email,
            via="api_key",
            client_name="API key",
        )

    # -- revoke ------------------------------------------------------------------------

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        if isinstance(token, MCPAccessToken) and token.via == "api_key":
            return  # API keys are managed by the app, not through the connector
        row = await self._db(self.store.get_token, hash_secret(token.token))
        if row is not None:
            await self._db(self.store.revoke_family, row["family_id"])

    # -- helpers -----------------------------------------------------------------------

    def _new_pair(
        self, client_id: str, subject: str, scopes: list[str] | None, resource: str | None
    ) -> tuple[list[dict[str, Any]], OAuthToken]:
        cfg = self.config
        access = cfg.access_prefix + secrets.token_urlsafe(32)
        refresh = cfg.refresh_prefix + secrets.token_urlsafe(32)
        family = new_family_id()
        now = int(time.time())
        scope_str = " ".join(scopes or [cfg.scope])
        common = {
            "family_id": family,
            "client_id": client_id,
            "subject": subject,
            "scopes": scope_str,
            "resource": resource or cfg.resource_url,
            "created_at": now,
            "rotated_at": None,
            "revoked_at": None,
        }
        rows = [
            {
                **common,
                "token_hash": hash_secret(access),
                "kind": "access",
                "expires_at": now + cfg.access_token_ttl_seconds,
            },
            {
                **common,
                "token_hash": hash_secret(refresh),
                "kind": "refresh",
                "expires_at": now + cfg.refresh_token_ttl_seconds,
            },
        ]
        return rows, OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=cfg.access_token_ttl_seconds,
            scope=scope_str,
            refresh_token=refresh,
        )


class HashedSecretClientAuthenticator(ClientAuthenticator):
    """The SDK's client authentication for /token and /revoke, against hashed client secrets."""

    provider: MCPOAuthProvider  # type: ignore[assignment]

    async def authenticate_request(self, request: Request) -> OAuthClientInformationFull:
        form = await request.form()
        client_id = form.get("client_id")
        if not client_id or not isinstance(client_id, str):
            raise AuthenticationError("Missing client_id")
        client = await self.provider.get_client(client_id)
        if client is None:
            raise AuthenticationError("Invalid client_id")
        secret_hash = await self.provider.get_client_secret_hash(client_id)

        presented: str | None = None
        method = client.token_endpoint_auth_method
        if method == "client_secret_basic":
            header = request.headers.get("Authorization", "")
            if not header.startswith("Basic "):
                raise AuthenticationError("Missing or invalid Basic authentication in Authorization header")
            try:
                decoded = base64.b64decode(header[6:]).decode("utf-8")
                basic_id, _, presented = decoded.partition(":")
                if not _:
                    raise ValueError
            except (ValueError, UnicodeDecodeError, binascii.Error):
                raise AuthenticationError("Invalid Basic authentication header") from None
            if unquote(basic_id) != client_id:
                raise AuthenticationError("Client ID mismatch in Basic auth")
            presented = unquote(presented)
        elif method == "client_secret_post":
            raw = form.get("client_secret")
            presented = raw if isinstance(raw, str) else None
        elif method != "none":
            raise AuthenticationError(f"Unsupported auth method: {method}")

        if method != "none" and not secret_hash:
            raise AuthenticationError("Client is registered for secret-based authentication but has no stored secret")
        if secret_hash:
            if not presented:
                raise AuthenticationError("Client secret is required")
            if not hmac.compare_digest(secret_hash, hash_secret(presented)):
                raise AuthenticationError("Invalid client_secret")
            if client.client_secret_expires_at and client.client_secret_expires_at < int(time.time()):
                raise AuthenticationError("Client secret has expired")
        return client
