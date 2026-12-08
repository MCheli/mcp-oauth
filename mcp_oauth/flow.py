"""The browser leg: consent page, the hop to Google, and Google's return.

    claude.ai -> /authorize (SDK) -> /consent?request=<signed request>      GET: page + cookie
              -> POST /consent (CSRF) -> nonce stored -> Google (signed state)
              -> the app's Google callback -> handle_google_callback -> claude.ai ?code=

- The request JWT (typ mcp-oauth-request) carries the validated /authorize parameters to the
  consent page. Nothing is stored until the user approves.
- GET /consent sets a short-lived browser cookie; the form's CSRF token is an HMAC of that
  cookie and the request id, so a POST from another site or another browser is refused.
- On approval a one-time nonce is stored with a hash of the browser cookie, and the Google
  state JWT (typ mcp-oauth-state) carries the nonce. The callback only proceeds in the same
  browser and only once: a replayed or stolen state gets an error page.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import logging
import re
import secrets
import time
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlsplit

import httpx
import jwt
from mcp.server.auth.provider import AuthorizationParams, construct_redirect_uri
from mcp.shared.auth import OAuthClientInformationFull
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from .config import OAuthConfig
from .store import hash_secret

if TYPE_CHECKING:
    from .provider import MCPOAuthProvider

logger = logging.getLogger("mcp_oauth")

REQUEST_TYP = "mcp-oauth-request"
STATE_TYP = "mcp-oauth-state"
BROWSER_COOKIE = "mcp_oauth_browser"
CONSENT_PATH = "/consent"
GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
CSP_TEMPLATE = (
    "default-src 'none'; style-src 'unsafe-inline'; form-action {form_action}; "
    "frame-ancestors 'none'; base-uri 'none'"
)
PAGE_HEADERS = {
    **NO_STORE,
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": CSP_TEMPLATE.format(form_action="'self'"),
    "Referrer-Policy": "no-referrer",
}
_HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _origin(url: str) -> str | None:
    """scheme://host[:port] of an http(s) URL, or None if it isn't one that is safe in a CSP source."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("https", "http"):
        return None
    if ":" in host:
        try:
            host = f"[{ipaddress.IPv6Address(host).compressed}]"
        except ValueError:
            return None
    elif not _HOST_RE.match(host):
        return None
    return f"{parts.scheme}://{host}" + (f":{port}" if port is not None else "")


def consent_csp(config: OAuthConfig, redirect_uri: str) -> str:
    """The consent page's CSP. Chrome applies form-action to the redirects that follow a form
    submit, so it allows where POST /consent can send the browser: the client's (already
    validated) redirect_uri on deny, Google on approve, and the app's Google callback (Google
    can bounce straight back there without showing a page)."""
    sources = ["'self'"]
    for origin in (_origin(redirect_uri), _origin(GOOGLE_AUTH_URL), _origin(config.google_redirect_uri or "")):
        if origin and origin != config.public_base_url and origin not in sources:
            sources.append(origin)
    return CSP_TEMPLATE.format(form_action=" ".join(sources))


# ---------------------------------------------------------------------------
# Signed request / state
# ---------------------------------------------------------------------------


def _sign(config: OAuthConfig, typ: str, claims: dict[str, Any]) -> str:
    now = int(time.time())
    payload = {"typ": typ, "aud": config.issuer_url, "iat": now, "exp": now + config.request_ttl_seconds, **claims}
    return jwt.encode(payload, config.state_secret, algorithm="HS256")


def _verify(config: OAuthConfig, token: str | None, typ: str) -> dict[str, Any] | None:
    if not token or token.count(".") != 2:
        return None
    try:
        payload = jwt.decode(token, config.state_secret, algorithms=["HS256"], audience=config.issuer_url)
    except (jwt.PyJWTError, ValueError):
        return None
    return payload if payload.get("typ") == typ else None


def consent_url(config: OAuthConfig, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
    request = _sign(
        config,
        REQUEST_TYP,
        {
            "rid": secrets.token_urlsafe(12),
            "client_id": client.client_id,
            "redirect_uri": str(params.redirect_uri),
            "explicit": params.redirect_uri_provided_explicitly,
            "code_challenge": params.code_challenge,
            "state": params.state,
            "scopes": params.scopes or [config.scope],
            "resource": params.resource,
        },
    )
    return f"{config.public_base_url}{CONSENT_PATH}?{urlencode({'request': request})}"


def decode_state(config: OAuthConfig, state: str | None) -> dict[str, Any] | None:
    """The pending authorization if `state` is one of this app's MCP states, else None."""
    return _verify(config, state, STATE_TYP)


def _csrf(config: OAuthConfig, browser: str, rid: str) -> str:
    return hmac.new(config.state_secret.encode(), f"csrf|{browser}|{rid}".encode(), hashlib.sha256).hexdigest()


def _browser_cookie(request: Request) -> str | None:
    value = request.cookies.get(BROWSER_COOKIE)
    if value and 20 <= len(value) <= 100 and value.replace("-", "").replace("_", "").isalnum():
        return value
    return None


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------


_STYLE = """
body{font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;margin:0;
background:#f6f6f4;color:#1d1d1b}
main{max-width:420px;margin:12vh auto;padding:28px 24px;background:#fff;border-radius:14px;
box-shadow:0 1px 3px rgba(0,0,0,.08)}
h1{font-size:20px;margin:0 0 12px}p{margin:0 0 12px}.muted{color:#6b6b66;font-size:14px}
code{background:#f0f0ec;padding:1px 5px;border-radius:4px;font-size:14px}
form{display:flex;gap:10px;margin-top:20px}
button{flex:1;font:inherit;padding:10px 14px;border-radius:9px;border:1px solid #c9c9c4;
background:#fff;cursor:pointer}
button.primary{background:#1d1d1b;color:#fff;border-color:#1d1d1b}
@media (prefers-color-scheme:dark){body{background:#1b1b1a;color:#ececea}
main{background:#262624;box-shadow:none}code{background:#33332f}.muted{color:#a3a39d}
button{background:#262624;color:#ececea;border-color:#4a4a45}
button.primary{background:#ececea;color:#1b1b1a;border-color:#ececea}}
"""


def _page(title: str, body: str, status_code: int = 200) -> HTMLResponse:
    doc = (
        "<!doctype html><html lang=en><head><meta charset=utf-8>"
        '<meta name=viewport content="width=device-width,initial-scale=1">'
        f"<title>{html.escape(title)}</title><style>{_STYLE}</style></head>"
        f"<body><main>{body}</main></body></html>"
    )
    return HTMLResponse(doc, status_code=status_code, headers=PAGE_HEADERS)


def error_page(config: OAuthConfig, message: str, status_code: int = 400) -> HTMLResponse:
    return _page(
        f"{config.app_name} sign-in",
        f"<h1>Sign-in can't continue</h1><p>{html.escape(message)}</p>"
        "<p class=muted>Start the connection again from Claude.</p>",
        status_code,
    )


# ---------------------------------------------------------------------------
# The flow
# ---------------------------------------------------------------------------


class AuthFlow:
    def __init__(self, config: OAuthConfig, provider: MCPOAuthProvider) -> None:
        self.config = config
        self.provider = provider
        self.store = provider.store

    # -- consent -----------------------------------------------------------------------

    async def consent(self, request: Request) -> Response:
        if request.method == "POST":
            return await self._consent_post(request)
        return await self._consent_get(request)

    async def _consent_get(self, request: Request) -> Response:
        cfg = self.config
        pending = _verify(cfg, request.query_params.get("request"), REQUEST_TYP)
        if pending is None:
            return error_page(cfg, "This sign-in link is invalid or has expired.")
        client = await self.provider._db(self.store.get_client, pending["client_id"])
        if client is None:
            return error_page(cfg, "The app asking for access is not registered here.")
        browser = _browser_cookie(request) or secrets.token_urlsafe(32)
        client_name = client["client_name"] or "An unnamed app"
        redirect_host = urlsplit(pending["redirect_uri"]).hostname or "?"
        e = html.escape
        body = (
            f"<h1>Allow {e(client_name)} to use {e(cfg.app_name)}?</h1>"
            f"<p><b>{e(client_name)}</b> is asking to use <b>{e(cfg.app_name)}</b> on your behalf "
            f"through its MCP connector.</p>"
            f"<p class=muted>After you approve, you'll sign in with Google, then be sent back to "
            f"<code>{e(redirect_host)}</code>. Only allowed accounts can finish.</p>"
            f'<form method=post action="{e(CONSENT_PATH)}">'
            f'<input type=hidden name=request value="{e(request.query_params["request"])}">'
            f'<input type=hidden name=csrf value="{_csrf(cfg, browser, pending["rid"])}">'
            "<button type=submit name=action value=deny>Deny</button>"
            "<button class=primary type=submit name=action value=approve>Approve</button>"
            "</form>"
        )
        response = _page(f"{cfg.app_name}: allow access", body)
        response.headers["Content-Security-Policy"] = consent_csp(cfg, pending["redirect_uri"])
        response.set_cookie(
            BROWSER_COOKIE,
            browser,
            max_age=cfg.request_ttl_seconds,
            path="/",
            secure=cfg.secure_cookies,
            httponly=True,
            samesite="lax",
        )
        return response

    async def _consent_post(self, request: Request) -> Response:
        cfg = self.config
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/") != cfg.public_base_url:
            return error_page(cfg, "This request came from another site.", 403)
        form = await request.form()
        raw_request = form.get("request")
        pending = _verify(cfg, raw_request if isinstance(raw_request, str) else None, REQUEST_TYP)
        if pending is None:
            return error_page(cfg, "This sign-in link is invalid or has expired.")
        browser = _browser_cookie(request)
        csrf = form.get("csrf")
        if browser is None or not isinstance(csrf, str):
            return error_page(cfg, "Your browser didn't keep the sign-in cookie. Allow cookies and retry.", 403)
        if not hmac.compare_digest(csrf, _csrf(cfg, browser, pending["rid"])):
            return error_page(cfg, "This form has expired or came from another browser.", 403)

        if form.get("action") != "approve":
            logger.info("MCP consent denied for client %s", pending["client_id"])
            return RedirectResponse(
                construct_redirect_uri(pending["redirect_uri"], error="access_denied", state=pending.get("state")),
                status_code=303,
                headers=NO_STORE,
            )

        nonce = secrets.token_urlsafe(32)
        await self.provider._db(
            self.store.add_nonce, hash_secret(nonce), hash_secret(browser), int(time.time()) + cfg.request_ttl_seconds
        )
        await self.provider._db(self.store.purge_expired)
        claims = {k: v for k, v in pending.items() if k not in ("typ", "aud", "iat", "exp")}
        state = _sign(cfg, STATE_TYP, {**claims, "nonce": nonce})
        google = (
            GOOGLE_AUTH_URL
            + "?"
            + urlencode(
                {
                    "client_id": cfg.google_client_id,
                    "redirect_uri": cfg.google_redirect_uri,
                    "response_type": "code",
                    "scope": cfg.google_scopes,
                    "state": state,
                    "prompt": "select_account",
                }
            )
        )
        return RedirectResponse(google, status_code=303, headers=NO_STORE)

    # -- Google's return ---------------------------------------------------------------

    async def google_callback(self, request: Request) -> Response | None:
        """Finish an MCP sign-in, or return None if this callback isn't one of ours."""
        cfg = self.config
        pending = decode_state(cfg, request.query_params.get("state"))
        if pending is None:
            return None
        browser = _browser_cookie(request)
        nonce = pending.get("nonce")
        if not browser or not isinstance(nonce, str):
            logger.warning("MCP callback without the browser cookie (client %s)", pending.get("client_id"))
            return error_page(cfg, "This sign-in was started in a different browser, or cookies are blocked.")
        if not await self.provider._db(self.store.consume_nonce, hash_secret(nonce), hash_secret(browser)):
            logger.warning("MCP callback state replayed or expired (client %s)", pending.get("client_id"))
            return error_page(cfg, "This sign-in has already been used or has expired.")

        client_redirect = pending["redirect_uri"]
        client_state = pending.get("state")

        def denied(reason: str) -> Response:
            logger.warning("MCP sign-in refused for client %s: %s", pending.get("client_id"), reason)
            return RedirectResponse(
                construct_redirect_uri(client_redirect, error="access_denied", state=client_state),
                status_code=302,
                headers=NO_STORE,
            )

        code = request.query_params.get("code")
        error = request.query_params.get("error")
        if error or not code:
            return denied(f"Google returned {error or 'no code'}")
        try:
            fetch = cfg.identity_fetcher or fetch_google_identity
            info = await fetch(code, cfg)
        except Exception as exc:
            return denied(f"Google code exchange failed: {type(exc).__name__}")

        email = str(info.get("email") or "").strip().lower()
        if not email or info.get("email_verified") not in (True, "true"):
            return denied("unverified or missing email")
        if not await self.provider.is_allowed(email):
            return denied("account not allowed")

        raw_code = secrets.token_urlsafe(32)
        await self.provider._db(
            self.store.add_code,
            code_hash=hash_secret(raw_code),
            client_id=pending["client_id"],
            subject=email,
            redirect_uri=client_redirect,
            redirect_uri_explicit=bool(pending.get("explicit")),
            code_challenge=pending["code_challenge"],
            scopes=" ".join(pending.get("scopes") or [cfg.scope]),
            resource=pending.get("resource"),
            expires_at=int(time.time()) + cfg.code_ttl_seconds,
        )
        logger.info("MCP sign-in granted for client %s", pending["client_id"])
        return RedirectResponse(
            construct_redirect_uri(client_redirect, code=raw_code, state=client_state),
            status_code=302,
            headers=NO_STORE,
        )


async def fetch_google_identity(code: str, config: OAuthConfig) -> dict[str, Any]:
    """Exchange Google's code and return its userinfo (sub, email, email_verified, ...)."""
    async with httpx.AsyncClient(timeout=15) as http:
        token_resp = await http.post(
            GOOGLE_TOKEN_URL,
            data={
                "code": code,
                "client_id": config.google_client_id,
                "client_secret": config.google_client_secret,
                "redirect_uri": config.google_redirect_uri,
                "grant_type": "authorization_code",
            },
        )
        token_resp.raise_for_status()
        access_token = token_resp.json().get("access_token")
        if not access_token:
            raise ValueError("Google token response had no access_token")
        info = await http.get(GOOGLE_USERINFO_URL, headers={"Authorization": f"Bearer {access_token}"})
        info.raise_for_status()
        return info.json()
