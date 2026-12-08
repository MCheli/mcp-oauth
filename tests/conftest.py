"""Fixtures: a tiny Starlette app with an MCP server mounted through mcp_oauth.

The store runs on SQLite (a temp file) and, when MCP_OAUTH_TEST_POSTGRES_URL is set
(e.g. postgresql+psycopg://postgres:postgres@localhost:5432/test), on Postgres too, with a
table prefix unique to each test. Google is replaced by config.identity_fetcher: the "code"
Google would return is a key into GOOGLE_IDENTITIES.
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
import sqlalchemy as sa
from mcp.server.mcpserver import MCPServer
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import Route
from starlette.testclient import TestClient

from mcp_oauth import OAuthConfig, OAuthStore, current_email, current_token, handle_google_callback_if_mcp, mount_mcp

BASE = "http://localhost"
CLAUDE_CALLBACK = "https://claude.ai/api/mcp/auth_callback"
MARK = "mark@example.com"
SECRET = "test-state-secret-0123456789abcdef0123456789"
API_KEY = "app_key_0123456789"
OTHER_API_KEY = "app_key_for_someone_else"

GOOGLE_IDENTITIES: dict[str, dict[str, Any]] = {
    "g-mark": {"sub": "1", "email": "Mark@Example.com", "email_verified": True},
    "g-stranger": {"sub": "2", "email": "stranger@example.com", "email_verified": True},
    "g-unverified": {"sub": "3", "email": MARK, "email_verified": False},
    "g-noemail": {"sub": "4", "email_verified": True},
}

POSTGRES_URL = os.environ.get("MCP_OAUTH_TEST_POSTGRES_URL")


async def fake_google(code: str, _config: OAuthConfig) -> dict[str, Any]:
    if code not in GOOGLE_IDENTITIES:
        raise ValueError("bad code")
    return GOOGLE_IDENTITIES[code]


def build_server() -> MCPServer:
    server = MCPServer(name="test-app")

    @server.tool()
    def whoami() -> str:
        """Who the token acts for."""
        token = current_token()
        return f"{current_email()}|{token.via if token else '?'}"

    return server


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=pytest.mark.postgres)])
def engine(request, tmp_path) -> Iterator[sa.Engine]:
    if request.param == "sqlite":
        eng = sa.create_engine(f"sqlite:///{tmp_path / 'oauth.db'}")
    else:
        if not POSTGRES_URL:
            pytest.skip("MCP_OAUTH_TEST_POSTGRES_URL not set")
        eng = sa.create_engine(POSTGRES_URL)
    yield eng
    eng.dispose()


@pytest.fixture
def store(engine) -> Iterator[OAuthStore]:
    s = OAuthStore(engine, table_prefix=f"t{uuid.uuid4().hex[:8]}_")
    s.create_all()
    yield s
    s.drop_all()


@dataclass
class Env:
    allowed: set[str] = field(default_factory=lambda: {MARK})
    api_keys: dict[str, str] = field(default_factory=lambda: {API_KEY: MARK, OTHER_API_KEY: "other@example.com"})
    overrides: dict[str, Any] = field(default_factory=dict)


@pytest.fixture
def env() -> Env:
    return Env()


@pytest.fixture
def make_app(store, env) -> Callable[..., tuple[Starlette, OAuthConfig]]:
    def _make(**overrides: Any) -> tuple[Starlette, OAuthConfig]:
        async def app_google_callback(request: Request) -> Response:
            mcp_response = await handle_google_callback_if_mcp(request)
            if mcp_response is not None:
                return mcp_response
            return PlainTextResponse("app's own login")

        async def spa(_request: Request) -> Response:
            return PlainTextResponse("spa")

        app = Starlette(
            routes=[
                Route("/auth/google/callback", app_google_callback),
                Route("/{path:path}", spa),  # an SPA catch-all must not swallow the MCP routes
            ]
        )
        kwargs: dict[str, Any] = {
            "app_name": "Test <App>",
            "public_base_url": BASE,
            "google_client_id": "google-client",
            "google_client_secret": "google-secret",
            "google_redirect_uri": f"{BASE}/auth/google/callback",
            "state_secret": SECRET,
            "is_allowed": lambda email: email in env.allowed,
            "api_key_verifier": lambda token: env.api_keys.get(token),
            "identity_fetcher": fake_google,
            "scope": "test",
            **env.overrides,
            **overrides,
        }
        config = OAuthConfig(**kwargs)
        mount_mcp(app, build_server(), config, store)
        return app, config

    return _make


@pytest.fixture
def app_config(make_app):
    return make_app()


@pytest.fixture
def client(app_config) -> Iterator[TestClient]:
    app, _ = app_config
    with TestClient(app, base_url=BASE, follow_redirects=False) as c:
        yield c


# ---------------------------------------------------------------------------
# Flow helpers
# ---------------------------------------------------------------------------


def register(client: TestClient, **extra: Any) -> dict[str, Any]:
    body = {
        "redirect_uris": [CLAUDE_CALLBACK],
        "client_name": "Claude",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "client_secret_post",
        **extra,
    }
    r = client.post("/register", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def query(url: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


def authorize(client: TestClient, reg: dict[str, Any], challenge: str, **extra: Any):
    params = {
        "client_id": reg["client_id"],
        "redirect_uri": CLAUDE_CALLBACK,
        "response_type": "code",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "claude-state",
        **extra,
    }
    return client.get("/authorize", params=params)


def consent_form(client: TestClient, consent_location: str) -> dict[str, str]:
    r = client.get(consent_location)
    assert r.status_code == 200, r.text
    import re

    fields = dict(re.findall(r'name=(\w+) value="([^"]*)"', r.text))
    return {"request": fields["request"], "csrf": fields["csrf"]}


def approve(client: TestClient, reg: dict[str, Any], challenge: str) -> str:
    """Run /authorize and the consent page; return the Google state."""
    r = authorize(client, reg, challenge)
    assert r.status_code == 302, r.text
    form = consent_form(client, r.headers["location"])
    r = client.post("/consent", data={**form, "action": "approve"})
    assert r.status_code == 303, r.text
    google = r.headers["location"]
    assert google.startswith("https://accounts.google.com/")
    return query(google)["state"]


def google_return(client: TestClient, state: str, code: str = "g-mark", **extra: str):
    return client.get("/auth/google/callback", params={"state": state, "code": code, **extra})


def sign_in(client: TestClient, reg: dict[str, Any] | None = None, google_code: str = "g-mark"):
    """Full browser leg. Returns (reg, verifier, query of the redirect back to claude.ai)."""
    reg = reg or register(client)
    verifier, challenge = pkce()
    state = approve(client, reg, challenge)
    r = google_return(client, state, google_code)
    assert r.status_code == 302, r.text
    assert r.headers["location"].startswith(CLAUDE_CALLBACK)
    return reg, verifier, query(r.headers["location"])


def exchange(client: TestClient, reg: dict[str, Any], code: str, verifier: str, **extra: str):
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": CLAUDE_CALLBACK,
        "client_id": reg["client_id"],
        "client_secret": reg.get("client_secret", ""),
        "code_verifier": verifier,
        **extra,
    }
    return client.post("/token", data={k: v for k, v in data.items() if v != ""})


def tokens_for(client: TestClient) -> tuple[dict[str, Any], dict[str, Any]]:
    reg, verifier, back = sign_in(client)
    r = exchange(client, reg, back["code"], verifier)
    assert r.status_code == 200, r.text
    return reg, r.json()


def refresh(client: TestClient, reg: dict[str, Any], refresh_token: str):
    data = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": reg["client_id"],
        "client_secret": reg.get("client_secret", ""),
    }
    return client.post("/token", data={k: v for k, v in data.items() if v != ""})


MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def call_whoami(client: TestClient, token: str):
    """tools/call whoami over raw JSON-RPC (initialize first, as a handshake-era client)."""
    headers = {**MCP_HEADERS, "Authorization": f"Bearer {token}"}
    init = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "1"},
        },
    }
    r = client.post("/mcp", json=init, headers=headers)
    if r.status_code != 200:
        return r
    headers["mcp-protocol-version"] = r.json()["result"]["protocolVersion"]
    call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "whoami", "arguments": {}}}
    return client.post("/mcp", json=call, headers=headers)


def whoami_text(response) -> str:
    assert response.status_code == 200, response.text
    body = response.json()
    assert "result" in body, body
    return body["result"]["content"][0]["text"]
