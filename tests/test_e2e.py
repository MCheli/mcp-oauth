"""End to end: a tiny FastAPI app on a real uvicorn server, signed in through OAuth, and a tool
called with the MCP SDK's own client over streamable HTTP with the bearer token."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator

import httpx
import httpx2
import pytest
import uvicorn
from conftest import API_KEY, CLAUDE_CALLBACK, SECRET, build_server, fake_google, pkce, query
from fastapi import FastAPI, Request
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from mcp_oauth import OAuthConfig, handle_google_callback_if_mcp, mount_mcp


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def live_server(store) -> Iterator[str]:
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    app = FastAPI()

    @app.get("/api/auth/google/callback")
    async def google_callback(request: Request):
        response = await handle_google_callback_if_mcp(request)
        if response is not None:
            return response
        return {"login": "the app's own"}

    config = OAuthConfig(
        app_name="E2E",
        public_base_url=base,
        google_client_id="gid",
        google_client_secret="gsecret",
        google_redirect_uri=f"{base}/api/auth/google/callback",
        state_secret=SECRET,
        is_allowed=lambda email: email == "mark@example.com",
        api_key_verifier=lambda token: "mark@example.com" if token == API_KEY else None,
        identity_fetcher=fake_google,
        scope="e2e",
    )
    mount_mcp(app, build_server(), config, store)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started:
        if time.time() > deadline:
            raise RuntimeError("uvicorn did not start")
        time.sleep(0.02)
    yield base
    server.should_exit = True
    thread.join(timeout=10)


def _oauth_token(base: str) -> str:
    with httpx.Client(base_url=base, follow_redirects=False) as http:
        reg = http.post(
            "/register",
            json={"redirect_uris": [CLAUDE_CALLBACK], "client_name": "Claude", "token_endpoint_auth_method": "none"},
        ).json()
        verifier, challenge = pkce()
        r = http.get(
            "/authorize",
            params={
                "client_id": reg["client_id"],
                "redirect_uri": CLAUDE_CALLBACK,
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "s1",
                "resource": f"{base}/mcp",
            },
        )
        consent = http.get(r.headers["location"])
        import re

        fields = dict(re.findall(r'name=(\w+) value="([^"]*)"', consent.text))
        r = http.post("/consent", data={"request": fields["request"], "csrf": fields["csrf"], "action": "approve"})
        state = query(r.headers["location"])["state"]
        r = http.get("/api/auth/google/callback", params={"state": state, "code": "g-mark"})
        back = query(r.headers["location"])
        assert back["state"] == "s1"
        r = http.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": back["code"],
                "redirect_uri": CLAUDE_CALLBACK,
                "client_id": reg["client_id"],
                "code_verifier": verifier,
                "resource": f"{base}/mcp",
            },
        )
        assert r.status_code == 200, r.text
        return r.json()["access_token"]


async def _whoami(base: str, token: str) -> tuple[list[str], str]:
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=10)
    async with http, Client(streamable_http_client(f"{base}/mcp", http_client=http)) as client:
        tools = await client.list_tools()
        result = await client.call_tool("whoami", {})
        return [t.name for t in tools.tools], result.content[0].text


async def test_tool_call_through_the_mcp_client_with_an_oauth_token(live_server):
    token = await __import__("anyio").to_thread.run_sync(_oauth_token, live_server)
    names, text = await _whoami(live_server, token)
    assert names == ["whoami"]
    assert text == "mark@example.com|oauth"


async def test_tool_call_through_the_mcp_client_with_an_api_key(live_server):
    _, text = await _whoami(live_server, API_KEY)
    assert text == "mark@example.com|api_key"


async def test_mcp_client_without_a_valid_token_fails(live_server):
    with pytest.raises(Exception):  # noqa: B017 - the SDK surfaces the 401 as an error
        await _whoami(live_server, "mcpa_invalid")


def test_the_apps_own_google_login_still_works(live_server):
    r = httpx.get(f"{live_server}/api/auth/google/callback", params={"state": "authlib-state", "code": "x"})
    assert r.json() == {"login": "the app's own"}
