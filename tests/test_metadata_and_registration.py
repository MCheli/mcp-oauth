"""Discovery documents, the /mcp challenge, and dynamic client registration."""

from __future__ import annotations

import pytest
from conftest import BASE, CLAUDE_CALLBACK, register


def test_authorization_server_metadata(client):
    r = client.get("/.well-known/oauth-authorization-server")
    assert r.status_code == 200
    meta = r.json()
    assert meta["issuer"].rstrip("/") == BASE
    assert meta["authorization_endpoint"] == f"{BASE}/authorize"
    assert meta["token_endpoint"] == f"{BASE}/token"
    assert meta["registration_endpoint"] == f"{BASE}/register"
    assert meta["revocation_endpoint"] == f"{BASE}/revoke"
    assert meta["code_challenge_methods_supported"] == ["S256"]
    assert meta["scopes_supported"] == ["test"]


@pytest.mark.parametrize("path", ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"])
def test_protected_resource_metadata_at_both_paths(client, path):
    r = client.get(path)
    assert r.status_code == 200
    meta = r.json()
    assert meta["resource"] == f"{BASE}/mcp"
    assert [a.rstrip("/") for a in meta["authorization_servers"]] == [BASE]
    assert meta["resource_name"] == "Test <App>"


def test_mcp_without_token_is_401_pointing_at_metadata(client):
    r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert r.status_code == 401
    assert (
        'resource_metadata="http://localhost/.well-known/oauth-protected-resource/mcp"' in r.headers["www-authenticate"]
    )


def test_bogus_bearer_is_401(client):
    r = client.post("/mcp", json={}, headers={"Authorization": "Bearer mcpa_nope"})
    assert r.status_code == 401


def test_app_routes_still_work(client):
    assert client.get("/some/spa/page").text == "spa"


def test_registration_defaults_and_hashed_secret(client, store):
    reg = register(client)
    assert reg["client_secret"]
    assert reg["scope"] == "test"
    row = store.get_client(reg["client_id"])
    assert row["client_name"] == "Claude"
    assert row["secret_hash"] and row["secret_hash"] != reg["client_secret"]
    assert "client_secret" not in row["info"]
    assert reg["client_secret"] not in str(row)


def test_public_client_registration(client, store):
    reg = register(client, token_endpoint_auth_method="none")
    assert "client_secret" not in reg or reg["client_secret"] is None
    assert store.get_client(reg["client_id"])["secret_hash"] is None


@pytest.mark.parametrize(
    "uri",
    [
        "https://evil.example/api/mcp/auth_callback",
        "https://claude.ai/api/mcp/other",
        "http://claude.ai/api/mcp/auth_callback",
        "http://localhost:8765/callback",
    ],
)
def test_registration_refuses_redirects_not_on_the_list(client, uri):
    r = client.post("/register", json={"redirect_uris": [uri], "client_name": "x"})
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_redirect_uri"


def test_registration_refuses_a_mix_of_good_and_bad_redirects(client):
    r = client.post("/register", json={"redirect_uris": [CLAUDE_CALLBACK, "https://evil.example/cb"]})
    assert r.status_code == 400


def test_registration_accepts_claude_com(client):
    reg = register(client, redirect_uris=["https://claude.com/api/mcp/auth_callback"])
    assert reg["redirect_uris"] == ["https://claude.com/api/mcp/auth_callback"]


def test_loopback_redirects_only_when_enabled(make_app):
    from starlette.testclient import TestClient

    app, _ = make_app(allow_loopback_redirects=True)
    with TestClient(app, base_url=BASE) as c:
        reg = register(c, redirect_uris=["http://127.0.0.1:33418/callback"])
        assert reg["client_id"]


def test_registration_refuses_unknown_scope(client):
    r = client.post("/register", json={"redirect_uris": [CLAUDE_CALLBACK], "scope": "admin"})
    assert r.status_code == 400


def test_register_is_rate_limited(make_app):
    from starlette.testclient import TestClient

    app, _ = make_app(register_rate=(2, 3600))
    with TestClient(app, base_url=BASE) as c:
        register(c)
        register(c)
        r = c.post("/register", json={"redirect_uris": [CLAUDE_CALLBACK]})
        assert r.status_code == 429
        assert int(r.headers["retry-after"]) > 0


def test_token_is_rate_limited(make_app):
    from starlette.testclient import TestClient

    app, _ = make_app(token_rate=(3, 60))
    with TestClient(app, base_url=BASE) as c:
        codes = [c.post("/token", data={"grant_type": "refresh_token"}).status_code for _ in range(4)]
        assert codes[:3] != [429, 429, 429] and 429 not in codes[:3]
        assert codes[3] == 429
