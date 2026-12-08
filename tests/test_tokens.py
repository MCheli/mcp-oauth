"""/token (codes, PKCE, refresh rotation and reuse detection), /revoke, bearer checks, API keys."""

from __future__ import annotations

import base64

from conftest import (
    API_KEY,
    BASE,
    MARK,
    OTHER_API_KEY,
    call_whoami,
    exchange,
    refresh,
    register,
    sign_in,
    tokens_for,
    whoami_text,
)
from starlette.testclient import TestClient

from mcp_oauth.store import hash_secret


def test_code_exchange_issues_hashed_opaque_tokens(client, store):
    _, tokens = tokens_for(client)
    assert tokens["token_type"].lower() == "bearer"
    assert tokens["access_token"].startswith("mcpa_")
    assert tokens["refresh_token"].startswith("mcpr_")
    assert tokens["scope"] == "test"
    assert tokens["expires_in"] == 3600
    row = store.get_token(hash_secret(tokens["access_token"]))
    assert row["subject"] == MARK and row["kind"] == "access"
    assert row["resource"] == f"{BASE}/mcp"
    assert store.get_token(tokens["access_token"]) is None  # nothing stored in the clear


def test_wrong_pkce_verifier_is_refused(client):
    reg, _, back = sign_in(client)
    r = exchange(client, reg, back["code"], "wrong-verifier-" + "x" * 40)
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_grant"


def test_wrong_redirect_uri_at_token_is_refused(client):
    reg, verifier, back = sign_in(client)
    r = exchange(client, reg, back["code"], verifier, redirect_uri="https://claude.com/api/mcp/auth_callback")
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_request"


def test_code_is_bound_to_its_client(client):
    _, verifier, back = sign_in(client)
    other = register(client)
    r = exchange(client, other, back["code"], verifier)
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_grant"


def test_wrong_client_secret_is_refused(client):
    reg, verifier, back = sign_in(client)
    r = exchange(client, {**reg, "client_secret": "nope"}, back["code"], verifier)
    assert r.status_code == 401
    assert r.json()["error"] == "invalid_client"


def test_missing_client_secret_is_refused(client):
    reg, verifier, back = sign_in(client)
    r = exchange(client, {**reg, "client_secret": ""}, back["code"], verifier)
    assert r.status_code == 401


def test_client_secret_basic(client):
    reg = register(client, token_endpoint_auth_method="client_secret_basic")
    reg, verifier, back = sign_in(client, reg)
    basic = base64.b64encode(f"{reg['client_id']}:{reg['client_secret']}".encode()).decode()
    r = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": back["code"],
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "client_id": reg["client_id"],
            "code_verifier": verifier,
        },
        headers={"Authorization": f"Basic {basic}"},
    )
    assert r.status_code == 200, r.text


def test_public_client_flow(client):
    reg = register(client, token_endpoint_auth_method="none")
    reg, verifier, back = sign_in(client, reg)
    r = exchange(client, reg, back["code"], verifier)
    assert r.status_code == 200, r.text


def test_code_reuse_is_refused_and_revokes_what_it_issued(client):
    reg, verifier, back = sign_in(client)
    first = exchange(client, reg, back["code"], verifier)
    assert first.status_code == 200
    again = exchange(client, reg, back["code"], verifier)
    assert again.status_code == 400
    assert again.json()["error"] == "invalid_grant"
    tokens = first.json()
    assert call_whoami(client, tokens["access_token"]).status_code == 401
    assert refresh(client, reg, tokens["refresh_token"]).status_code == 400


def test_expired_code_is_refused(make_app):
    app, _ = make_app(code_ttl_seconds=0)
    with TestClient(app, base_url=BASE, follow_redirects=False) as c:
        reg, verifier, back = sign_in(c)
        r = exchange(c, reg, back["code"], verifier)
        assert r.status_code == 400
        assert r.json()["error"] == "invalid_grant"


def test_refresh_rotates_both_tokens(client):
    reg, tokens = tokens_for(client)
    r = refresh(client, reg, tokens["refresh_token"])
    assert r.status_code == 200, r.text
    new = r.json()
    assert new["access_token"] != tokens["access_token"]
    assert new["refresh_token"] != tokens["refresh_token"]
    assert whoami_text(call_whoami(client, new["access_token"])) == f"{MARK}|oauth"
    # The previous access token died with the rotation.
    assert call_whoami(client, tokens["access_token"]).status_code == 401


def test_refresh_token_reuse_revokes_the_family(client):
    reg, tokens = tokens_for(client)
    new = refresh(client, reg, tokens["refresh_token"]).json()
    # The old refresh token is replayed (e.g. it leaked): refused, and the live pair dies too.
    replay = refresh(client, reg, tokens["refresh_token"])
    assert replay.status_code == 400
    assert replay.json()["error"] == "invalid_grant"
    assert call_whoami(client, new["access_token"]).status_code == 401
    assert refresh(client, reg, new["refresh_token"]).status_code == 400


def test_refresh_token_is_bound_to_its_client(client):
    _, tokens = tokens_for(client)
    other = register(client)
    assert refresh(client, other, tokens["refresh_token"]).status_code == 400


def test_access_token_is_not_a_refresh_token(client):
    reg, tokens = tokens_for(client)
    assert refresh(client, reg, tokens["access_token"]).status_code == 400


def test_refresh_token_is_not_a_bearer(client):
    _, tokens = tokens_for(client)
    assert call_whoami(client, tokens["refresh_token"]).status_code == 401


def test_removing_an_email_from_the_allowlist_cuts_off_tokens(client, env):
    reg, tokens = tokens_for(client)
    env.allowed.clear()
    assert call_whoami(client, tokens["access_token"]).status_code == 401
    r = refresh(client, reg, tokens["refresh_token"])
    assert r.status_code == 400
    # Revoked for good, even once the address is back.
    env.allowed.add(MARK)
    assert refresh(client, reg, tokens["refresh_token"]).status_code == 400
    assert call_whoami(client, tokens["access_token"]).status_code == 401


def test_expired_access_token_is_refused(make_app):
    app, _ = make_app(access_token_ttl_seconds=0)
    with TestClient(app, base_url=BASE, follow_redirects=False) as c:
        _, tokens = tokens_for(c)
        assert call_whoami(c, tokens["access_token"]).status_code == 401


def test_revoke_access_token_kills_the_pair(client):
    reg, tokens = tokens_for(client)
    r = client.post(
        "/revoke",
        data={"token": tokens["access_token"], "client_id": reg["client_id"], "client_secret": reg["client_secret"]},
    )
    assert r.status_code == 200
    assert call_whoami(client, tokens["access_token"]).status_code == 401
    assert refresh(client, reg, tokens["refresh_token"]).status_code == 400


def test_revoke_refresh_token_kills_the_pair(client):
    reg, tokens = tokens_for(client)
    r = client.post(
        "/revoke",
        data={
            "token": tokens["refresh_token"],
            "token_type_hint": "refresh_token",
            "client_id": reg["client_id"],
            "client_secret": reg["client_secret"],
        },
    )
    assert r.status_code == 200
    assert call_whoami(client, tokens["access_token"]).status_code == 401


def test_another_client_cannot_revoke(client):
    _, tokens = tokens_for(client)
    other = register(client)
    client.post(
        "/revoke",
        data={
            "token": tokens["access_token"],
            "client_id": other["client_id"],
            "client_secret": other["client_secret"],
        },
    )
    assert call_whoami(client, tokens["access_token"]).status_code == 200


def test_api_key_as_bearer(client):
    assert whoami_text(call_whoami(client, API_KEY)) == f"{MARK}|api_key"


def test_unknown_api_key_is_refused(client):
    assert call_whoami(client, "app_key_unknown").status_code == 401


def test_api_key_for_a_disallowed_email_is_refused(client):
    assert call_whoami(client, OTHER_API_KEY).status_code == 401


def test_api_key_cannot_be_revoked_through_the_connector(client):
    reg = register(client)
    client.post(
        "/revoke", data={"token": API_KEY, "client_id": reg["client_id"], "client_secret": reg["client_secret"]}
    )
    assert call_whoami(client, API_KEY).status_code == 200


def test_without_api_key_verifier_only_oauth_tokens_work(make_app):
    app, _ = make_app(api_key_verifier=None)
    with TestClient(app, base_url=BASE, follow_redirects=False) as c:
        assert call_whoami(c, API_KEY).status_code == 401


def test_async_api_key_verifier(make_app):
    async def verify(token):
        return "MARK@example.com " if token == "async-key" else None

    app, _ = make_app(api_key_verifier=verify)
    with TestClient(app, base_url=BASE, follow_redirects=False) as c:
        assert whoami_text(call_whoami(c, "async-key")) == f"{MARK}|api_key"
